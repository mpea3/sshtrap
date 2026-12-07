//! The SSH side: accept, record, reject.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use anyhow::{Context as _, Result};
use md5::{Digest, Md5};
use russh::keys::HashAlg;
use russh::server::{Auth, Config, Handler, Response};
use russh::{MethodKind, MethodSet, Preferred, SshId, cipher, kex, mac};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

use crate::db::{self, Event};
use crate::enrich::clip;
use crate::now;

pub struct Opts {
    pub listen: SocketAddr,
    pub host_keys: Vec<PathBuf>,
    pub server_id: String,
    pub db: PathBuf,
    pub keep_days: i64,
    pub max_conns: usize,
    pub max_per_ip: usize,
    pub enrich: bool,
    pub ignore_ips: Vec<IpAddr>,
}

/// Hard cap on one connection's lifetime.
const CONN_LIFETIME: Duration = Duration::from_secs(120);
/// Inbound bytes kept per connection for the banner + KEXINIT.
const CAPTURE_BYTES: usize = 16 * 1024;

pub async fn serve(o: Opts) -> Result<()> {
    let conn = db::open(&o.db)?;
    let next_id = Arc::new(AtomicI64::new(db::next_conn_id(&conn)?));
    let (tx, rx) = std::sync::mpsc::channel::<Event>();
    let keep_days = o.keep_days;
    std::thread::spawn(move || db::writer(conn, rx, keep_days));

    if o.enrich {
        tokio::spawn(crate::enrich::run(o.db.clone(), tx.clone()));
    }

    let mut keys = Vec::new();
    for p in &o.host_keys {
        keys.push(russh::keys::load_secret_key(p, None).with_context(|| format!("host key {}", p.display()))?);
    }
    let config = Arc::new(Config {
        server_id: SshId::Standard(o.server_id.clone().into()),
        methods: MethodSet::from(&[MethodKind::Password, MethodKind::PublicKey, MethodKind::KeyboardInteractive][..]),
        auth_rejection_time: Duration::from_millis(1500),
        auth_rejection_time_initial: Some(Duration::from_millis(200)),
        keys,
        max_auth_attempts: 6,
        inactivity_timeout: Some(Duration::from_secs(30)),
        keepalive_interval: None,
        nodelay: true,
        preferred: broad_preferred(),
        ..Default::default()
    });

    let listener = TcpListener::bind(o.listen).await?;
    eprintln!("sshtrap listening on {}", o.listen);
    let slots = Arc::new(Semaphore::new(o.max_conns));
    let per_ip: Arc<Mutex<HashMap<IpAddr, usize>>> = Arc::default();

    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(x) => x,
            Err(e) => {
                eprintln!("accept: {e}");
                tokio::time::sleep(Duration::from_millis(200)).await;
                continue;
            }
        };
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            continue; // full: drop silently
        };
        let ip = canonical(peer.ip());
        {
            let mut m = per_ip.lock().unwrap();
            let n = m.entry(ip).or_insert(0);
            if *n >= o.max_per_ip {
                continue;
            }
            *n += 1;
        }
        let quiet = o.ignore_ips.contains(&ip);
        let id = if quiet { 0 } else { next_id.fetch_add(1, Ordering::Relaxed) };
        let (config, tx, per_ip) = (config.clone(), tx.clone(), per_ip.clone());
        tokio::spawn(async move {
            let _permit = permit;
            handle(stream, ip, peer.port(), id, config, (!quiet).then_some(tx)).await;
            let mut m = per_ip.lock().unwrap();
            if let Some(n) = m.get_mut(&ip) {
                *n -= 1;
                if *n == 0 {
                    m.remove(&ip);
                }
            }
        });
    }
}

/// `tx` is None for ignored (monitoring) sources: they get the normal SSH exchange, nothing is stored.
async fn handle(stream: TcpStream, ip: IpAddr, port: u16, id: i64, config: Arc<Config>, tx: Option<Sender<Event>>) {
    let send = |ev| {
        if let Some(tx) = &tx {
            let _ = tx.send(ev);
        }
    };
    send(Event::ConnStart { id, ts: now(), ip: ip.to_string(), port });
    let captured = Arc::new(Mutex::new(Vec::with_capacity(2048)));
    let tap = Tap { inner: stream, buf: captured.clone() };
    let handler = Trap { id, ip: ip.to_string(), tx: tx.clone() };

    let reason = match tokio::time::timeout(CONN_LIFETIME, async {
        match russh::server::run_stream(config, tap, handler).await {
            Ok(session) => session.await.map_err(|e| e.to_string()),
            Err(e) => Err(e.to_string()),
        }
    })
    .await
    {
        Ok(Ok(())) => "closed".to_string(),
        Ok(Err(e)) => clip(&e, 200),
        Err(_) => "lifetime limit".to_string(),
    };

    let bytes = captured.lock().unwrap().clone();
    let hello = parse_hello(&bytes);
    send(Event::ConnEnd {
        id,
        ts: now(),
        client_version: hello.version,
        hassh: hello.hassh,
        hassh_algos: hello.hassh_algos,
        kexinit: hello.kexinit,
        reason,
    });
}

/// Unwrap IPv4-mapped IPv6 so the same host is always stored the same way.
fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        v4 => v4,
    }
}

/// Offer old algorithms too, so legacy bots get as far as sending credentials.
fn broad_preferred() -> Preferred {
    let d = Preferred::default();
    Preferred {
        kex: vec![
            kex::CURVE25519,
            kex::CURVE25519_PRE_RFC_8731,
            kex::ECDH_SHA2_NISTP256,
            kex::ECDH_SHA2_NISTP384,
            kex::ECDH_SHA2_NISTP521,
            kex::DH_GEX_SHA256,
            kex::DH_G16_SHA512,
            kex::DH_G14_SHA256,
            kex::DH_G14_SHA1,
            kex::DH_GEX_SHA1,
            kex::DH_G1_SHA1,
            kex::EXTENSION_SUPPORT_AS_SERVER,
        ]
        .into(),
        cipher: vec![
            cipher::CHACHA20_POLY1305,
            cipher::AES_256_GCM,
            cipher::AES_128_GCM,
            cipher::AES_256_CTR,
            cipher::AES_192_CTR,
            cipher::AES_128_CTR,
            cipher::AES_256_CBC,
            cipher::AES_192_CBC,
            cipher::AES_128_CBC,
        ]
        .into(),
        mac: vec![
            mac::HMAC_SHA256_ETM,
            mac::HMAC_SHA512_ETM,
            mac::HMAC_SHA256,
            mac::HMAC_SHA512,
            mac::HMAC_SHA1_ETM,
            mac::HMAC_SHA1,
        ]
        .into(),
        ..d
    }
}

/// Keep offering every method after a failure, so a client can go on guessing.
fn reject() -> Auth {
    Auth::Reject {
        proceed_with_methods: Some(MethodSet::from(
            &[MethodKind::Password, MethodKind::PublicKey, MethodKind::KeyboardInteractive][..],
        )),
        partial_success: false,
    }
}

struct Trap {
    id: i64,
    ip: String,
    tx: Option<Sender<Event>>,
}

impl Trap {
    fn record(&self, method: &'static str, user: &str, password: Option<String>, key: Option<&russh::keys::PublicKey>) {
        let Some(tx) = &self.tx else { return };
        let _ = tx.send(Event::Attempt {
            conn_id: self.id,
            ts: now(),
            ip: self.ip.clone(),
            method,
            username: clip(user, 128),
            password: password.map(|p| clip(&p, 256)),
            key_type: key.map(|k| k.algorithm().to_string()),
            key_fp: key.map(|k| k.fingerprint(HashAlg::Sha256).to_string()),
        });
    }
}

impl Handler for Trap {
    type Error = russh::Error;

    async fn auth_none(&mut self, _user: &str) -> Result<Auth, Self::Error> {
        Ok(reject())
    }

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        self.record("password", user, Some(password.to_string()), None);
        Ok(reject())
    }

    async fn auth_publickey_offered(
        &mut self,
        user: &str,
        offer: russh::server::PublicKeyOffer<'_>,
    ) -> Result<Auth, Self::Error> {
        self.record("publickey", user, None, Some(offer.public_key));
        Ok(reject())
    }

    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        user: &str,
        _submethods: &str,
        response: Option<Response<'a>>,
    ) -> Result<Auth, Self::Error> {
        match response {
            None => Ok(Auth::Partial {
                name: "".into(),
                instructions: "".into(),
                prompts: vec![("Password: ".into(), false)].into(),
            }),
            Some(mut r) => {
                let answer = r.next().map(|b| String::from_utf8_lossy(&b).into_owned());
                self.record("keyboard-interactive", user, answer, None);
                Ok(reject())
            }
        }
    }
}

/// Passes bytes through and keeps a copy of the first CAPTURE_BYTES the client sent
/// (identification line and KEXINIT travel in the clear).
struct Tap {
    inner: TcpStream,
    buf: Arc<Mutex<Vec<u8>>>,
}

impl AsyncRead for Tap {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, out: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        let before = out.filled().len();
        let r = Pin::new(&mut self.inner).poll_read(cx, out);
        if let Poll::Ready(Ok(())) = r {
            let mut b = self.buf.lock().unwrap();
            let room = CAPTURE_BYTES.saturating_sub(b.len());
            if room > 0 {
                let new = &out.filled()[before..];
                b.extend_from_slice(&new[..new.len().min(room)]);
            }
        }
        r
    }
}

impl AsyncWrite for Tap {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, data)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[derive(Default, Debug)]
pub struct Hello {
    pub version: Option<String>,
    pub hassh: Option<String>,
    pub hassh_algos: Option<String>,
    pub kexinit: Option<String>,
}

/// Parse the client's identification line and KEXINIT out of the captured bytes.
/// HASSH = md5("kex;enc_c2s;mac_c2s;comp_c2s"), see github.com/salesforce/hassh.
pub fn parse_hello(data: &[u8]) -> Hello {
    let mut h = Hello::default();
    // RFC 4253 4.2: lines before "SSH-" are allowed; the id line ends in LF (CRLF normally).
    let mut pos = 0;
    let mut id_end = None;
    while pos < data.len() {
        let Some(nl) = data[pos..].iter().position(|&b| b == b'\n') else { break };
        let line = &data[pos..pos + nl];
        if line.starts_with(b"SSH-") {
            let s = String::from_utf8_lossy(line);
            h.version = Some(clip(s.trim_end_matches('\r'), 255));
            id_end = Some(pos + nl + 1);
            break;
        }
        pos += nl + 1;
    }
    if h.version.is_none() && !data.is_empty() {
        // Not SSH at all (HTTP probe, TLS hello...): keep a printable sample.
        let s: String = String::from_utf8_lossy(&data[..data.len().min(120)]).escape_default().collect();
        h.version = Some(format!("(non-ssh) {}", clip(&s, 200)));
        return h;
    }
    let Some(start) = id_end else { return h };
    let pkt = &data[start..];
    if pkt.len() < 6 {
        return h;
    }
    let len = u32::from_be_bytes([pkt[0], pkt[1], pkt[2], pkt[3]]) as usize;
    let pad = pkt[4] as usize;
    if len < pad + 1 || pkt.len() < 4 + len {
        return h;
    }
    let payload = &pkt[5..4 + len - pad];
    if payload.first() != Some(&20) || payload.len() < 17 {
        return h;
    }
    let mut rest = &payload[17..];
    let mut lists = Vec::new();
    for _ in 0..8 {
        if rest.len() < 4 {
            return h;
        }
        let n = u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize;
        if rest.len() < 4 + n {
            return h;
        }
        lists.push(String::from_utf8_lossy(&rest[4..4 + n]).into_owned());
        rest = &rest[4 + n..];
    }
    // lists: kex, hostkey, enc c2s, enc s2c, mac c2s, mac s2c, comp c2s, comp s2c
    let algos = format!("{};{};{};{}", lists[0], lists[2], lists[4], lists[6]);
    h.hassh = Some(hex::encode(Md5::digest(algos.as_bytes())));
    h.hassh_algos = Some(algos);
    h.kexinit = Some(format!(
        "kex={}\nhostkey={}\nenc={}\nmac={}\ncomp={}",
        lists[0], lists[1], lists[2], lists[4], lists[6]
    ));
    h
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kexinit(lists: [&str; 8]) -> Vec<u8> {
        let mut payload = vec![20u8];
        payload.extend_from_slice(&[0u8; 16]);
        for l in lists {
            payload.extend_from_slice(&(l.len() as u32).to_be_bytes());
            payload.extend_from_slice(l.as_bytes());
        }
        payload.push(0); // first_kex_packet_follows
        payload.extend_from_slice(&[0u8; 4]);
        let pad = 8 - ((payload.len() + 5) % 8) + 8;
        let mut pkt = ((payload.len() + pad + 1) as u32).to_be_bytes().to_vec();
        pkt.push(pad as u8);
        pkt.extend_from_slice(&payload);
        pkt.extend(std::iter::repeat_n(0u8, pad));
        pkt
    }

    #[test]
    fn hassh_matches_reference() {
        let mut data = b"SSH-2.0-Go\r\n".to_vec();
        data.extend(kexinit(["curve25519-sha256", "ssh-ed25519", "aes128-ctr", "aes128-ctr", "hmac-sha2-256", "hmac-sha2-256", "none", "none"]));
        let h = parse_hello(&data);
        assert_eq!(h.version.as_deref(), Some("SSH-2.0-Go"));
        let algos = "curve25519-sha256;aes128-ctr;hmac-sha2-256;none";
        assert_eq!(h.hassh_algos.as_deref(), Some(algos));
        assert_eq!(h.hassh.unwrap(), hex::encode(Md5::digest(algos.as_bytes())));
    }

    #[test]
    fn non_ssh_sample() {
        let h = parse_hello(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n");
        assert!(h.version.unwrap().starts_with("(non-ssh) GET / HTTP/1.1"));
    }

    #[test]
    fn truncated_is_fine() {
        let h = parse_hello(b"SSH-2.0-libssh_0.9.6\r\n\x00\x00");
        assert_eq!(h.version.as_deref(), Some("SSH-2.0-libssh_0.9.6"));
        assert!(h.hassh.is_none());
    }
}
