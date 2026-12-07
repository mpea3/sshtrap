//! Background lookups about source IPs: reverse DNS and Team Cymru IP-to-ASN (both plain DNS
//! queries through the local resolver; nothing is sent to the scanner itself).

use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::mpsc::Sender;
use std::time::Duration;

use hickory_resolver::TokioResolver;
use hickory_resolver::proto::rr::{RData, RecordType};

use crate::db::Event;

pub struct HostInfo {
    pub ip: String,
    pub rdns: Option<String>,
    pub asn: Option<String>,
    pub as_name: Option<String>,
    pub prefix: Option<String>,
    pub country: Option<String>,
    pub registry: Option<String>,
}

/// Re-check hosts after this long (ASN data and PTRs change slowly).
const REFRESH_SECS: i64 = 30 * 86400;

pub async fn run(db: PathBuf, tx: Sender<Event>) {
    let resolver = match TokioResolver::builder_tokio().and_then(|b| b.build()) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("enrich: no resolver, lookups disabled: {e}");
            return;
        }
    };
    loop {
        let todo = tokio::task::spawn_blocking({
            let db = db.clone();
            move || pending(&db)
        })
        .await
        .ok()
        .and_then(|r| r.ok())
        .unwrap_or_default();
        for ip in todo {
            let info = lookup(&resolver, &ip).await;
            if tx.send(Event::Host(info)).is_err() {
                return;
            }
        }
        tokio::time::sleep(Duration::from_secs(30)).await;
    }
}

fn pending(db: &PathBuf) -> anyhow::Result<Vec<String>> {
    let c = crate::db::open_ro(db)?;
    let mut st = c.prepare(
        "SELECT DISTINCT c.ip FROM connections c LEFT JOIN hosts h ON h.ip = c.ip
         WHERE h.ip IS NULL OR h.enriched_at < ?1 LIMIT 40",
    )?;
    let rows = st
        .query_map([crate::now() - REFRESH_SECS], |r| r.get::<_, String>(0))?
        .filter_map(|r| r.ok())
        .collect();
    Ok(rows)
}

async fn query(resolver: &TokioResolver, name: String, rt: RecordType) -> Vec<String> {
    let fut = resolver.lookup(name, rt);
    match tokio::time::timeout(Duration::from_secs(5), fut).await {
        Ok(Ok(l)) => l
            .answers()
            .iter()
            .filter_map(|rec| match &rec.data {
                RData::PTR(p) => Some(p.to_string().trim_end_matches('.').to_string()),
                RData::TXT(t) => Some(t.to_string()),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    }
}

async fn lookup(resolver: &TokioResolver, ip: &str) -> HostInfo {
    let mut info = HostInfo {
        ip: ip.to_string(),
        rdns: None,
        asn: None,
        as_name: None,
        prefix: None,
        country: None,
        registry: None,
    };
    let Ok(IpAddr::V4(v4)) = ip.parse::<IpAddr>() else {
        return info;
    };
    let o = v4.octets();
    info.rdns = query(resolver, format!("{}.{}.{}.{}.in-addr.arpa.", o[3], o[2], o[1], o[0]), RecordType::PTR)
        .await
        .into_iter()
        .next()
        .map(|s| clip(&s, 253));

    // "13335 | 1.1.1.0/24 | AU | apnic | 2011-08-11"
    let origin = query(resolver, format!("{}.{}.{}.{}.origin.asn.cymru.com.", o[3], o[2], o[1], o[0]), RecordType::TXT).await;
    if let Some(txt) = origin.first() {
        let f: Vec<&str> = txt.split('|').map(str::trim).collect();
        info.asn = f.first().and_then(|a| a.split_whitespace().next()).map(str::to_string);
        info.prefix = f.get(1).map(|s| s.to_string());
        info.country = f.get(2).filter(|s| !s.is_empty()).map(|s| s.to_string());
        info.registry = f.get(3).map(|s| s.to_string());
    }
    // "13335 | US | arin | 2010-07-14 | CLOUDFLARENET, US"
    if let Some(asn) = &info.asn {
        let names = query(resolver, format!("AS{asn}.asn.cymru.com."), RecordType::TXT).await;
        if let Some(txt) = names.first() {
            info.as_name = txt.split('|').nth(4).map(|s| clip(s.trim(), 120));
        }
    }
    info
}

pub fn clip(s: &str, max: usize) -> String {
    let mut out: String = s.chars().filter(|c| !c.is_control()).take(max).collect();
    if s.chars().count() > max {
        out.push('…');
    }
    out
}
