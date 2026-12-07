//! sshtrap: an SSH honeypot that records what internet scanners send and rejects every login.
//!
//! `serve` listens for SSH, notes the client banner, KEXINIT (HASSH fingerprint) and every
//! username/password/key the client tries, then rejects them. Source IPs get reverse DNS and
//! ASN/country (Team Cymru over DNS) in the background. Nothing is ever accepted and no
//! connection is made back to the scanner.

mod db;
mod enrich;
mod report;
mod trap;

use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand};

const DEFAULT_DB: &str = "/var/lib/sshtrap/trap.db";

#[derive(Parser)]
#[command(name = "sshtrap", version, about = "SSH honeypot: log scanners, reject every login")]
struct Cli {
    /// SQLite database
    #[arg(long, global = true, default_value = DEFAULT_DB)]
    db: PathBuf,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the honeypot
    Serve {
        #[arg(long, default_value = "0.0.0.0:2222")]
        listen: SocketAddr,
        /// Host keys (OpenSSH format, unencrypted); repeat for more
        #[arg(long = "host-key", required = true)]
        host_keys: Vec<PathBuf>,
        /// Banner sent to clients
        #[arg(long, default_value = "SSH-2.0-OpenSSH_10.0p2 Debian-7")]
        server_id: String,
        /// Delete records older than this many days
        #[arg(long, default_value_t = 180)]
        keep_days: i64,
        /// Most simultaneous connections overall / per source IP
        #[arg(long, default_value_t = 256)]
        max_conns: usize,
        #[arg(long, default_value_t = 8)]
        max_per_ip: usize,
        /// Skip reverse DNS / ASN lookups
        #[arg(long)]
        no_enrich: bool,
        /// Don't record connections from this IP (monitoring); repeat for more
        #[arg(long = "ignore-ip")]
        ignore_ips: Vec<std::net::IpAddr>,
    },
    /// Overview: top sources, usernames, passwords, clients
    Report {
        /// Window: e.g. 24h, 7d, all
        #[arg(long, default_value = "24h")]
        since: String,
        /// Rows per table
        #[arg(short = 'n', long, default_value_t = 10)]
        top: usize,
    },
    /// One-line summary (for the daily check-up)
    Summary {
        #[arg(long, default_value = "24h")]
        since: String,
    },
    /// Everything known about one source IP
    Ip { addr: String },
    /// Latest login attempts
    Recent {
        #[arg(short = 'n', long, default_value_t = 30)]
        count: usize,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    if !matches!(cli.cmd, Cmd::Serve { .. }) {
        // Reports behave like a normal CLI when piped into head/less. The server keeps
        // Rust's default (SIGPIPE ignored) so a client hanging up cannot kill it.
        unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) };
    }
    match cli.cmd {
        Cmd::Serve { listen, host_keys, server_id, keep_days, max_conns, max_per_ip, no_enrich, ignore_ips } => {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()?;
            rt.block_on(trap::serve(trap::Opts {
                listen,
                host_keys,
                server_id,
                db: cli.db,
                keep_days,
                max_conns,
                max_per_ip,
                enrich: !no_enrich,
                ignore_ips,
            }))
        }
        Cmd::Report { since, top } => report::report(&cli.db, &since, top),
        Cmd::Summary { since } => report::summary(&cli.db, &since),
        Cmd::Ip { addr } => report::ip(&cli.db, &addr),
        Cmd::Recent { count } => report::recent(&cli.db, count),
    }
}

pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}
