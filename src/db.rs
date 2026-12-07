//! Storage: one writer thread owns the database; the server sends it events.

use std::path::Path;
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

use anyhow::Result;
use rusqlite::{Connection, OpenFlags, params};

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS connections (
    id             INTEGER PRIMARY KEY,
    ts_start       INTEGER NOT NULL,
    ts_end         INTEGER,
    ip             TEXT NOT NULL,
    port           INTEGER NOT NULL,
    client_version TEXT,
    hassh          TEXT,
    hassh_algos    TEXT,
    kexinit        TEXT,
    attempts       INTEGER NOT NULL DEFAULT 0,
    end_reason     TEXT
);
CREATE INDEX IF NOT EXISTS connections_ts ON connections(ts_start);
CREATE INDEX IF NOT EXISTS connections_ip ON connections(ip);

CREATE TABLE IF NOT EXISTS attempts (
    id       INTEGER PRIMARY KEY,
    conn_id  INTEGER NOT NULL,
    ts       INTEGER NOT NULL,
    ip       TEXT NOT NULL,
    method   TEXT NOT NULL,
    username TEXT NOT NULL,
    password TEXT,
    key_type TEXT,
    key_fp   TEXT
);
CREATE INDEX IF NOT EXISTS attempts_ts ON attempts(ts);
CREATE INDEX IF NOT EXISTS attempts_ip ON attempts(ip);

CREATE TABLE IF NOT EXISTS hosts (
    ip          TEXT PRIMARY KEY,
    rdns        TEXT,
    asn         TEXT,
    as_name     TEXT,
    prefix      TEXT,
    country     TEXT,
    registry    TEXT,
    enriched_at INTEGER NOT NULL
);
";

pub enum Event {
    ConnStart { id: i64, ts: i64, ip: String, port: u16 },
    Attempt {
        conn_id: i64,
        ts: i64,
        ip: String,
        method: &'static str,
        username: String,
        password: Option<String>,
        key_type: Option<String>,
        key_fp: Option<String>,
    },
    ConnEnd {
        id: i64,
        ts: i64,
        client_version: Option<String>,
        hassh: Option<String>,
        hassh_algos: Option<String>,
        kexinit: Option<String>,
        reason: String,
    },
    Host(crate::enrich::HostInfo),
}

pub fn open(path: &Path) -> Result<Connection> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let c = Connection::open(path)?;
    c.pragma_update(None, "journal_mode", "WAL")?;
    c.pragma_update(None, "synchronous", "NORMAL")?;
    c.busy_timeout(Duration::from_secs(5))?;
    c.execute_batch(SCHEMA)?;
    Ok(c)
}

pub fn open_ro(path: &Path) -> Result<Connection> {
    let c = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    c.busy_timeout(Duration::from_secs(5))?;
    Ok(c)
}

pub fn next_conn_id(c: &Connection) -> Result<i64> {
    Ok(c.query_row("SELECT COALESCE(MAX(id), 0) + 1 FROM connections", [], |r| r.get(0))?)
}

/// Writer loop: batches events into transactions, prunes old rows once an hour.
pub fn writer(mut c: Connection, rx: Receiver<Event>, keep_days: i64) {
    let mut last_prune = Instant::now() - Duration::from_secs(3600);
    loop {
        let first = match rx.recv_timeout(Duration::from_secs(60)) {
            Ok(ev) => Some(ev),
            Err(RecvTimeoutError::Timeout) => None,
            Err(RecvTimeoutError::Disconnected) => return,
        };
        if let Some(first) = first {
            let mut batch = vec![first];
            while batch.len() < 500 {
                match rx.try_recv() {
                    Ok(ev) => batch.push(ev),
                    Err(_) => break,
                }
            }
            if let Err(e) = write_batch(&mut c, batch) {
                eprintln!("db write failed: {e}");
            }
        }
        if last_prune.elapsed() > Duration::from_secs(3600) {
            last_prune = Instant::now();
            let cutoff = crate::now() - keep_days * 86400;
            let r = c.execute("DELETE FROM attempts WHERE ts < ?1", [cutoff]).and_then(|_| {
                c.execute("DELETE FROM connections WHERE ts_start < ?1", [cutoff])
            }).and_then(|_| {
                c.execute("DELETE FROM hosts WHERE ip NOT IN (SELECT DISTINCT ip FROM connections)", [])
            });
            if let Err(e) = r {
                eprintln!("prune failed: {e}");
            }
        }
    }
}

fn write_batch(c: &mut Connection, batch: Vec<Event>) -> rusqlite::Result<()> {
    let tx = c.transaction()?;
    for ev in batch {
        match ev {
            Event::ConnStart { id, ts, ip, port } => {
                tx.execute(
                    "INSERT INTO connections (id, ts_start, ip, port) VALUES (?1, ?2, ?3, ?4)",
                    params![id, ts, ip, port],
                )?;
            }
            Event::Attempt { conn_id, ts, ip, method, username, password, key_type, key_fp } => {
                tx.execute(
                    "INSERT INTO attempts (conn_id, ts, ip, method, username, password, key_type, key_fp)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                    params![conn_id, ts, ip, method, username, password, key_type, key_fp],
                )?;
                tx.execute("UPDATE connections SET attempts = attempts + 1 WHERE id = ?1", [conn_id])?;
            }
            Event::ConnEnd { id, ts, client_version, hassh, hassh_algos, kexinit, reason } => {
                tx.execute(
                    "UPDATE connections SET ts_end = ?2, client_version = ?3, hassh = ?4,
                     hassh_algos = ?5, kexinit = ?6, end_reason = ?7 WHERE id = ?1",
                    params![id, ts, client_version, hassh, hassh_algos, kexinit, reason],
                )?;
            }
            Event::Host(h) => {
                tx.execute(
                    "INSERT OR REPLACE INTO hosts (ip, rdns, asn, as_name, prefix, country, registry, enriched_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                    params![h.ip, h.rdns, h.asn, h.as_name, h.prefix, h.country, h.registry, crate::now()],
                )?;
            }
        }
    }
    tx.commit()
}
