//! Read-only views over the database.

use std::path::Path;

use anyhow::{Result, bail};
use rusqlite::{Connection, params};

fn since_cutoff(since: &str) -> Result<i64> {
    if since == "all" {
        return Ok(0);
    }
    let (num, unit) = since.split_at(since.len().saturating_sub(1));
    let n: i64 = num.parse().map_err(|_| anyhow::anyhow!("--since: use e.g. 30m, 24h, 7d or all"))?;
    let secs = match unit {
        "m" => n * 60,
        "h" => n * 3600,
        "d" => n * 86400,
        _ => bail!("--since: use e.g. 30m, 24h, 7d or all"),
    };
    Ok(crate::now() - secs)
}

fn table(c: &Connection, title: &str, sql: &str, cutoff: i64, top: usize) -> Result<()> {
    let mut st = c.prepare(sql)?;
    let cols = st.column_count();
    let rows: Vec<Vec<String>> = st
        .query_map(params![cutoff, top as i64], |r| {
            (0..cols)
                .map(|i| {
                    r.get::<_, rusqlite::types::Value>(i).map(|v| match v {
                        rusqlite::types::Value::Null => "-".to_string(),
                        rusqlite::types::Value::Integer(i) => i.to_string(),
                        rusqlite::types::Value::Real(f) => f.to_string(),
                        rusqlite::types::Value::Text(t) => t,
                        rusqlite::types::Value::Blob(_) => "(blob)".to_string(),
                    })
                })
                .collect()
        })?
        .collect::<Result<_, _>>()?;
    println!("\n{title}");
    if rows.is_empty() {
        println!("  (none)");
        return Ok(());
    }
    let mut widths = vec![0; cols];
    for r in &rows {
        for (i, v) in r.iter().enumerate() {
            widths[i] = widths[i].max(v.chars().count().min(60));
        }
    }
    for r in &rows {
        let mut line = String::from(" ");
        for (i, v) in r.iter().enumerate() {
            let v: String = v.chars().take(60).collect();
            if i == 0 {
                line += &format!(" {:>w$}", v, w = widths[i]);
            } else if i + 1 == cols {
                line += &format!("  {v}");
            } else {
                line += &format!("  {:<w$}", v, w = widths[i]);
            }
        }
        println!("{}", line.trim_end());
    }
    Ok(())
}

pub fn report(db: &Path, since: &str, top: usize) -> Result<()> {
    let c = crate::db::open_ro(db)?;
    let cutoff = since_cutoff(since)?;
    let (conns, ips, tries): (i64, i64, i64) = c.query_row(
        "SELECT COUNT(*), COUNT(DISTINCT ip), COALESCE(SUM(attempts), 0) FROM connections WHERE ts_start >= ?1",
        [cutoff],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    println!("sshtrap, last {since}: {conns} connections from {ips} IPs, {tries} login attempts (all rejected)");

    table(&c, "Top sources (connections, attempts, ip, country, AS, rdns)",
        "SELECT COUNT(*), SUM(c.attempts), c.ip, COALESCE(h.country, '?'),
                COALESCE('AS' || h.asn || ' ' || h.as_name, '?'), COALESCE(h.rdns, '-')
         FROM connections c LEFT JOIN hosts h ON h.ip = c.ip
         WHERE c.ts_start >= ?1 GROUP BY c.ip ORDER BY 2 DESC, 1 DESC LIMIT ?2", cutoff, top)?;
    table(&c, "Countries (IPs, attempts)",
        "SELECT COUNT(DISTINCT c.ip), SUM(c.attempts), COALESCE(h.country, '?')
         FROM connections c LEFT JOIN hosts h ON h.ip = c.ip
         WHERE c.ts_start >= ?1 GROUP BY 3 ORDER BY 1 DESC LIMIT ?2", cutoff, top)?;
    table(&c, "Networks (IPs, attempts, AS)",
        "SELECT COUNT(DISTINCT c.ip), SUM(c.attempts), COALESCE('AS' || h.asn || ' ' || h.as_name, '?')
         FROM connections c LEFT JOIN hosts h ON h.ip = c.ip
         WHERE c.ts_start >= ?1 GROUP BY 3 ORDER BY 1 DESC LIMIT ?2", cutoff, top)?;
    table(&c, "Usernames (tries, IPs)",
        "SELECT COUNT(*), COUNT(DISTINCT ip), username FROM attempts
         WHERE ts >= ?1 GROUP BY username ORDER BY 1 DESC LIMIT ?2", cutoff, top)?;
    table(&c, "Passwords (tries, IPs)",
        "SELECT COUNT(*), COUNT(DISTINCT ip), password FROM attempts
         WHERE ts >= ?1 AND password IS NOT NULL GROUP BY password ORDER BY 1 DESC LIMIT ?2", cutoff, top)?;
    table(&c, "Username:password pairs (tries)",
        "SELECT COUNT(*), username || ':' || password FROM attempts
         WHERE ts >= ?1 AND password IS NOT NULL GROUP BY 2 ORDER BY 1 DESC LIMIT ?2", cutoff, top)?;
    table(&c, "Offered public keys (tries, IPs, user, key)",
        "SELECT COUNT(*), COUNT(DISTINCT ip), username, key_type || ' ' || key_fp FROM attempts
         WHERE ts >= ?1 AND key_fp IS NOT NULL GROUP BY username, key_fp ORDER BY 1 DESC LIMIT ?2", cutoff, top)?;
    table(&c, "Client software (connections, IPs, banner)",
        "SELECT COUNT(*), COUNT(DISTINCT ip), COALESCE(client_version, '(nothing sent)') FROM connections
         WHERE ts_start >= ?1 GROUP BY 3 ORDER BY 1 DESC LIMIT ?2", cutoff, top)?;
    table(&c, "HASSH fingerprints (connections, IPs, hassh, a banner)",
        "SELECT COUNT(*), COUNT(DISTINCT ip), hassh, MAX(client_version) FROM connections
         WHERE ts_start >= ?1 AND hassh IS NOT NULL GROUP BY hassh ORDER BY 1 DESC LIMIT ?2", cutoff, top)?;
    Ok(())
}

pub fn summary(db: &Path, since: &str) -> Result<()> {
    let c = crate::db::open_ro(db)?;
    let cutoff = since_cutoff(since)?;
    let (conns, ips, tries): (i64, i64, i64) = c.query_row(
        "SELECT COUNT(*), COUNT(DISTINCT ip), COALESCE(SUM(attempts), 0) FROM connections WHERE ts_start >= ?1",
        [cutoff],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    let top_user: Option<String> = c
        .query_row(
            "SELECT username FROM attempts WHERE ts >= ?1 GROUP BY username ORDER BY COUNT(*) DESC LIMIT 1",
            [cutoff],
            |r| r.get(0),
        )
        .ok();
    let top_cc: Option<String> = c
        .query_row(
            "SELECT h.country FROM connections c JOIN hosts h ON h.ip = c.ip WHERE c.ts_start >= ?1
             AND h.country IS NOT NULL GROUP BY h.country ORDER BY COUNT(DISTINCT c.ip) DESC LIMIT 1",
            [cutoff],
            |r| r.get(0),
        )
        .ok();
    let last: Option<i64> = c.query_row("SELECT MAX(ts_start) FROM connections", [], |r| r.get(0)).ok().flatten();
    let ago = last.map(|t| format!("{} min ago", (crate::now() - t) / 60)).unwrap_or_else(|| "never".into());
    println!(
        "sshtrap {since}: {conns} connections, {ips} IPs, {tries} attempts; top user {}, top country {}; last connection {ago}",
        top_user.unwrap_or_else(|| "-".into()),
        top_cc.unwrap_or_else(|| "-".into()),
    );
    Ok(())
}

pub fn ip(db: &Path, addr: &str) -> Result<()> {
    let c = crate::db::open_ro(db)?;
    let host = c.query_row(
        "SELECT rdns, asn, as_name, prefix, country, registry, datetime(enriched_at, 'unixepoch', 'localtime')
         FROM hosts WHERE ip = ?1",
        [addr],
        |r| {
            Ok(format!(
                "rdns {}\nAS {} {} ({}), prefix {}, country {}\nlooked up {}",
                r.get::<_, Option<String>>(0)?.unwrap_or_else(|| "-".into()),
                r.get::<_, Option<String>>(1)?.unwrap_or_else(|| "?".into()),
                r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                r.get::<_, Option<String>>(5)?.unwrap_or_default(),
                r.get::<_, Option<String>>(3)?.unwrap_or_else(|| "?".into()),
                r.get::<_, Option<String>>(4)?.unwrap_or_else(|| "?".into()),
                r.get::<_, String>(6)?,
            ))
        },
    );
    println!("{addr}");
    match host {
        Ok(s) => println!("{s}"),
        Err(_) => println!("(no lookup yet)"),
    }
    let (n, first, last, tries): (i64, Option<String>, Option<String>, i64) = c.query_row(
        "SELECT COUNT(*), datetime(MIN(ts_start), 'unixepoch', 'localtime'), datetime(MAX(ts_start), 'unixepoch', 'localtime'),
                COALESCE(SUM(attempts), 0) FROM connections WHERE ip = ?1",
        [addr],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
    )?;
    println!("{n} connections, {tries} attempts, first {}, last {}", first.unwrap_or_default(), last.unwrap_or_default());

    let mut st = c.prepare(
        "SELECT COUNT(*), COALESCE(client_version, '(nothing sent)'), COALESCE(hassh, '-'), MAX(kexinit) FROM connections
         WHERE ip = ?1 GROUP BY 2, 3 ORDER BY 1 DESC LIMIT 5",
    )?;
    let clients = st.query_map([addr], |r| {
        Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, Option<String>>(3)?))
    })?;
    println!("\nClients");
    for cl in clients {
        let (n, v, hassh, kex) = cl?;
        println!("  {n:>5}  {v}  hassh {hassh}");
        if let Some(k) = kex {
            for line in k.lines() {
                println!("         {line}");
            }
        }
    }

    let mut st = c.prepare(
        "SELECT datetime(ts, 'unixepoch', 'localtime'), method, username, COALESCE(password, key_type || ' ' || key_fp, '')
         FROM attempts WHERE ip = ?1 ORDER BY ts DESC LIMIT 50",
    )?;
    let rows = st.query_map([addr], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, String>(3)?))
    })?;
    println!("\nLatest attempts");
    for row in rows {
        let (t, m, u, p) = row?;
        println!("  {t}  {m:<20}  {u}  {p}");
    }
    Ok(())
}

pub fn recent(db: &Path, count: usize) -> Result<()> {
    let c = crate::db::open_ro(db)?;
    let mut st = c.prepare(
        "SELECT datetime(a.ts, 'unixepoch', 'localtime'), a.ip, COALESCE(h.country, '?'), a.method, a.username,
                COALESCE(a.password, a.key_type || ' ' || a.key_fp, '')
         FROM attempts a LEFT JOIN hosts h ON h.ip = a.ip ORDER BY a.ts DESC, a.id DESC LIMIT ?1",
    )?;
    let rows = st.query_map([count as i64], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, String>(4)?,
            r.get::<_, String>(5)?,
        ))
    })?;
    for row in rows {
        let (t, ip, cc, m, u, p) = row?;
        println!("{t}  {ip:<15} {cc:<2}  {m:<20}  {u}  {p}");
    }
    Ok(())
}
