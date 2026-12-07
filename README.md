# sshtrap

A small Rust SSH honeypot I wrote because my public server was getting around 700 automated SSH login attempts a day even with key-only auth. I moved the real `sshd` onto WireGuard/Tailscale, pointed public port 22 at this inside an unprivileged container, and logged everything that tried to get in.

It doesn't emulate a shell or let anyone authenticate. It reads whatever the client sends, records the handshake and every login attempt, and rejects every login.

## What it records

For each connection:
- source IP and port, start/end timestamps, and disconnect reason
- the client banner (`SSH-2.0-...`), or a raw byte sample if the scanner didn't actually speak SSH
- the KEXINIT algorithm lists and a [HASSH](https://github.com/salesforce/hassh) fingerprint (MD5 of `kex;enc;mac;comp`), which is much harder for bots to fake than a banner string
- every auth attempt: method, username, password (both `password` and `keyboard-interactive`), or the key type and SHA-256 fingerprint for public key auth

In the background, it enriches each unique source IP via DNS: reverse DNS plus ASN, AS name, prefix, country, and RIR using Team Cymru's DNS service. It never connects back to the scanner itself.

After a failed login it leaves all auth methods open so bots keep trying (capped at 6 attempts per connection with a 1.5 s delay per rejection). Hard limits are 256 concurrent connections, 8 per IP, and 120 s max lifetime. Rows older than 180 days are pruned automatically.

## Running it

```bash
cargo test
cargo build --release
```

Run it on a non-privileged port inside an isolated container or sandbox, then DNAT public port 22 to it:

```bash
sshtrap serve --listen 0.0.0.0:2222 --db /var/lib/sshtrap/trap.db --key /var/lib/sshtrap/host.key
```

If you have a health checker probing the port, pass `--ignore-ip <addr>` so it doesn't pollute your logs.

Query the database with the built-in CLI:

```bash
sshtrap report                  # last 24h summary: IPs, countries, ASNs, users, passwords, keys, HASSH
sshtrap report --since 7d -n 20
sshtrap summary                 # one-line stats
sshtrap recent -n 50
sshtrap ip 192.0.2.10           # full history for one source IP
```

## Notes from running it live

Over the first 6 days exposed on a Hetzner box, it logged 138,600+ connections from 3,298 unique IPs (roughly 18k to 29k connections per day) while sitting at about 30 MB of RAM and a 26 MB SQLite file.

A few things stood out:
- Roughly 45% of all traffic came from a single `/24` in AS198364 running a Go SSH client with the same HASSH fingerprint (`0a07365c...`).
- Credential lists clearly track current self-hosting trends. Alongside the usual `root`/`admin` noise, I saw hundreds of tries for `claude` (`claude123`), `ollama`, `solana`, `validator`, and provider-specific passwords like `Hetzner2025!` and `Hetzner2026!`.
- Only 102 public-key attempts showed up across the whole 6 days, and none of them were interesting.

One quick ops note if you stick this in a tiny LXC container: `sshtrap` itself happily runs in ~30 MB of RAM, but 256 MB total for the container isn't enough for `apt` upgrades (dpkg OOMed once). 512 MB was fine.

Full write-up (alongside my isolated CAPEv2 malware lab): [security-writeups/capev2-sandbox-and-sshtrap.md](https://github.com/mpea3/security-writeups/blob/main/capev2-sandbox-and-sshtrap.md).
