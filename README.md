# NetWatch — network change monitoring

NetWatch watches a LAN for **changes**: new devices, devices disappearing, IP changes,
ports opening/closing, and services changing on the same port. On top of that it does
network device monitoring (SNMP), NetFlow collection, passive threat detection (port
scans, SYN floods, aggressive probes, DNS tunneling), TLS certificate/JA3 tracking,
and agent-based host monitoring — all with Python 3.9+ standard library only and
[nmap](https://nmap.org/) as the one external binary.

Core loop:

```
discover → snapshot → diff vs baseline → change log → authorize → promote new baseline
```

The first scan establishes nothing by itself: you review what was found, decide it is
all expected, and **promote** that snapshot to the baseline. From then on every scan is
diffed against the baseline and anything unexpected lands in the change log, where you
authorize (or reject) each event. When the authorized changes are the new normal, you
promote the latest snapshot again.

## Install

Requirements: Python 3.9+, `nmap` on PATH, root (or CAP_NET_RAW) for ARP discovery.

```bash
git clone <this repo> && cd netwatch
python3 -m venv .venv
.venv/bin/pip install -e .          # add ".[dev]" for pytest
.venv/bin/netwatch --version
```

nmap:

```bash
sudo apt install nmap        # Debian/Ubuntu
sudo dnf install nmap        # Fedora
brew install nmap            # macOS
```

Copy and edit the config:

```bash
cp config.example.json config.json   # set "network" to your CIDR
```

## First run

```bash
.venv/bin/netwatch scan                       # discovery + port scan, no baseline yet
less data/report.md                           # review what is on your network
.venv/bin/netwatch baseline promote data/snapshots/<scan_id>.json
```

Once a baseline exists, subsequent `netwatch scan` runs diff against it and log events.

## Everyday commands

| Command | Purpose |
| --- | --- |
| `netwatch scan [--target CIDR] [--no-log]` | Full scan: snapshot, diff, host-down state, log, metrics, report |
| `netwatch diff data/snapshots/<id>.json` | Re-diff any snapshot against the baseline |
| `netwatch baseline show` | Show the current baseline and its metadata |
| `netwatch baseline promote data/snapshots/<id>.json` | Promote a snapshot to the new baseline |
| `netwatch log list [--limit N]` | Recent change-log entries |
| `netwatch log unresolved` | Entries awaiting a decision |
| `netwatch log authorize EVENT_ID --authorized yes --note "my laptop"` | Authorize an event |
| `netwatch log authorize EVENT_ID --authorized no --note "unexpected"` | Reject it |
| `netwatch report` | Regenerate `data/report.md` from the latest snapshot |
| `netwatch serve` | Serve `events.json`, `changelog.json`, `latest.json`, `dns.json` on 127.0.0.1:9876 |
| `netwatch sniff [--interface IF] [--duration S]` | Passive DNS/DHCP monitor with DNS-tunneling detection (Linux, root) |
| `netwatch snmp` | Poll SNMP v2c devices: health score, interface rates, up/down events |
| `netwatch flow [--duration S]` | Collect NetFlow v5 on UDP/2055 and score talkers for scan patterns |
| `netwatch-agent` | Host agent: reports CPU/memory/disk/load to `netwatch serve` (token-authenticated) |

## Data layout (`data/`, git-ignored)

| Path | Contents |
| --- | --- |
| `data/snapshots/<scan_id>.json` | One immutable snapshot per scan (`<scan_id>` = UTC `YYYYMMDDTHHMMSSZ`) |
| `data/baseline.json` | Promoted snapshot + `baseline_metadata` (`promoted_at`, `promoted_from`) |
| `data/state.json` | Consecutive-miss counters for host-down detection |
| `data/change_log.jsonl` | Append-only change log, one JSON event per line |
| `data/report.md` | Human-readable markdown report of the latest scan |
| `data/netwatch.prom` | Prometheus textfile metrics |
| `data/events.json`, `data/changelog.json`, `data/latest.json` | Grafana-friendly JSON, served by `netwatch serve` |
| `data/last_scan.txt` | Scan id of the most recent scan |
| `data/dns.json` | DNS/DHCP stats from the last sniff window (served by `netwatch serve`) |
| `data/netwatch_dns.prom` | DNS/DHCP Prometheus metrics from the sniffer |
| `data/dhcp_leases.json` | MAC → IP/hostname/server map learned from DHCP |
| `data/netwatch_sec.prom` | Threat-monitor metrics (`netwatch_sec_suspects`, `netwatch_sec_tracked_sources`) |
| `data/snmp.json`, `data/snmp_state.json` | Last SNMP poll per device + state used for rate deltas and up/down logic |
| `data/netwatch_snmp.prom` | SNMP metrics: device health score, interface bps, devices polled |
| `data/flow.json`, `data/netwatch_flow.prom` | NetFlow window stats, top talkers, per-talker scan scores |
| `data/tls.json`, `data/tls_certs.json`, `data/tls_fp.json` | Certificate observations/state and known JA3 fingerprints |
| `data/agents.json`, `data/netwatch_agents.prom` | Registered host agents and their gauges |

All JSON writes are atomic (`tempfile` + `os.replace`), so a crash mid-scan never
corrupts the baseline or the log.

## Events and severities

| Event | Severity | Meaning |
| --- | --- | --- |
| `new_device` | medium | Device not in the baseline |
| `device_gone` | medium | Baseline device absent from this scan |
| `ip_changed` | medium | Same device (same MAC) with a different IP |
| `port_opened` | high | Port now open that was closed/absent |
| `port_closed` | low | Port no longer open |
| `new_service` | high | Same port now answering with a different service |
| `host_down` | medium | Device missed for N consecutive scans (`host_down_after_checks`, default 2) |
| `host_recovered` | low | Previously-down device seen again |
| `dns_tunnel_suspected` | high | DNS traffic matching tunneling heuristics (score >= `sniff.dns_tunnel.min_score`) |
| `dns_nxdomain_surge` | medium | NXDOMAIN share of DNS responses above threshold |
| `dhcp_rogue_server` | high | DHCP OFFER/ACK from a server not in `sniff.allowed_dhcp_servers` |
| `dhcp_new_client` | low | MAC seen in DHCP DISCOVER/REQUEST for the first time |
| `port_scan_suspected` | high | Source hit the passive threat score (sniffed TCP/UDP/ICMP) |
| `syn_flood_suspected` | high | >= `sniff.sec.syn_flood_packets` SYNs to one host:port with no handshake |
| `aggressive_probe_suspected` | high | Xmas/FIN/null/ACK/SYN-FIN probe packets above `sniff.sec.probe_packets` |
| `icmp_sweep_suspected` | medium | Echo requests to >= `sniff.sec.icmp_sweep_hosts` distinct hosts |
| `flow_port_scan_suspected` | high | NetFlow talker matched the flow scan score (>= `flow.thresholds.scan_points`) |
| `flow_volume_spike` | medium | Window octets > `volume_spike_factor` × mean of previous windows |
| `flow_new_exporter` | low | NetFlow exporter seen for the first time |
| `snmp_device_down` | medium | SNMP target stopped answering |
| `snmp_device_recovered` | low | SNMP target answering again |
| `tls_cert_expired` | high | Certificate on a scanned device with 443 open is past `notAfter` |
| `tls_cert_expiring` | medium | Certificate expires within `tls.cert_warning_days` (default 30) |
| `tls_cert_changed` | medium | Certificate SHA-256 differs from the last observation (rotation) |
| `tls_new_fingerprint` | low | JA3 client fingerprint never seen before (from sniffed TLS handshakes) |
| `agent_registered` | low | Host agent reported for the first time |
| `agent_down` | medium | Agent silent for > `agent.down_after_misses` × `agent.interval_seconds` |
| `agent_recovered` | low | Previously-silent agent reported again |

Change-log entries look like:

```json
{"id": "evt-20240101T120000Z-1", "timestamp": "...", "scan_id": "...",
 "event": "port_opened", "severity": "high",
 "device": {"key": "aa:bb:cc:dd:ee:01", "mac": "...", "ip": "...", "hostname": "...", "device_type": "..."},
 "details": {"port": 22, "protocol": "tcp", "service": "ssh"},
 "authorized": null, "note": ""}
```

Device identity is the MAC when known, otherwise the IP. Device types come from
`device_type_overrides` (by MAC or IP), then the `mac_prefix_types` OUI map, else
`unknown`.

## Prometheus + Grafana

`netwatch scan` writes `data/netwatch.prom` (textfile format — point Node Exporter's
`textfile_collector` or a `pushgateway`-style scrape at it, or serve it yourself):

- `netwatch_last_scan_timestamp`, `netwatch_scan_duration_seconds`
- `netwatch_devices_total`, `netwatch_devices_by_type{type}`, `netwatch_open_ports_total`
- `netwatch_device_open_ports{ip,mac,hostname}`
- `netwatch_events{type}`, `netwatch_baseline_drift_percent`
- `netwatch_baseline_timestamp`, `netwatch_unresolved_events`, `netwatch_unresolved_events_older_24h`

Importing the dashboard:

1. Install the [Infinity datasource plugin](https://grafana.com/grafana/plugins/yesoreyeram-infinity-datasource/) and have a Prometheus datasource.
2. Start `netwatch serve` (loopback-only on `127.0.0.1:9876`; keep it on the same host as Grafana, or tunnel — it deliberately never binds a public interface).
3. Grafana → Dashboards → Import → `grafana/netwatch-dashboard.json`, select your Prometheus and Infinity datasources for the `DS_PROMETHEUS` / `DS_INFINITY` variables.

Dashboard rows: **Status Summary** (devices, ports, unresolved, scan age, devices-by-type), **Change Detection** (events by type with red/orange/yellow severities, drift %, baseline age, unresolved > 24h), **Network Health** (blackbox-exporter latency/probe success + DHCP pool gauge — *placeholder queries, adapt to your exporter*), **Traffic & Security** (bandwidth, top talkers, port-scan counter — *placeholders*), **Change Log** (Infinity tables reading `http://127.0.0.1:9876/events.json` and `/changelog.json`), **DNS & DHCP Security** (DNS tunnel score, per-client DNS stats, tunnel suspects), **Infrastructure & Agents** (SNMP health scores and interface bps, NetFlow talker scores, agent up/down + CPU/memory/disk gauges), **Threat Detection** (security events by type, tracked threat sources, threat/TLS event table).

## DNS & DHCP monitoring (`netwatch sniff`)

`netwatch sniff` captures traffic passively on one interface (Linux `AF_PACKET`,
**requires root/CAP_NET_RAW**) and watches DNS (UDP/53) and DHCP (UDP/67/68):

```bash
sudo netwatch sniff --interface eth0                # until Ctrl+C
sudo netwatch sniff --interface eth0 --duration 3600
```

Every `window_seconds` (default 300) it flushes per-client statistics to
`data/dns.json` + `data/netwatch_dns.prom`, appends events to the change log,
and exports them via OTel. DNS-tunneling detection scores each client per
window from these signals:

| Signal | Points | Config key |
| --- | --- | --- |
| Longest DNS label >= threshold (default 45) | +30 | `label_length_threshold` |
| Label entropy >= 3.5 (base32/hex-encoded data) | +25 | `entropy_threshold` |
| >= 50 unique subdomains in one window | +20 | `unique_subdomains` |
| >= 20 TXT queries in one window | +15 | `txt_queries` |
| NXDOMAIN ratio >= 0.5 | +10 | `nxdomain_ratio` |
| Qname length >= 100 | +10 | - |

Score >= `min_score` (default 60) emits `dns_tunnel_suspected` (high) with the
score, reasons, sample qname, and per-signal counts. DHCP checks:

- `dhcp_rogue_server` (high): OFFER/ACK whose server identifier (option 54) is
  not in `sniff.allowed_dhcp_servers`. Leave the list empty to run in
  learn-only mode first, then pin your real DHCP server(s).
- `dhcp_new_client` (low): MAC never seen before (persisted in
  `data/dhcp_leases.json`).

Caveats: encrypted DNS (DoH/DoT) is invisible to a passive sniffer — for real
coverage, point clients at a local resolver (or block outbound UDP/53 except
from it) so all plaintext DNS crosses one interface you can sniff. Tune
thresholds iteratively: busy networks will need higher `unique_subdomains`
and `txt_queries` values.

## OpenTelemetry export

Netwatch speaks **OTLP/HTTP JSON** with zero dependencies (no OTel SDK): change
events become OTel log records (`netwatch.event`, `netwatch.device.*`
attributes, severity mapped high→ERROR / medium→WARN / low→INFO), scan and
sniff statistics become gauge metrics, and each scan emits a span.

```json
"otel": {
  "enabled": true,
  "endpoint": "http://127.0.0.1:4318",
  "service_name": "netwatch",
  "headers": {}
}
```

No observability stack yet? The fastest all-in-one:

```bash
docker run --rm -p 3000:3000 -p 4317:4317 -p 4318:4318 grafana/otel-lgtm
```

That single container (Grafana + Loki + Tempo + Prometheus) accepts OTLP on
4318 and gives you log views of every netwatch event, metric dashboards, and
trace for each scan — then swap the endpoint for Grafana Cloud or your
corporate collector later (use `headers` for ingestion auth).

Exports are fail-quiet: an unreachable collector logs one stderr warning and
monitoring continues.

## Network device monitoring (`netwatch snmp`)

Polls SNMP v2c devices (routers, switches, firewalls, printers) with a
dependency-free BER/ASN.1 client — no net-snmp binaries needed:

```json
"snmp": {
  "targets": [{"host": "192.168.1.1", "community": "public"}],
  "timeout_seconds": 2.0, "retries": 1, "port": 161
}
```

Each poll reads `sysDescr`/`sysName`/`sysUpTime` and walks the `ifTable`
(interface descriptions, speed, operational status, errors, discards, octet
counters). Octet deltas between polls become in/out bps rates.

**Proprietary device health score (0–100):** starts at 100; −40 if no
interface is operationally up, −30 when the interface error ratio exceeds 1%.
(−15 above 0.1%), −20 when `sysUpTime` freezes between polls (device rebooted
silently or the SNMP agent wedged), 0 when the poll fails. Score and per-
interface rates land in `data/netwatch_snmp.prom`; poll failures emit
`snmp_device_down` (medium) and recovery emits `snmp_device_recovered` (low).

Use read-only SNMP communities and prefer ACL-limited ones; SNMPv2c is
plaintext on the wire — keep it inside the management VLAN.

## NetFlow collection (`netwatch flow`)

A UDP/2055 NetFlow v5 collector. Point your router/switch export at it:

```json
"flow": {
  "listen_host": "127.0.0.1", "port": 2055, "window_seconds": 300,
  "thresholds": {"scan_distinct_ports": 30, "scan_points": 60,
                 "distinct_hosts": 25, "volume_spike_factor": 5.0, "min_windows": 3}
}
```

**Proprietary per-talker scan score (0–100)**, evaluated every window:

| Signal | Points |
| --- | --- |
| ≥ `scan_distinct_ports` distinct destination ports | +30 |
| ≥ `distinct_hosts` distinct destination hosts | +20 |
| ≥ 10 flows with < 1.3 packets/flow (single-packet flows) | +20 |
| ≥ 10 flows with < 80 bytes/flow (tiny flows) | +15 |

Score ≥ `scan_points` emits `flow_port_scan_suspected` (high) with the reasons
and sampled ports. Windows also emit `flow_volume_spike` (medium) when traffic
exceeds `volume_spike_factor` × the mean of previous windows, and
`flow_new_exporter` (low) for unseen exporters. `netwatch flow` needs no root:
only the UDP listen port. If you run it on a privileged port (<1024), use
`systemd` socket activation or a firewall redirect instead of running as root.

## Threat detection (passive, inside `netwatch sniff`)

The sniffer's `ThreatMonitor` scores every source IP per window from sniffed
TCP flags, UDP, and ICMP:

| Signal | Points | Event (severity) |
| --- | --- | --- |
| ≥ `scan_distinct_ports` distinct dst ports | +30 | `port_scan_suspected` (high) |
| ≥ 10 SYNs with zero SYN-ACKs back | +25 | `port_scan_suspected` (high) |
| ≥ `scan_distinct_hosts` distinct dst hosts | +15 | `port_scan_suspected` (high) |
| ≥ `probe_packets` Xmas/FIN/null/ACK/SYN-FIN probes | +20 | `aggressive_probe_suspected` (high) |
| ≥ `syn_flood_packets` SYNs to one host:port | — | `syn_flood_suspected` (high) |
| Echo requests to ≥ `icmp_sweep_hosts` hosts | — | `icmp_sweep_suspected` (medium) |

Scores ≥ `sniff.sec.min_score` (default 60) fire with named reasons and raw
counts. Legitimate traffic (SYN + SYN-ACK handshakes) contributes nothing.
All thresholds live under `sniff.sec` — lower `syn_flood_packets` on small
links, raise `scan_distinct_ports` on busy NAT gateways. Detection is passive:
it sees only traffic crossing the sniffed interface, and switched networks
limit unicast visibility (mirrored/span ports give full coverage).

## TLS monitoring (`netwatch tls-*` via `netwatch scan`)

Two layers, both without intercepting traffic:

- **Certificates (scan-driven):** every device with TCP/443 open is probed;
  expiry (`tls_cert_expired` high, `tls_cert_expiring` medium within
  `tls.cert_warning_days`) and rotation (`tls_cert_changed` medium, SHA-256 of
  the DER differs from last time) are recorded in `data/tls.json`.
- **JA3 fingerprints (passive, from the sniffer):** TLS ClientHello messages
  crossing the sniffed interface are hashed into JA3 MD5 fingerprints; unknown
  ones emit `tls_new_fingerprint` (low). A stable fleet has a small fingerprint
  set — new JA3 values are a cheap beacon/malware indicator.

**Scope honesty:** this is *not* SSL inspection — nothing is decrypted. You get
metadata (certificates, handshake fingerprints), which catches expiry,
rotation, and known-bad client fingerprints without breaking privacy or
breaking TLS 1.3. Full decryption requires a MITM proxy with a deployed root
CA (mitmproxy / Palo Alto / Fortinet style) — out of scope by design.

## Alerts & notifications (`notifications`)

Every event that lands in the change log can also be pushed out to notification
channels. Add a `notifications` section to `config.json`:

```json
"notifications": {
  "enabled": true,
  "severity_floor": "high",
  "cooldown_seconds": 300,
  "quiet_hours": {"start": "23:00", "end": "07:00"},
  "sinks": [
    {"type": "webhook", "url": "https://hooks.slack.com/services/YOURS"},
    {"type": "email", "smtp_host": "smtp.example.com", "smtp_port": 587,
     "username": "alerts@example.com", "password": "...",
     "from_addr": "netwatch@example.com", "to_addrs": ["ops@example.com"]},
    {"type": "telegram", "bot_token": "...", "chat_id": "..."},
    {"type": "ntfy", "topic": "your-private-topic", "token": ""}
  ]
}
```

| Key | Meaning |
| --- | --- |
| `severity_floor` | Minimum severity to send: `low`, `medium`, or `high` (default `high`) |
| `cooldown_seconds` | Per event+device dedup window; repeat alerts for the same thing are suppressed (default 300) |
| `quiet_hours` | `null` or `{"start": "23:00", "end": "07:00"}`; suppresses sends in that wall-clock window (overnight windows supported). Events are still logged, just not pushed |
| `state_path` | Cooldown state file in `data/` (`notify_state.json`) |

Sink types:

- **webhook** — POSTs `{title, body, severity}` as JSON to any URL. Works with
  Slack (Incoming Webhooks), Discord, Microsoft Teams, Mattermost, and anything
  else accepting JSON. Extra `headers` are merged in (use for bot tokens).
- **email** — SMTP with STARTTLS (default on, port 587); set `username` only if
  your server requires auth.
- **telegram** — `bot_token` from @BotFather, `chat_id` of the target chat; push
  to your phone.
- **ntfy** — pushes to `server/topic` (self-hosted ntfy or ntfy.sh) with
  severity-mapped priority; optional bearer `token`.

Dispatch hooks into every producer — scan diffs, host-down, sniff security and
DNS/DHCP events, NetFlow scan detection, SNMP up/down, TLS certificate events,
and agent health — so one config covers all alerting. Every send failure is
logged on stderr once and never breaks monitoring. **Secrets note:** SMTP
passwords, bot tokens, and webhook URLs live in `config.json` — keep it
root-readable (`chmod 600`) and never commit it (only `config.example.json` is
in git).

Alternative with zero code: since all events already flow to Loki via OTel and
to Prometheus as metrics, Grafana Alerting / Alertmanager can page the same
sinks off those datasources once you run a real stack.

## Agent-based infrastructure monitoring (`netwatch-agent`)

A stdlib-only host agent for servers/VMs (Linux `/proc` today; run it
anywhere Python 3.9+ runs):

```bash
netwatch-agent   # reads config.json: agent.endpoint, agent.token, agent.interval_seconds
```

It POSTs CPU %, memory %, disk %, load, and uptime to `netwatch serve` at
`/agent/ingest` every `interval_seconds` (default 60), authenticated with
`X-NetWatch-Token` (set `agent.token` — **change the default `change-me`**).
The server is loopback-only; agents on other hosts reach it over an SSH tunnel
or a reverse proxy that you put auth in front of.

**Proprietary agent staleness:** an agent silent for more than
`down_after_misses` × `interval_seconds` emits `agent_down` (medium); first-
sight agents emit `agent_registered` (low) and returns emit
`agent_recovered` (low). Gauges (`netwatch_agent_cpu_percent`,
`netwatch_agent_memory_percent`, `netwatch_agent_disk_percent`, load) are
written to `data/netwatch_agents.prom` per agent.

**Windows/WMI scope:** WMI is a documented non-goal — the DCOM/RPC remoting
stack cannot be implemented sanely with stdlib-only constraints. For Windows
hosts, run `netwatch-agent` under WSL, or expose Windows counters via SNMP and
add the host to `snmp.targets`, or scrape them with a Windows exporter into
Prometheus alongside netwatch.

## Scheduling

### systemd timer (every 6 hours, persistent)

```bash
sudo mkdir -p /opt/netwatch
# put the repo (venv + config.json) in /opt/netwatch
sudo cp deploy/netwatch-scan.sh deploy/netwatch-scan.service deploy/netwatch-scan.timer /opt/netwatch/deploy/
sudo systemctl daemon-reload
sudo systemctl enable --now netwatch-scan.timer
systemctl list-timers netwatch-scan.timer
```

The service is a oneshot running as root (`Persistent=true` catches up missed runs
after downtime).

### cron fallback

```cron
0 */6 * * * root /opt/netwatch/deploy/netwatch-scan.sh >> /var/log/netwatch-scan.log 2>&1
```

## Tuning notes

- **Ports**: keep the scanned port list short (config `scan.ports`); each port adds
  probe time. `-sT` needs no privileges; add `-sS` when running as root if you want SYN
  scans.
- **Noise**: if `device_gone` fires for laptops that sleep, raise
  `host_down_after_checks` or accept `device_gone` events as informational.
- **Severities**: every event severity is configurable under `severity` — tune them to
  how you triage.
- **Log size**: `max_log_events` (default 5000) trims the oldest JSONL entries after
  each append.
- **Type overrides**: pin known devices with `device_type_overrides` by MAC to keep the
  report readable.
- **Threat thresholds**: `sniff.sec.*` and `flow.thresholds.*` are the false-positive
  levers. Start with defaults, review the change log for a week, then tighten. A busy
  NAT gateway or a vulnerability scanner on your network *will* trip scan detection —
  authorize those events with a note or raise the thresholds.

## Design principles

1. **Baseline-first**: nothing alarms until you approve the first snapshot. Trust is
   earned, not assumed.
2. **One event, one record**: every change gets exactly one change-log entry with an
   id you can authorize or reject — decisions are recorded next to the facts.
3. **Diffs over raw data**: snapshots are immutable; all insight comes from comparing
   them, never from reinterpreting raw scan output.
4. **Explain, don't just alarm**: events carry the device, the old/new values, and a
   drift percentage, so the report answers "what changed?" not just "something did".
5. **Tune iteratively**: start with default severities, review the unresolved backlog
   (`netwatch log unresolved`), then adjust severities, ports, and thresholds.

## Development

```bash
.venv/bin/pip install -e .[dev]
.venv/bin/pytest
```

## License

MIT

## Docker & GNS3 appliance

```bash
docker build -t netwatch .
docker run --rm --network host -v $PWD/config.json:/opt/netwatch/config.json:ro \
       -v $PWD/data:/opt/netwatch/data netwatch scan
```

`--network host` (Linux) lets nmap see your real LAN. For GNS3, build the image
once and add it as a Docker node in your topology — netwatch then appears as an
appliance in the lab. In GNS3 node settings, give it a start command of
`scan` (or `serve`) instead of the default `--help`. `netwatch sniff` inside
Docker additionally needs `--cap-add=NET_RAW` and a shared interface.

`docker-compose.yml` starts the full observability stack: Grafana + OTel
receiver (`grafana/otel-lgtm`) plus netwatch serve — set `otel.enabled: true`
in `config.json` and events stream straight into Grafana at
`http://localhost:3000`.

## Continuous integration

`.github/workflows/ci.yml` runs the test suite on Python 3.9 and 3.12 for
every push and pull request, plus a CLI smoke test and JSON fixture
validation.
