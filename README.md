# NetWatch — network change monitoring

NetWatch watches a LAN for **changes**: new devices, devices disappearing, IP changes,
ports opening/closing, and services changing on the same port. It is intentionally
small: Python 3.9+ standard library only, with [nmap](https://nmap.org/) as the one
external binary.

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
| `netwatch serve` | Serve `events.json`, `changelog.json`, `latest.json` on 127.0.0.1:9876 |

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

Dashboard rows: **Status Summary** (devices, ports, unresolved, scan age, devices-by-type), **Change Detection** (events by type with red/orange/yellow severities, drift %, baseline age, unresolved > 24h), **Network Health** (blackbox-exporter latency/probe success + DHCP pool gauge — *placeholder queries, adapt to your exporter*), **Traffic & Security** (bandwidth, top talkers, port-scan counter — *placeholders*), **Change Log** (Infinity tables reading `http://127.0.0.1:9876/events.json` and `/changelog.json`).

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
