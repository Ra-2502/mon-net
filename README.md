# NetWatch — network change monitoring

NetWatch watches a LAN for **changes**: new devices appearing, devices disappearing, IP changes, ports opening or closing, and services changing on a port you already knew about. It also does device monitoring (SNMP), NetFlow collection, passive threat detection (port scans, SYN floods, aggressive probes, DNS tunneling), TLS certificate/JA3 tracking, and agent-based host monitoring.

Built with Python 3.9+ standard library only; [nmap](https://nmap.org/) is the one external binary. 19 pytest tests cover the diff engine, change log, and CLI.

Core loop:

```
discover → snapshot → diff vs baseline → change log → authorize → promote new baseline
```

## Why a baseline-first design

Network monitoring tools that alert on everything get ignored. NetWatch inverts that: the first scan establishes nothing by itself. You review what was found, confirm it is all expected, and **promote** that snapshot to the baseline. Only after that does every new scan get diffed against the baseline, so every alert is a *real* change instead of the whole network being "an alert".

## How the diff engine works

1. Each scan produces a normalized **snapshot**: one record per host (IP, MAC, hostname if resolvable) with the set of open ports and the service banner on each. Normalizing at scan time means the diff never depends on nmap output formatting.
2. Diffing is a plain set comparison per host, which produces six event types:
   - `new_device`: host in current scan but not in baseline
   - `device_gone`: host in baseline but not in current scan
   - `ip_changed`: same MAC, different IP (a DHCP device that moved)
   - `port_opened` / `port_closed`: port appears or disappears on a known host
   - `new_service`: same port, but the service banner changed (worth looking at: something was replaced or upgraded on that port)
3. Each diff also computes a **drift percentage** so you can see at a glance whether a scan was a quiet day or a network-wide event.

Because diffing compares snapshots rather than raw scans, the engine is deterministic and fully unit-testable without running nmap at all — that is what the 19 tests cover.

## How baselines work

- `netwatch baseline promote data/snapshots/<snapshot>.json` copies a snapshot to the baseline with metadata (who promoted it, when, from which snapshot).
- **Host down does not mean device gone.** A machine that misses a few scans is not automatically a `device_gone` alert. NetWatch tracks consecutive misses per host and only reports `device_gone` after N misses in a row; `device_recovered` clears it when the host reappears. N is configurable, so a laptop that sleeps at night does not page you.
- When authorized changes *are* the new normal, promote the latest snapshot again. The baseline is meant to move; the change log is the record of why.

## Change log

Every diff event lands in an **append-only JSONL change log** — events are never edited or deleted, only marked. From the CLI you can `authorize` or `reject` each event (rejected events are recorded, not silently dropped), query events unresolved for more than 24 hours, and trim old entries. The append-only design means you can always answer "what changed on this network last Tuesday?" from the log itself.

## Outputs

- **Markdown report** after each scan/diff, human-readable summary of current state and changes.
- **Prometheus textfile metrics** for node_exporter's textfile collector.
- **JSON endpoints** (events, changelog, latest snapshot) over a loopback-only HTTP server (`netwatch serve`, binds to `127.0.0.1:9876` — it never listens on all interfaces) for Grafana Infinity panels.
- An **importable Grafana dashboard** ships in `grafana/`.

## Deployment

`deploy/` ships a systemd oneshot unit plus a persistent 6-hour timer, so scans run unattended and survive reboots. Drop both files in `/etc/systemd/system/`, enable the timer, and the change log becomes your network's history.

## CLI

```
netwatch scan        # discovery + port scan
netwatch diff        # compare latest scan vs baseline
netwatch baseline    # promote a snapshot to baseline
netwatch log         # browse / authorize / reject change log entries
netwatch report      # render the Markdown report
netwatch serve       # loopback-only JSON API for Grafana
```

Every subcommand accepts `--config`; default config path is `config.json` (see `config.example.json`).

## Install

Requirements: Python 3.9+, `nmap` on PATH, root (or CAP_NET_RAW) for ARP discovery.

```bash
git clone <this repo> && cd mon-net
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"    # add [dev] for pytest
.venv/bin/netwatch --version
sudo apt install nmap                # Debian/Ubuntu
cp config.example.json config.json   # set "network" to your CIDR
```

## Testing

```bash
.venv/bin/pytest
```

The diff engine and change log are tested against synthetic snapshots, so tests do not need nmap or a network.

## License

MIT (see LICENSE).