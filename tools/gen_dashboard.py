#!/usr/bin/env python3
"""One-off generator for grafana/netwatch-dashboard.json (run from repo root)."""
import json

PROM = {"type": "prometheus", "uid": "${DS_PROMETHEUS}"}
INF = {"type": "yesoreyeram-infinity-datasource", "uid": "${DS_INFINITY}"}


def target(expr, ref, legend=None, instant=False):
    t = {
        "datasource": PROM,
        "editorMode": "code",
        "expr": expr,
        "refId": ref,
        "range": not instant,
        "instant": instant,
        "legendFormat": legend or "__auto",
    }
    return t


def panel(pid, ptype, title, x, y, w, h, targets, unit=None, desc=None,
          overrides=None, options=None, fieldConfig=None, grid=None):
    p = {
        "id": pid,
        "type": ptype,
        "title": title,
        "description": desc or "",
        "datasource": targets[0]["datasource"] if targets else PROM,
        "gridPos": {"h": h, "w": w, "x": x, "y": y},
        "targets": targets,
        "fieldConfig": {
            "defaults": {
                "unit": unit,
                "custom": (fieldConfig or {}),
            },
            "overrides": overrides or [],
        },
        "options": options if options is not None else {"legend": {"show": True}, "tooltip": {"mode": "multi"}},
    }
    if grid:
        p["options"].update(grid)
    return p


def stat_options():
    return {
        "colorMode": "value",
        "graphMode": "area",
        "justifyMode": "auto",
        "orientation": "auto",
        "reduceOptions": {"calcs": ["lastNotNull"], "fields": "", "values": False},
        "textMode": "auto",
        "wideLayout": True,
    }


def table_options():
    return {
        "showHeader": True,
        "cellHeight": "sm",
        "footer": {"show": False, "reducer": ["sum"], "countRows": False, "fields": ""},
    }


def row(pid, title, y, panels, collapse=False):
    return {
        "id": pid,
        "type": "row",
        "title": title,
        "collapsed": collapse,
        "gridPos": {"h": 1, "w": 24, "x": 0, "y": y},
        "panels": panels,
    }


def event_color_override(name, color):
    return {
        "matcher": {"id": "byName", "options": name},
        "properties": [
            {"id": "color", "value": {"mode": "fixed", "fixedColor": color}},
        ],
    }


panels = []
pid = 1

# Row 1 - Status Summary
r1 = [
    panel(pid := pid + 1, "stat", "Devices", 0, 1, 5, 4,
          [target("netwatch_devices_total", "A", "devices")], unit="short", options=stat_options()),
    panel(pid := pid + 1, "stat", "Open ports", 5, 1, 5, 4,
          [target("netwatch_open_ports_total", "A", "ports")], unit="short", options=stat_options()),
    panel(pid := pid + 1, "stat", "Unresolved events", 10, 1, 5, 4,
          [target("netwatch_unresolved_events", "A")], unit="short", desc="Change-log entries awaiting authorization.",
          options=stat_options()),
    panel(pid := pid + 1, "stat", "Last scan age", 15, 1, 4, 4,
          [target("time() - netwatch_last_scan_timestamp", "A")], unit="s", desc="Seconds since the last successful scan. Sustained growth means the timer is broken.",
          options=stat_options()),
    panel(pid := pid + 1, "piechart", "Devices by type", 19, 1, 5, 4,
          [target("netwatch_devices_by_type", "A", "{{type}}")],
          options={"legend": {"displayMode": "list", "placement": "right", "show": True},
                   "pieType": "pie", "tooltip": {"mode": "single", "sort": "none"}}),
]
panels.append(row(pid := pid + 1, "Status Summary", 0, r1))

# Row 2 - Change Detection
red_orange_yellow = [
    event_color_override("port_opened", "red"),
    event_color_override("new_service", "red"),
    event_color_override("new_device", "orange"),
    event_color_override("device_gone", "orange"),
    event_color_override("ip_changed", "yellow"),
    event_color_override("port_closed", "yellow"),
    event_color_override("host_down", "orange"),
    event_color_override("host_recovered", "yellow"),
]
r2 = [
    panel(pid := pid + 1, "timeseries", "Events by type", 0, 5, 12, 6,
          [target('netwatch_events{type=~"port_opened|new_service|new_device|device_gone|ip_changed|port_closed|host_down|host_recovered"}',
                  "A", "{{type}}")],
          unit="short", overrides=red_orange_yellow,
          desc="Change events from the most recent scan, by type."),
    panel(pid := pid + 1, "stat", "Baseline drift %", 12, 5, 4, 3,
          [target("netwatch_baseline_drift_percent", "A")], unit="percent",
          desc="Share of baseline devices gone or changed in the last scan.",
          options=stat_options()),
    panel(pid := pid + 1, "stat", "Baseline age", 16, 5, 4, 3,
          [target("time() - netwatch_baseline_timestamp", "A")], unit="s",
          desc="Seconds since the baseline was last promoted.", options=stat_options()),
    panel(pid := pid + 1, "stat", "Unresolved > 24h", 20, 5, 4, 3,
          [target("netwatch_unresolved_events_older_24h", "A")], unit="short",
          desc="Unresolved change-log entries older than 24 hours.", options=stat_options()),
]
panels.append(row(pid := pid + 1, "Change Detection", 5, r2))

# Row 3 - Network Health (placeholder queries, documented)
r3 = [
    panel(pid := pid + 1, "timeseries", "Probe latency (blackbox exporter)", 0, 12, 8, 5,
          [target('probe_duration_seconds{job="blackbox", instance="192.168.1.1"} * 1000', "A", "{{instance}}")],
          unit="ms",
          desc="PLACEHOLDER: requires the Prometheus blackbox exporter scraping your gateway. Adjust job/instance labels."),
    panel(pid := pid + 1, "stat", "Probe success", 8, 12, 4, 5,
          [target('probe_success{job="blackbox", instance="192.168.1.1"}', "A")],
          unit="short",
          desc="PLACEHOLDER: 1 = gateway reachable, 0 = down (blackbox exporter).",
          options=stat_options()),
    panel(pid := pid + 1, "gauge", "DHCP pool usage", 12, 12, 6, 5,
          [target('dhcp_pool_used / dhcp_pool_total * 100', "A")], unit="percent",
          desc="PLACEHOLDER: export DHCP pool usage (e.g. from your router or a dhcpd exporter) as dhcp_pool_used / dhcp_pool_total, then adapt this query."),
    panel(pid := pid + 1, "stat", "Gateway latency (ICMP)", 18, 12, 6, 5,
          [target('probe_duration_seconds{job="blackbox", module="icmp", instance="192.168.1.1"} * 1000', "A", "gateway")],
          unit="ms", desc="PLACEHOLDER: ICMP latency to the gateway via the blackbox exporter.",
          options=stat_options()),
]
panels.append(row(pid := pid + 1, "Network Health", 12, r3))

# Row 4 - Traffic & Security (placeholders)
r4 = [
    panel(pid := pid + 1, "timeseries", "Bandwidth (gateway up/down)", 0, 18, 8, 5,
          [target('rate(ifHCInOctets{instance="192.168.1.1"}[5m]) * 8', "A", "in"),
           target('rate(ifHCOutOctets{instance="192.168.1.1"}[5m]) * 8', "B", "out")],
          unit="bps",
          desc="PLACEHOLDER: requires an SNMP exporter on your gateway. Adapt instance/interface labels."),
    panel(pid := pid + 1, "table", "Top talkers", 8, 18, 8, 5,
          [target('topk(10, sum by (src_ip) (increase(firewall_bytes_total[1h])))', "A")],
          desc="PLACEHOLDER: requires per-host traffic metrics (e.g. from a router/firewall exporter). Adapt to your exporter's metric names."),
    panel(pid := pid + 1, "stat", "Port-scan attempts (1h)", 16, 18, 8, 5,
          [target('increase(port_scan_attempts_total[1h])', "A")], unit="short",
          desc="PLACEHOLDER: feed a port_scan_attempts_total counter from your firewall/IDS (Suricata, pfSense, OPNsense) and adapt the query.",
          options=stat_options()),
]
panels.append(row(pid := pid + 1, "Traffic & Security", 18, r4))

# Row 5 - Change Log (Infinity datasource over netwatch serve)
r5 = [
    panel(pid := pid + 1, "table", "Events (last scan)", 0, 24, 12, 7,
          [{
              "datasource": INF,
              "queryType": "json",
              "source": "url",
              "url": "http://127.0.0.1:9876/events.json",
              "format": "table",
              "root_selector": "",
              "refId": "A",
          }],
          desc="Served by `netwatch serve` (loopback only) from data/events.json."),
    panel(pid := pid + 1, "table", "Change log (last 200 entries)", 12, 24, 12, 7,
          [{
              "datasource": INF,
              "queryType": "json",
              "source": "url",
              "url": "http://127.0.0.1:9876/changelog.json",
              "format": "table",
              "root_selector": "",
              "refId": "A",
          }],
          desc="Served by `netwatch serve` (loopback only) from data/changelog.json."),
]
panels.append(row(pid := pid + 1, "Change Log", 24, r5))

# Row 6 - DNS & DHCP Security (netwatch sniff; metrics from data/netwatch_dns.prom)
r6 = [
    panel(pid := pid + 1, "stat", "Rogue DHCP servers", 0, 32, 6, 4,
          [target("netwatch_dhcp_rogue_servers", "A")], unit="short",
          desc="Cumulative rogue DHCP servers detected by netwatch sniff (config: sniff.allowed_dhcp_servers).",
          options=stat_options()),
    panel(pid := pid + 1, "stat", "DNS NXDOMAIN ratio", 6, 32, 6, 4,
          [target("netwatch_dns_nxdomain_ratio", "A")], unit="percentunit",
          desc="Share of DNS responses that were NXDOMAIN in the last sniff window. Sustained high ratios can indicate tunneling or malware.",
          options=stat_options()),
    panel(pid := pid + 1, "timeseries", "DNS queries (per window)", 12, 32, 6, 4,
          [target("netwatch_dns_queries_total", "A", "queries"),
           target("netwatch_dns_txt_queries_total", "B", "TXT")],
          unit="short",
          desc="DNS query volume from the last sniff window. TXT volume spikes are a classic tunneling signal."),
    panel(pid := pid + 1, "stat", "Known DHCP clients", 18, 32, 6, 4,
          [target("netwatch_dhcp_clients", "A")], unit="short",
          desc="MAC addresses seen in DHCP DISCOVER/REQUEST (persisted in data/dhcp_leases.json).",
          options=stat_options()),
    panel(pid := pid + 1, "table", "Top DNS clients (last window)", 0, 36, 12, 6,
          [{
              "datasource": INF,
              "queryType": "json",
              "source": "url",
              "url": "http://127.0.0.1:9876/dns.json",
              "format": "table",
              "root_selector": "dns_clients",
              "refId": "A",
          }],
          desc="Per-client DNS stats from data/dns.json, served by `netwatch serve`. High unique-domain counts with long labels are tunneling indicators."),
    panel(pid := pid + 1, "table", "DNS tunnel suspects (latest events)", 12, 36, 12, 6,
          [{
              "datasource": INF,
              "queryType": "json",
              "source": "url",
              "url": "http://127.0.0.1:9876/events.json",
              "format": "table",
              "root_selector": "",
              "refId": "A",
          }],
          desc="Latest scan/sniff events; filter Event = dns_tunnel_suspected for tunneling alarms."),
]
panels.append(row(pid := pid + 1, "DNS & DHCP Security", 32, r6))

# Row 7 - Infrastructure & Agents
r7 = [
    panel(pid := pid + 1, "stat", "SNMP devices polled", 0, 33, 6, 4,
          [target("netwatch_snmp_devices_polled", "A")], unit="short", desc="SNMP v2c targets that answered the last poll.",
          options=stat_options()),
    panel(pid := pid + 1, "timeseries", "SNMP device health score", 6, 33, 9, 4,
          [target("netwatch_snmp_device_health", "A", "{{host}} ({{sys_name}})")], unit="short",
          desc="0-100 proprietary health score per SNMP device (poll success, interface errors, discards, stale counters).",
          fieldConfig={"min": 0, "max": 100}),
    panel(pid := pid + 1, "timeseries", "Interface throughput (bps)", 15, 33, 9, 4,
          [target("netwatch_snmp_interface_bps", "A", "{{host}} {{interface}} {{direction}}")], unit="bps",
          desc="Per-interface in/out rate computed from ifInOctets/ifOutOctets deltas.",
          fieldConfig={"min": 0}),
    panel(pid := pid + 1, "timeseries", "NetFlow talkers under scan score", 0, 37, 8, 5,
          [target("netwatch_flow_talker_score", "A", "{{src_ip}}")], unit="short",
          desc="Proprietary per-talker scan score (distinct ports/hosts, single-packet and tiny flow share). High = port-scanner-like export pattern.",
          fieldConfig={"min": 0, "max": 100}),
    panel(pid := pid + 1, "stat", "Agents registered", 8, 37, 4, 5,
          [target("netwatch_agents_total", "A")], unit="short", desc="Host agents registered with netwatch serve.",
          options=stat_options()),
    panel(pid := pid + 1, "stat", "Agents down", 12, 37, 4, 5,
          [target("netwatch_agents_down", "A")], unit="short", desc="Agents silent past down_after_misses x interval.",
          options=stat_options(),
          fieldConfig={"thresholds": {"mode": "absolute", "steps": [
              {"color": "green", "value": None}, {"color": "red", "value": 1}]}}),
    panel(pid := pid + 1, "timeseries", "Agent CPU %", 16, 37, 4, 5,
          [target("netwatch_agent_cpu_percent", "A", "{{agent}}")], unit="percent",
          fieldConfig={"min": 0, "max": 100}),
    panel(pid := pid + 1, "timeseries", "Agent memory / disk %", 20, 37, 4, 5,
          [target("netwatch_agent_memory_percent", "A", "mem {{agent}}"),
           target("netwatch_agent_disk_percent", "B", "disk {{agent}}")], unit="percent",
          fieldConfig={"min": 0, "max": 100}),
]
panels.append(row(pid := pid + 1, "Infrastructure & Agents", 40, r7))

# Row 8 - Threat Detection
red_only = [
    event_color_override("port_scan_suspected", "red"),
    event_color_override("syn_flood_suspected", "red"),
    event_color_override("aggressive_probe_suspected", "red"),
    event_color_override("flow_port_scan_suspected", "red"),
    event_color_override("icmp_sweep_suspected", "orange"),
    event_color_override("tls_cert_expired", "orange"),
    event_color_override("tls_cert_expiring", "yellow"),
    event_color_override("tls_cert_changed", "orange"),
    event_color_override("agent_down", "orange"),
]
r8 = [
    panel(pid := pid + 1, "timeseries", "Security events by type", 0, 41, 12, 6,
          [target("sum by (type) (netwatch_events{type=~\"port_scan_suspected|syn_flood_suspected|aggressive_probe_suspected|icmp_sweep_suspected|flow_port_scan_suspected|dns_tunnel_suspected\"})", "A", "{{type}}")],
          unit="short", desc="Threat events detected by the sniff-based ThreatMonitor, NetFlow talker scoring and DNS-tunnel heuristics.",
          overrides=red_only),
    panel(pid := pid + 1, "stat", "Tracked threat sources", 12, 41, 5, 6,
          [target("netwatch_sec_tracked_sources", "A")], unit="short",
          desc="Source IPs currently tracked by the passive threat monitor window.", options=stat_options()),
    panel(pid := pid + 1, "table", "Threat & TLS events (latest)", 17, 41, 7, 6,
          [{
              "datasource": INF,
              "queryType": "json",
              "source": "url",
              "url": "http://127.0.0.1:9876/events.json",
              "format": "table",
              "root_selector": "",
              "refId": "A",
          }],
          desc="Latest events; filter Event = port_scan_suspected, syn_flood_suspected, aggressive_probe_suspected, icmp_sweep_suspected, tls_cert_*, agent_down."),
]
panels.append(row(pid := pid + 1, "Threat Detection", 47, r8))

dashboard = {
    "uid": "netwatch-change",
    "title": "NetWatch - Network Change Monitor",
    "description": "Network change monitoring driven by netwatch: device/port changes, drift, and the authorization backlog. Rows 3-4 use placeholder queries (blackbox exporter, SNMP/firewall) - adapt them to your environment.",
    "schemaVersion": 39,
    "version": 1,
    "editable": True,
    "graphTooltip": 1,
    "refresh": "1m",
    "time": {"from": "now-24h", "to": "now"},
    "timezone": "browser",
    "tags": ["netwatch", "network", "change-monitoring"],
    "templating": {
        "list": [
            {
                "name": "DS_PROMETHEUS",
                "label": "Prometheus datasource",
                "type": "datasource",
                "query": "prometheus",
                "current": {},
                "hide": 0,
                "refresh": 1,
            },
            {
                "name": "DS_INFINITY",
                "label": "Infinity datasource",
                "type": "datasource",
                "query": "yesoreyeram-infinity-datasource",
                "current": {},
                "hide": 0,
                "refresh": 1,
            },
        ]
    },
    "annotations": {"list": []},
    "links": [],
    "panels": panels,
}

with open("grafana/netwatch-dashboard.json", "w", encoding="utf-8") as fh:
    json.dump(dashboard, fh, indent=2)
    fh.write("\n")
print("wrote grafana/netwatch-dashboard.json with %d top-level panels" % len(panels))
