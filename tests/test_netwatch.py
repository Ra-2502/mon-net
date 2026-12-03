"""Tests for netwatch: diffing, snapshots, changelog, baseline, host state."""

import json
import os

import pytest

from netwatch import baseline as baseline_mod
from netwatch import changelog, config, diff, snapshot

CONFIG = {
    "device_type_overrides": {"aa:bb:cc:dd:ee:01": "router", "192.168.1.20": "nas"},
    "mac_prefix_types": {"b8:27:eb": "raspberry-pi"},
}


def make_device(key_mac, ip, hostname=None, dtype="unknown", ports=None):
    return {
        "key": key_mac or ip,
        "mac": key_mac,
        "ip": ip,
        "hostname": hostname,
        "device_type": dtype,
        "open_ports": ports or [],
    }


def make_snapshot(devices, scan_id="20240101T000000Z", timestamp="2024-01-01T00:00:00Z"):
    return {
        "scan_id": scan_id,
        "timestamp": timestamp,
        "network": "192.168.1.0/24",
        "devices": devices,
    }


DISCOVERY_XML = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <status state="up" reason="arp-response"/>
    <address addr="192.168.1.1" addrtype="ipv4"/>
    <address addr="AA:BB:CC:DD:EE:01" addrtype="mac" vendor="ExampleCorp"/>
    <hostnames><hostname name="router.lan" type="PTR"/></hostnames>
  </host>
  <host>
    <status state="up" reason="arp-response"/>
    <address addr="192.168.1.20" addrtype="ipv4"/>
    <address addr="B8-27-EB-11-22-33" addrtype="mac" vendor="Raspberry Pi"/>
  </host>
  <host>
    <status state="up" reason="arp-response"/>
    <address addr="192.168.1.30" addrtype="ipv4"/>
  </host>
</nmaprun>
"""

PORT_SCAN_XML = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <status state="up"/>
    <address addr="192.168.1.1" addrtype="ipv4"/>
    <hostnames><hostname name="router.lan" type="PTR"/></hostnames>
    <ports>
      <port protocol="tcp" portid="22"><state state="open"/><service name="ssh" method="table" conf="3"/></port>
      <port protocol="tcp" portid="80"><state state="closed"/><service name="http" method="table" conf="3"/></port>
      <port protocol="tcp" portid="443"><state state="open"/><service name="https" method="table" conf="3"/></port>
    </ports>
  </host>
</nmaprun>
"""


# --- config ------------------------------------------------------------------

def test_config_deep_merge_over_defaults():
    merged = config.deep_merge(
        config.DEFAULTS,
        {"network": "10.0.0.0/24", "scan": {"ports": [80]}, "host_down_after_checks": 3},
    )
    assert merged["network"] == "10.0.0.0/24"
    assert merged["scan"]["ports"] == [80]
    assert merged["scan"]["nmap_binary"] == "nmap"
    assert merged["host_down_after_checks"] == 3
    assert merged["serve"]["host"] == "127.0.0.1"
    assert config.DEFAULTS["network"] == "192.168.1.0/24"


# --- MAC normalization ------------------------------------------------------

def test_normalize_mac():
    assert snapshot.normalize_mac("AA-BB-CC-DD-EE-FF") == "aa:bb:cc:dd:ee:ff"
    assert snapshot.normalize_mac("AABBCCDDEEFF") is None
    assert snapshot.normalize_mac("") is None
    assert snapshot.normalize_mac(None) is None
    assert snapshot.normalize_mac("00:11:22:33:44:55") == "00:11:22:33:44:55"


# --- nmap XML parsing -------------------------------------------------------

def test_parse_discovery_xml():
    hosts = snapshot.parse_discovery(DISCOVERY_XML)
    assert len(hosts) == 3
    assert hosts[0] == {
        "ip": "192.168.1.1",
        "mac": "aa:bb:cc:dd:ee:01",
        "hostname": "router.lan",
        "vendor": "ExampleCorp",
    }
    assert hosts[1]["mac"] == "b8:27:eb:11:22:33"
    assert hosts[1]["hostname"] is None
    assert hosts[2]["mac"] is None


def test_parse_port_scan_xml():
    result = snapshot.parse_port_scan(PORT_SCAN_XML)
    ports = result["192.168.1.1"]["ports"]
    assert result["192.168.1.1"]["hostname"] == "router.lan"
    assert [p["port"] for p in ports] == [22, 443]
    assert ports[0] == {"port": 22, "protocol": "tcp", "service": "ssh"}


# --- snapshot building ------------------------------------------------------

def test_build_snapshot_overrides_sorting_and_ports():
    hosts = snapshot.parse_discovery(DISCOVERY_XML)
    port_results = snapshot.parse_port_scan(PORT_SCAN_XML)
    port_results["192.168.1.20"] = {
        "hostname": None,
        "ports": [
            {"port": 8080, "protocol": "tcp", "service": "http-proxy"},
            {"port": 22, "protocol": "tcp", "service": "ssh"},
        ],
    }
    snap = snapshot.build_snapshot("192.168.1.0/24", hosts, port_results, CONFIG)
    keys = [d["key"] for d in snap["devices"]]
    assert keys == sorted(keys)
    by_key = {d["key"]: d for d in snap["devices"]}
    router = by_key["aa:bb:cc:dd:ee:01"]
    assert router["device_type"] == "router"
    assert [p["port"] for p in router["open_ports"]] == [22, 443]
    nas = by_key["b8:27:eb:11:22:33"]
    assert nas["ip"] == "192.168.1.20"
    assert nas["device_type"] == "nas"
    assert [p["port"] for p in nas["open_ports"]] == [22, 8080]
    assert by_key["192.168.1.30"]["device_type"] == "unknown"


def test_build_snapshot_ip_identity_when_no_mac():
    hosts = [{"ip": "192.168.1.30", "mac": None, "hostname": None, "vendor": None}]
    snap = snapshot.build_snapshot("192.168.1.0/24", hosts, {}, CONFIG)
    assert snap["devices"][0]["key"] == "192.168.1.30"
    assert snap["devices"][0]["mac"] is None


# --- diff events -------------------------------------------------------------

def test_diff_new_device():
    old = make_snapshot([make_device("aa:bb:cc:dd:ee:01", "192.168.1.1")])
    new = make_snapshot(
        [
            make_device("aa:bb:cc:dd:ee:01", "192.168.1.1"),
            make_device("aa:bb:cc:dd:ee:02", "192.168.1.2", hostname="laptop"),
        ]
    )
    events = diff.diff_snapshots(old, new)
    assert [e["event"] for e in events] == ["new_device"]
    assert events[0]["severity"] == "medium"
    assert events[0]["device"]["hostname"] == "laptop"


def test_diff_device_gone():
    old = make_snapshot(
        [make_device("aa:bb:cc:dd:ee:01", "192.168.1.1"), make_device("aa:bb:cc:dd:ee:02", "192.168.1.2")]
    )
    new = make_snapshot([make_device("aa:bb:cc:dd:ee:01", "192.168.1.1")])
    events = diff.diff_snapshots(old, new)
    assert [e["event"] for e in events] == ["device_gone"]
    assert events[0]["device"]["key"] == "aa:bb:cc:dd:ee:02"


def test_diff_ip_changed():
    old = make_snapshot([make_device("aa:bb:cc:dd:ee:02", "192.168.1.2")])
    new = make_snapshot([make_device("aa:bb:cc:dd:ee:02", "192.168.1.5")])
    events = diff.diff_snapshots(old, new)
    assert [e["event"] for e in events] == ["ip_changed"]
    assert events[0]["details"] == {"old_ip": "192.168.1.2", "new_ip": "192.168.1.5"}


def test_diff_port_opened():
    old = make_snapshot([make_device("aa:bb:cc:dd:ee:02", "192.168.1.2")])
    new = make_snapshot(
        [make_device("aa:bb:cc:dd:ee:02", "192.168.1.2", ports=[{"port": 22, "protocol": "tcp", "service": "ssh"}])]
    )
    events = diff.diff_snapshots(old, new)
    assert [e["event"] for e in events] == ["port_opened"]
    assert events[0]["severity"] == "high"
    assert events[0]["details"]["port"] == 22
    assert events[0]["details"]["service"] == "ssh"


def test_diff_port_closed():
    old = make_snapshot(
        [make_device("aa:bb:cc:dd:ee:02", "192.168.1.2", ports=[{"port": 22, "protocol": "tcp", "service": "ssh"}])]
    )
    new = make_snapshot([make_device("aa:bb:cc:dd:ee:02", "192.168.1.2")])
    events = diff.diff_snapshots(old, new)
    assert [e["event"] for e in events] == ["port_closed"]
    assert events[0]["severity"] == "low"
    assert events[0]["details"]["port"] == 22


def test_diff_new_service():
    old = make_snapshot(
        [make_device("aa:bb:cc:dd:ee:02", "192.168.1.2", ports=[{"port": 8080, "protocol": "tcp", "service": "http"}])]
    )
    new = make_snapshot(
        [make_device("aa:bb:cc:dd:ee:02", "192.168.1.2", ports=[{"port": 8080, "protocol": "tcp", "service": "http-proxy"}])]
    )
    events = diff.diff_snapshots(old, new)
    assert [e["event"] for e in events] == ["new_service"]
    assert events[0]["severity"] == "high"
    assert events[0]["details"]["old_service"] == "http"
    assert events[0]["details"]["new_service"] == "http-proxy"


def test_diff_no_change():
    device = make_device("aa:bb:cc:dd:ee:02", "192.168.1.2", ports=[{"port": 22, "protocol": "tcp", "service": "ssh"}])
    old = make_snapshot([device])
    new = make_snapshot([dict(device)])
    assert diff.diff_snapshots(old, new) == []


# --- summarize and drift -----------------------------------------------------

def test_summarize_and_drift_75_percent():
    devices = [
        make_device("aa:bb:cc:dd:ee:%02d" % i, "192.168.1.%d" % i) for i in range(1, 5)
    ]
    old = make_snapshot(devices)
    new = make_snapshot(
        [
            devices[0],
            make_device("aa:bb:cc:dd:ee:02", "192.168.1.2", ports=[{"port": 22, "protocol": "tcp", "service": "ssh"}]),
            make_device("aa:bb:cc:dd:ee:03", "192.168.1.9"),
        ]
    )
    summary = diff.summarize(new)
    assert summary["devices_total"] == 3
    assert summary["open_ports_total"] == 1
    assert summary["devices_by_type"] == {"unknown": 3}
    events = diff.diff_snapshots(old, new)
    assert diff.drift_percent(old, new, events) == 75.0


# --- changelog ---------------------------------------------------------------

@pytest.fixture()
def log_env(tmp_path):
    return str(tmp_path / "change_log.jsonl")


def _two_events(scan_id):
    return [
        {"event": "new_device", "severity": "medium", "device": {"key": "aa:bb:cc:dd:ee:02", "mac": "aa:bb:cc:dd:ee:02", "ip": "192.168.1.2", "hostname": None, "device_type": "unknown"}, "details": {}},
        {"event": "port_opened", "severity": "high", "device": {"key": "aa:bb:cc:dd:ee:01", "mac": "aa:bb:cc:dd:ee:01", "ip": "192.168.1.1", "hostname": None, "device_type": "router"}, "details": {"port": 22, "protocol": "tcp", "service": "ssh"}},
    ]


def test_changelog_append_authorize(log_env):
    created = changelog.append(log_env, _two_events("20240101T000000Z"), "20240101T000000Z")
    assert [e["id"] for e in created] == ["evt-20240101T000000Z-1", "evt-20240101T000000Z-2"]
    assert created[0]["authorized"] is None
    updated = changelog.update(log_env, "evt-20240101T000000Z-1", True, note="my laptop")
    assert updated["authorized"] is True
    assert updated["note"] == "my laptop"
    entries = changelog.read(log_env)
    assert len(entries) == 2
    assert entries[0]["authorized"] is True
    assert changelog.unresolved(log_env)[0]["id"] == "evt-20240101T000000Z-2"


def test_changelog_trim(log_env):
    events = [
        {"event": "new_device", "severity": "medium", "device": {"key": "k%d" % i, "mac": None, "ip": "10.0.0.%d" % i, "hostname": None, "device_type": "unknown"}, "details": {}}
        for i in range(5)
    ]
    changelog.append(log_env, events, "20240101T000000Z", max_events=3)
    entries = changelog.read(log_env)
    assert len(entries) == 3
    assert entries[-1]["id"] == "evt-20240101T000000Z-5"
    assert entries[0]["id"] == "evt-20240101T000000Z-3"


def test_changelog_unresolved_older_than(log_env, tmp_path):
    from datetime import datetime, timedelta, timezone

    now = datetime.now(timezone.utc)
    old_ts = (now - timedelta(hours=30)).strftime("%Y-%m-%dT%H:%M:%SZ")
    fresh_ts = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    changelog.append(log_env, _two_events("20240101T000000Z"), "20240101T000000Z")
    entries = changelog.read(log_env)
    entries[0]["timestamp"] = old_ts
    entries[1]["timestamp"] = fresh_ts
    changelog.write(entries, log_env)
    stale = changelog.unresolved_older_than(log_path=log_env, now=now)
    assert [e["id"] for e in stale] == ["evt-20240101T000000Z-1"]


# --- baseline / host-down state ----------------------------------------------

def test_host_down_after_two_misses_then_recovered():
    device = make_device("aa:bb:cc:dd:ee:02", "192.168.1.2", hostname="laptop")
    baseline = make_snapshot([device])
    state = {"devices": {}}
    empty = make_snapshot([])

    events, state = baseline_mod.host_state_events(state, baseline, empty, threshold=2)
    assert events == []

    events, state = baseline_mod.host_state_events(state, baseline, empty, threshold=2)
    assert [e["event"] for e in events] == ["host_down"]
    assert events[0]["severity"] == "medium"
    assert events[0]["details"]["consecutive_misses"] == 2

    events, state = baseline_mod.host_state_events(state, baseline, empty, threshold=2)
    assert events == []

    events, state = baseline_mod.host_state_events(state, baseline, make_snapshot([device]), threshold=2)
    assert [e["event"] for e in events] == ["host_recovered"]
    assert events[0]["severity"] == "low"


def test_baseline_promote_metadata(tmp_path):
    snap = make_snapshot([make_device("aa:bb:cc:dd:ee:01", "192.168.1.1")], scan_id="20240101T000000Z")
    snap_path = tmp_path / "20240101T000000Z.json"
    snap_path.write_text(json.dumps(snap), encoding="utf-8")
    data_dir = str(tmp_path / "data")
    baseline = baseline_mod.promote(snap, data_dir, source_path=str(snap_path))
    assert baseline["baseline_metadata"]["promoted_from"] == str(snap_path)
    assert baseline["baseline_metadata"]["promoted_at"].endswith("Z")
    loaded = baseline_mod.load_baseline(data_dir)
    assert loaded["devices"][0]["key"] == "aa:bb:cc:dd:ee:01"
    assert os.path.exists(baseline_mod.baseline_path(data_dir))


# --- OTLP export --------------------------------------------------------------

def test_otlp_export_logs_and_metrics(tmp_path):
    import json as _json
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from netwatch.otel import OTLPExporter

    received = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", 0))
            received.append((self.path, _json.loads(self.rfile.read(length))))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"{}")

        def log_message(self, fmt, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        exporter = OTLPExporter({
            "otel": {"enabled": True, "endpoint": "http://127.0.0.1:%d" % server.server_port}
        })
        ok = exporter.export_logs([{
            "event": "port_opened", "severity": "high",
            "device": {"mac": "aa:bb:cc:dd:ee:01", "ip": "192.168.1.1"},
            "details": {"port": 22}, "scan_id": "s1", "timestamp": "2024-01-01T00:00:00Z",
        }])
        assert ok
        path, payload = received[0]
        assert path == "/v1/logs"
        record = payload["resourceLogs"][0]["scopeLogs"][0]["logRecords"][0]
        assert record["severityNumber"] == 17
        assert record["severityText"] == "ERROR"
        attr_keys = {a["key"] for a in record["attributes"]}
        assert "netwatch.event" in attr_keys and "netwatch.device.mac" in attr_keys

        assert exporter.export_metrics([("netwatch_devices_total", 3, None)])
        assert received[-1][0] == "/v1/metrics"
        metric = received[-1][1]["resourceMetrics"][0]["scopeMetrics"][0]["metrics"][0]
        assert metric["name"] == "netwatch_devices_total"
        assert metric["gauge"]["dataPoints"][0]["asDouble"] == 3.0
    finally:
        server.shutdown()


def test_otlp_disabled_and_fail_quiet(tmp_path):
    from netwatch.otel import OTLPExporter

    off = OTLPExporter({"otel": {"enabled": False}})
    assert off.export_logs([{"event": "new_device", "severity": "low", "device": {}, "details": {}}]) is False
    broken = OTLPExporter({"otel": {"enabled": True, "endpoint": "http://127.0.0.1:1", "timeout_seconds": 1}})
    assert broken.export_logs([{"event": "new_device", "severity": "low", "device": {}, "details": {}}]) is False


# --- DNS / DHCP sniffing ------------------------------------------------------

def _udp4_frame(src_mac, dst_mac, src_ip, dst_ip, sport, dport, payload):
    import socket as pysocket
    import struct

    eth = bytes.fromhex(dst_mac.replace(":", "")) + bytes.fromhex(src_mac.replace(":", "")) + struct.pack(">H", 0x0800)
    udp = struct.pack(">HHHH", sport, dport, 8 + len(payload), 0) + payload
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0,
                     pysocket.inet_aton(src_ip), pysocket.inet_aton(dst_ip))
    return eth + ip + udp


def _dns_query(name, qtype=1):
    import struct

    q = b"".join(bytes([len(l)]) + l.encode() for l in name.split(".")) + b"\x00" + struct.pack(">HH", qtype, 1)
    return struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + q


def _dns_response(name, rcode=0, qtype=1):
    import struct

    q = b"".join(bytes([len(l)]) + l.encode() for l in name.split(".")) + b"\x00" + struct.pack(">HH", qtype, 1)
    return struct.pack(">HHHHHH", 0x1234, 0x8180 | rcode, 1, 0, 0, 0) + q


def _dhcp_packet(msg_type, chaddr_mac, server_id=None, requested_ip="192.168.1.50", siaddr="0.0.0.0"):
    import socket as pysocket
    import struct

    mac = bytes.fromhex(chaddr_mac.replace(":", ""))
    bootp = struct.pack(">BBBBIHH", 1, 1, 6, 0, 0x12345678, 0, 0)
    bootp += pysocket.inet_aton("0.0.0.0") + pysocket.inet_aton("0.0.0.0")
    bootp += pysocket.inet_aton(siaddr) + pysocket.inet_aton("0.0.0.0")
    bootp += mac + b"\x00" * 10 + b"\x00" * 64 + b"\x00" * 128 + b"\x63\x82\x53\x63"
    opts = bytes([53, 1, msg_type])
    if server_id:
        opts += bytes([54, 4]) + pysocket.inet_aton(server_id)
    opts += bytes([50, 4]) + pysocket.inet_aton(requested_ip) + bytes([255])
    return bootp + opts


def _monitor(tmp_path, allowed=("192.168.1.1",)):
    from netwatch import sniff as sniff_mod

    config = {
        "data_dir": str(tmp_path),
        "max_log_events": 1000,
        "sniff": {"allowed_dhcp_servers": list(allowed), "window_seconds": 300},
    }
    return sniff_mod.DNSDHCPMonitor(config, log_path=str(tmp_path / "change_log.jsonl"))


def test_parse_dns_query_and_response():
    from netwatch import sniff as sniff_mod

    query = sniff_mod.parse_dns(_dns_query("www.example.com"))
    assert query["qr"] == 0 and query["qname"] == "www.example.com" and query["qtype"] == 1
    response = sniff_mod.parse_dns(_dns_response("www.example.com", rcode=3))
    assert response["qr"] == 1 and response["rcode"] == 3


def test_shannon_entropy_ordering():
    from netwatch import sniff as sniff_mod

    assert sniff_mod.shannon_entropy("aaaaaaaa") < sniff_mod.shannon_entropy("a7f3b9c2e1")


def test_dns_tunnel_suspected(tmp_path):
    monitor = _monitor(tmp_path)
    label = "a7f3b9c2e1d4f8a6b5c3d2e1f0a9b8c7d6e5f4a3b2c1d0e9f8a7"
    for i in range(60):
        frame = _udp4_frame(
            "aa:bb:cc:00:00:05", "aa:bb:cc:00:00:01",
            "10.0.0.5", "192.168.1.1", 40000, 53,
            _dns_query("%s.b%02d.evil.com" % (label, i), qtype=16),
        )
        monitor.handle_frame(frame)
    events, stats = monitor.evaluate(flush=True)
    tunnels = [e for e in events if e["event"] == "dns_tunnel_suspected"]
    assert len(tunnels) == 1
    details = tunnels[0]["details"]
    assert details["score"] >= 60
    assert details["device" if False else "parent_domain"].endswith("evil.com")
    assert "long_labels" in " ".join(details["reasons"])
    assert stats["dns"]["queries"] == 60
    assert stats["dns"]["txt"] == 60


def test_dns_normal_traffic_not_flagged(tmp_path):
    monitor = _monitor(tmp_path)
    for i in range(15):
        frame = _udp4_frame(
            "aa:bb:cc:00:00:06", "aa:bb:cc:00:00:01",
            "10.0.0.6", "192.168.1.1", 40001, 53,
            _dns_query("host%d.example.com" % i),
        )
        monitor.handle_frame(frame)
    events, stats = monitor.evaluate(flush=True)
    assert not [e for e in events if e["event"] == "dns_tunnel_suspected"]
    assert stats["dns"]["queries"] == 15
    assert stats["dns"]["nxdomain_ratio"] == 0


def test_dhcp_rogue_server_and_new_client(tmp_path):
    monitor = _monitor(tmp_path)
    monitor.handle_frame(_udp4_frame(
        "aa:bb:cc:00:00:09", "ff:ff:ff:ff:ff:ff",
        "0.0.0.0", "255.255.255.255", 68, 67,
        _dhcp_packet(1, "aa:bb:cc:00:00:09"),
    ))
    frame = _udp4_frame(
        "0a:09:09:09:09:09", "ff:ff:ff:ff:ff:ff",
        "10.9.9.9", "192.168.1.255", 67, 68,
        _dhcp_packet(5, "aa:bb:cc:00:00:09", server_id="10.9.9.9"),
    )
    monitor.handle_frame(frame)
    events, stats = monitor.evaluate(flush=True)
    assert any(e["event"] == "dhcp_rogue_server" and e["details"]["server_id"] == "10.9.9.9" for e in events)
    assert any(e["event"] == "dhcp_new_client" and e["device"]["mac"] == "aa:bb:cc:00:00:09" for e in events)
    monitor.persist(stats)
    assert (tmp_path / "dhcp_leases.json").exists()


def test_dhcp_allowed_server_not_rogue(tmp_path):
    monitor = _monitor(tmp_path)
    frame = _udp4_frame(
        "0a:0b:0c:0d:0e:0f", "ff:ff:ff:ff:ff:ff",
        "192.168.1.1", "192.168.1.255", 67, 68,
        _dhcp_packet(5, "aa:bb:cc:00:00:10", server_id="192.168.1.1"),
    )
    monitor.handle_frame(frame)
    events, stats = monitor.evaluate(flush=True)
    assert not [e for e in events if e["event"] == "dhcp_rogue_server"]
    assert stats["dhcp"]["acks"] == 1
