"""Tests for netwatch: diffing, snapshots, changelog, baseline, host state."""

import json
import os
import socket
import struct
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone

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


# --- SNMP BER / client --------------------------------------------------------

def _tlv(tag, value):
    if len(value) < 128:
        return bytes([tag, len(value)]) + value
    length = len(value).to_bytes((len(value).bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(length)]) + length + value


def _int(i):
    return _tlv(0x02, i.to_bytes(max(1, (i.bit_length() + 8) // 8), "big"))


def _octets(b):
    return _tlv(0x04, b)


def _snmp_response(oid, value_tag, value_raw, error_status=0, request_id=7):
    from netwatch.snmp import _oid
    varbinds = _tlv(0x30, _oid(oid) + _tlv(value_tag, value_raw))
    pdu = _tlv(0xA2, _int(request_id) + _int(error_status) + _int(0) + _tlv(0x30, varbinds))
    return _tlv(0x30, _int(1) + _octets(b"public") + pdu)


def test_snmp_encode_and_parse_response_roundtrip():
    from netwatch import snmp
    packet = snmp.encode_get("public", ["1.3.6.1.2.1.1.1.0"])
    assert packet[0] == 0x30
    response = _snmp_response("1.3.6.1.2.1.1.5.0", 0x04, b"gw1")
    parsed = dict(snmp.parse_response(response))
    assert parsed["1.3.6.1.2.1.1.5.0"] == "gw1"


def test_snmp_parse_response_error_status_raises():
    from netwatch import snmp
    response = _snmp_response("1.3.6.1.2.1.1.1.0", 0x05, b"", error_status=2)
    with pytest.raises(ValueError, match="error-status=2"):
        snmp.parse_response(response)


def test_snmp_client_get_and_walk_against_responder(tmp_path):
    from netwatch import snmp as snmp_mod

    get_values = {
        snmp_mod.OID_SYS_DESCR: (0x04, b"Linux gw 5.4"),
        snmp_mod.OID_SYS_NAME: (0x04, b"gw1"),
        snmp_mod.OID_SYS_UPTIME: (0x43, b"\x00\x01\xe2\x40"),
    }
    walk_chain = [
        (snmp_mod.OID_IF_TABLE + ".2.1", 0x04, b"eth0"),
        (snmp_mod.OID_IF_TABLE + ".2.2", 0x04, b"eth1"),
        (snmp_mod.OID_IF_TABLE + ".7.1", 0x02, b"\x01"),
        (snmp_mod.OID_IF_TABLE + ".7.2", 0x02, b"\x02"),
    ]
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]

    def responder():
        while True:
            try:
                data, addr = sock.recvfrom(65535)
            except OSError:
                return
            tag, message, _ = snmp_mod._parse_tlv(data)
            _t, _ver, pos = snmp_mod._parse_tlv(message)
            _t, _comm, pos = snmp_mod._parse_tlv(message, pos)
            pdu_tag, pdu, _ = snmp_mod._parse_tlv(message, pos)
            _t, _rid, pos = snmp_mod._parse_tlv(pdu)
            _t, error_status, pos = snmp_mod._parse_tlv(pdu, pos)
            _t, error_index, pos = snmp_mod._parse_tlv(pdu, pos)
            _t, varbinds, _ = snmp_mod._parse_tlv(pdu, pos)
            requested = []
            vpos = 0
            while vpos < len(varbinds):
                _t, vb, vpos = snmp_mod._parse_tlv(varbinds, vpos)
                t, oid_raw, inner = snmp_mod._parse_tlv(vb)
                requested.append(snmp_mod._decode_oid(oid_raw))
            reply = []
            if pdu_tag == 0xA0:
                for oid in requested:
                    vtag, vraw = get_values[oid]
                    reply.append((oid, vtag, vraw))
            else:
                current = requested[0]
                nxt = next((e for e in walk_chain if e[0] > current), None)
                if nxt:
                    reply.append(nxt)
                else:
                    reply.append(("1.3.6.1.2.1.3", 0x05, b""))
            varbind_list = b"".join(
                _tlv(0x30, snmp_mod._oid(oid) + _tlv(vtag, vraw))
                for oid, vtag, vraw in reply
            )
            response_pdu = _tlv(0xA2, _int(1) + _int(0) + _int(0) + _tlv(0x30, varbind_list))
            packet = _tlv(0x30, _int(1) + _octets(b"public") + response_pdu)
            sock.sendto(packet, addr)

    thread = threading.Thread(target=responder, daemon=True)
    thread.start()
    try:
        client = snmp_mod.SNMPClient("127.0.0.1", timeout=1.0, retries=0, port=port)
        system = client.get(list(get_values))
        assert system[snmp_mod.OID_SYS_NAME] == "gw1"
        assert system[snmp_mod.OID_SYS_UPTIME] == 123456
        rows = client.walk(snmp_mod.OID_IF_TABLE)
        assert rows[snmp_mod.OID_IF_TABLE + ".2.1"] == "eth0"
        assert rows[snmp_mod.OID_IF_TABLE + ".7.2"] == 2
    finally:
        sock.close()
        thread.join(timeout=2)


def test_snmp_device_health_score():
    from netwatch import snmp
    assert snmp.device_health_score(False, {}, False) == 0
    up = {"1": {"oper_status": "up", "ifInErrors": 0, "ifOutErrors": 0, "ifInOctets": 10 ** 9, "ifOutOctets": 10 ** 9}}
    assert snmp.device_health_score(True, up, False) == 100
    down_only = {"1": {"oper_status": "down", "ifInErrors": 0, "ifOutErrors": 0, "ifInOctets": 0, "ifOutOctets": 0}}
    assert snmp.device_health_score(True, down_only, False) == 60
    assert snmp.device_health_score(True, up, True) == 80


# --- NetFlow v5 ---------------------------------------------------------------

def _v5_packet(records, exporter_epoch=None):
    header = struct.pack(
        ">HHIIIIBBH",
        5, len(records), 1000, 1700000000, 0, 1, 0, 0, 0,
    )
    body = b""
    for rec in records:
        body += socket.inet_aton(rec["src"]) + socket.inet_aton(rec["dst"])
        body += b"\x00" * 8  # nexthop + input/output ifindex
        body += struct.pack(">II", rec["packets"], rec["octets"])
        body += b"\x00" * 8  # start/stop epoch
        body += struct.pack(">HH", rec.get("sport", 40000), rec["dport"])
        body += b"\x00"  # pad
        body += bytes([rec.get("tcp_flags", 0)])
        body += b"\x00"  # pad
        body += bytes([rec.get("protocol", 6)])
        body += b"\x00" * 4  # tos + src_as + dst_as + mask padding
        body += b"\x00" * 4
    return header + body


def _flow_record(dst, dport, sport=40000, packets=1, octets=60, protocol=6):
    return {"src": "10.0.0.9", "dst": dst, "dport": dport, "sport": sport,
            "packets": packets, "octets": octets, "protocol": protocol}


def test_flow_parse_v5_packet_roundtrip():
    from netwatch import flow
    packet = _v5_packet([_flow_record("10.0.0.1", 22)])
    parsed = flow.parse_v5_packet(packet)
    assert parsed is not None
    header, records = parsed
    assert header["flows"] == 1
    assert records[0]["src_ip"] == "10.0.0.9"
    assert records[0]["dst_ip"] == "10.0.0.1"
    assert records[0]["dst_port"] == 22
    assert records[0]["octets"] == 60
    assert flow.parse_v5_packet(b"\x00\x09" + b"\x00" * 22) is None


def test_flow_talker_scan_score_detects_port_scan(tmp_path):
    from netwatch import flow
    config = {"data_dir": str(tmp_path), "flow": {"thresholds": {}}}
    analyzer = flow.FlowAnalyzer(config)
    records = [
        _flow_record("10.0.0.%d" % (i % 25 + 1), 1000 + i, packets=1, octets=60)
        for i in range(40)
    ]
    analyzer.accept_packet(_v5_packet(records), "10.9.9.1")
    events, stats = analyzer.evaluate(flush=True)
    scans = [e for e in events if e["event"] == "flow_port_scan_suspected"]
    assert len(scans) == 1
    assert scans[0]["device"]["ip"] == "10.0.0.9"
    assert scans[0]["details"]["score"] == 85
    assert "distinct_ports(40)" in scans[0]["details"]["reasons"]
    assert stats["scan_suspects"][0]["src_ip"] == "10.0.0.9"
    assert stats["talker_scores"]["10.0.0.9"] == 85


def test_flow_volume_spike_and_new_exporter(tmp_path):
    from netwatch import flow
    config = {"data_dir": str(tmp_path),
              "flow": {"thresholds": {"min_windows": 1, "volume_spike_factor": 2.0}}}
    analyzer = flow.FlowAnalyzer(config)
    analyzer.accept_packet(_v5_packet([_flow_record("10.0.0.1", 443, octets=1000)]), "10.9.9.1")
    events, _ = analyzer.evaluate(flush=True)
    assert [e["event"] for e in events] == ["flow_new_exporter"]
    analyzer.accept_packet(_v5_packet([_flow_record("10.0.0.1", 443, octets=10000)]), "10.9.9.1")
    events, _ = analyzer.evaluate(flush=True)
    spikes = [e for e in events if e["event"] == "flow_volume_spike"]
    assert len(spikes) == 1
    assert spikes[0]["details"]["factor"] == 10.0
    assert not [e for e in events if e["event"] == "flow_new_exporter"]


# --- ThreatMonitor (passive security) -----------------------------------------

def _sec_config(tmp_path, **overrides):
    sec = {"min_score": 50, "scan_distinct_ports": 10, "syn_flood_packets": 10,
           "probe_packets": 5, "icmp_sweep_hosts": 5}
    sec.update(overrides)
    return {"data_dir": str(tmp_path), "sniff": {"sec": sec}}


FIN, SYN, RST, PSH, ACK, URG = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20


def test_threat_monitor_port_scan(tmp_path):
    from netwatch import secmon
    monitor = secmon.ThreatMonitor(_sec_config(tmp_path))
    for port in range(1024, 1044):
        monitor.handle_tcp("10.9.9.9", "192.168.1.50", 40000, port, SYN)
    events, stats = monitor.evaluate(flush=True)
    scans = [e for e in events if e["event"] == "port_scan_suspected"]
    assert len(scans) == 1
    assert scans[0]["details"]["score"] >= 50
    assert "syn_no_handshake(20)" in scans[0]["details"]["reasons"]
    assert stats["suspects"][0]["src_ip"] == "10.9.9.9"


def test_threat_monitor_syn_flood(tmp_path):
    from netwatch import secmon
    monitor = secmon.ThreatMonitor(_sec_config(tmp_path))
    for _ in range(12):
        monitor.handle_tcp("10.9.9.9", "192.168.1.50", 40000, 443, SYN)
    events, _ = monitor.evaluate(flush=True)
    floods = [e for e in events if e["event"] == "syn_flood_suspected"]
    assert len(floods) == 1
    assert floods[0]["details"]["syn_packets"] == 12


def test_threat_monitor_aggressive_probes(tmp_path):
    from netwatch import secmon
    monitor = secmon.ThreatMonitor(_sec_config(tmp_path))
    for _ in range(6):
        monitor.handle_tcp("10.9.9.9", "192.168.1.50", 40000, 80, FIN | PSH | URG)
    events, _ = monitor.evaluate(flush=True)
    probes = [e for e in events if e["event"] == "aggressive_probe_suspected"]
    assert len(probes) == 1
    assert "xmas" in probes[0]["details"]["kinds"]


def test_threat_monitor_icmp_sweep_and_clean_source(tmp_path):
    from netwatch import secmon
    monitor = secmon.ThreatMonitor(_sec_config(tmp_path))
    for i in range(1, 7):
        monitor.handle_icmp("10.9.9.9", "192.168.1.%d" % i, 8)
    events, _ = monitor.evaluate(flush=True)
    assert [e["event"] for e in events] == ["icmp_sweep_suspected"]
    clean = secmon.ThreatMonitor(_sec_config(tmp_path))
    clean.handle_tcp("10.0.0.2", "192.168.1.1", 50000, 443, SYN)
    clean.handle_tcp("10.0.0.2", "192.168.1.1", 50000, 443, SYN | ACK)
    events, stats = clean.evaluate(flush=True)
    assert not events
    assert stats["sources"]["10.0.0.2"]["synack"] == 1


# --- TLS / JA3 ----------------------------------------------------------------

def _client_hello_bytes():
    exts = [
        (0x0000, b"\x00\x00\x00"),
        (0x000A, b"\x00\x02\x00\x1d"),
        (0x000B, b"\x01\x00"),
    ]
    ext_blob = b"".join(struct.pack(">HH", t, len(b)) + b for t, b in exts)
    body = (
        b"\x03\x03" + b"\x11" * 32 + b"\x00"
        + struct.pack(">H", 2) + b"\x13\x01"
        + b"\x01\x00"
        + struct.pack(">H", len(ext_blob)) + ext_blob
    )
    hs = b"\x01" + struct.pack(">I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack(">H", len(hs)) + hs


def test_ja3_fingerprint_from_client_hello():
    from netwatch import tlsmon
    result = tlsmon.ja3_from_client_hello(_client_hello_bytes())
    assert result is not None
    ja3_string, ja3_md5 = result
    assert ja3_string == "0303-1301-0,10,11-001d-00"
    assert len(ja3_md5) == 32
    assert tlsmon.ja3_from_client_hello(b"\x17\x03\x03garbage") is None


def test_evaluate_certificate_expiry_and_rotation(tmp_path):
    from netwatch import tlsmon
    config = {"data_dir": str(tmp_path), "tls": {"cert_warning_days": 30}}
    expiring = (datetime.now(timezone.utc) + timedelta(days=10)).strftime("%Y-%m-%dT%H:%M:%SZ")
    healthy = (datetime.now(timezone.utc) + timedelta(days=90)).strftime("%Y-%m-%dT%H:%M:%SZ")
    state = {"certs": {"10.0.0.5": {"sha256": "a" * 64, "not_after": healthy}}}
    events, days = tlsmon.evaluate_certificate(
        config,
        {"host": "10.0.0.5", "sha256": "b" * 64, "not_after": expiring},
        state,
    )
    names = sorted(e["event"] for e in events)
    assert names == ["tls_cert_changed", "tls_cert_expiring"]
    assert 0 <= days <= 30
    events, days = tlsmon.evaluate_certificate(
        config,
        {"host": "10.0.0.6", "sha256": "c" * 64, "not_after": "2020-01-01T00:00:00Z"},
        state,
    )
    assert [e["event"] for e in events] == ["tls_cert_expired"]
    assert days < 0
    events, _ = tlsmon.evaluate_certificate(
        config,
        {"host": "10.0.0.7", "sha256": "d" * 64, "not_after": healthy},
        state,
    )
    assert events == []


# --- Host agent ---------------------------------------------------------------

def test_agent_collect_proc_metrics():
    from netwatch import agent
    metrics = agent.collect(interval_hint=0.05)
    assert 0 <= metrics["cpu_percent"] <= 100
    assert 0 <= metrics["mem_percent"] <= 100
    assert 0 <= metrics["disk_root_percent"] <= 100
    assert metrics["uptime_seconds"] >= 0
    assert metrics["load1"] >= 0


def test_agent_health_staleness(tmp_path):
    from netwatch import agent
    config = {"data_dir": str(tmp_path),
              "agent": {"interval_seconds": 60, "down_after_misses": 1}}
    agents = {
        "fresh-host-abcd1234": {"hostname": "fresh", "ip": "192.168.1.10",
                                "last_seen": agent.utc_iso(), "announced": False, "down": False},
        "stale-host-efef1234": {"hostname": "stale", "ip": "192.168.1.11",
                                "last_seen": "2020-01-01T00:00:00Z", "announced": True, "down": False},
    }
    with open(os.path.join(str(tmp_path), "agents.json"), "w", encoding="utf-8") as handle:
        json.dump(agents, handle)
    events, health = agent.agent_health(config)
    names = sorted(e["event"] for e in events)
    assert names == ["agent_down", "agent_registered"]
    assert health == {"agents": 2, "down": 1}
    events, health = agent.agent_health(config)
    assert events == []


# --- serve /agent/ingest ------------------------------------------------------

def test_serve_agent_ingest_auth(tmp_path):
    from netwatch import serve
    data_dir = str(tmp_path / "data")
    os.makedirs(data_dir)
    config = {"agent": {"token": "s3cret"}}
    server = serve.make_server("127.0.0.1", 0, data_dir, config)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        payload = json.dumps({
            "agent_id": "host-abcd1234",
            "hostname": "host",
            "timestamp": "2024-01-01T00:00:00Z",
            "metrics": {"cpu_percent": 3.5},
        }).encode()
        request = urllib.request.Request(
            "http://127.0.0.1:%d/agent/ingest" % port,
            data=payload,
            headers={"Content-Type": "application/json", "X-NetWatch-Token": "s3cret"},
            method="POST",
        )
        with urllib.request.urlopen(request, timeout=5) as response:
            assert response.status == 200
        agents = json.load(open(os.path.join(data_dir, "agents.json"), encoding="utf-8"))
        assert agents["host-abcd1234"]["metrics"]["cpu_percent"] == 3.5
        assert os.path.isfile(os.path.join(data_dir, "netwatch_agents.prom"))

        bad = urllib.request.Request(
            "http://127.0.0.1:%d/agent/ingest" % port,
            data=payload,
            headers={"Content-Type": "application/json", "X-NetWatch-Token": "wrong"},
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as excinfo:
            urllib.request.urlopen(bad, timeout=5)
        assert excinfo.value.code == 403
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


# --- notifications ------------------------------------------------------------

def _http_sink_server(requests_log, path_check=None):
    from http.server import BaseHTTPRequestHandler, HTTPServer

    class SinkHandler(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length)
            requests_log.append({
                "path": self.path,
                "headers": dict(self.headers),
                "body": body.decode("utf-8"),
            })
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, fmt, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), SinkHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, server.server_address[1]


def _notify_config(tmp_path, sinks, **overrides):
    cfg = {
        "data_dir": str(tmp_path),
        "notifications": {
            "enabled": True,
            "severity_floor": "medium",
            "cooldown_seconds": 0,
            "state_path": "notify_state.json",
            "sinks": sinks,
        },
    }
    cfg["notifications"].update(overrides)
    return cfg


def _high_event(ip="192.168.1.99"):
    return {
        "event": "port_opened", "severity": "high",
        "device": {"key": ip, "mac": None, "ip": ip, "hostname": "test-host",
                   "device_type": "unknown"},
        "details": {"port": 8080, "protocol": "tcp", "service": "http-proxy"},
        "timestamp": "2024-01-01T00:00:00Z",
    }


def test_notify_disabled_and_severity_floor(tmp_path):
    from netwatch import notify
    cfg = _notify_config(tmp_path, [], enabled=False)
    assert notify.dispatch(cfg, [_high_event()]) == {}
    cfg = _notify_config(tmp_path, [], severity_floor="high")
    low = dict(_high_event(), severity="low")
    assert notify.dispatch(cfg, [low]) == {}
    assert notify.dispatch(cfg, []) == {}


def test_notify_severity_floor_and_cooldown(tmp_path):
    from netwatch import notify
    events = [_high_event(), dict(_high_event(), event="new_device",
                                  severity="medium")]
    cfg = _notify_config(tmp_path, [], severity_floor="medium",
                         cooldown_seconds=3600)
    assert notify.dispatch(cfg, events) == {}
    calls = []
    cfg["notifications"]["sinks"] = [{"type": "webhook",
                                      "url": "http://127.0.0.1:1/none"}]
    dispatch_result = notify.dispatch(cfg, events)
    assert not dispatch_result
    assert notify.severity_floor(cfg) == 1


def test_notify_quiet_hours():
    from datetime import datetime
    from netwatch import notify
    overnight = {"start": "23:00", "end": "07:00"}
    assert notify._within_quiet_hours(overnight, datetime(2024, 1, 1, 23, 30))
    assert notify._within_quiet_hours(overnight, datetime(2024, 1, 1, 3, 0))
    assert not notify._within_quiet_hours(overnight, datetime(2024, 1, 1, 12, 0))
    daytime = {"start": "09:00", "end": "17:00"}
    assert notify._within_quiet_hours(daytime, datetime(2024, 1, 1, 12, 0))
    assert not notify._within_quiet_hours(daytime, datetime(2024, 1, 1, 8, 0))
    assert not notify._within_quiet_hours(None, datetime(2024, 1, 1, 12, 0))


def test_notify_webhook_sink(tmp_path):
    from netwatch import notify
    log = []
    server, port = _http_sink_server(log)
    try:
        cfg = _notify_config(tmp_path, [
            {"type": "webhook", "url": "http://127.0.0.1:%d/hook" % port,
             "headers": {"X-Custom": "yes"}},
        ])
        result = notify.dispatch(cfg, [_high_event()], scan_id="20240101T000000Z")
        assert result == {"webhook": 1}
        payload = json.loads(log[0]["body"])
        assert payload["title"] == "netwatch: port_opened (high)"
        assert payload["severity"] == "high"
        assert "test-host" in payload["body"]
        assert "Scan:     20240101T000000Z" in payload["body"]
        received = {k.lower(): v for k, v in log[0]["headers"].items()}
        assert received.get("x-custom") == "yes"
        assert received.get("x-netwatch-severity") == "high"
    finally:
        server.shutdown()
        server.server_close()


def test_notify_ntfy_sink(tmp_path):
    from netwatch import notify
    log = []
    server, port = _http_sink_server(log)
    try:
        cfg = _notify_config(tmp_path, [
            {"type": "ntfy", "server": "http://127.0.0.1:%d" % port,
             "topic": "netwatch-alerts", "token": "tkn"},
        ])
        result = notify.dispatch(cfg, [_high_event()])
        assert result == {"ntfy": 1}
        assert log[0]["path"] == "/netwatch-alerts"
        assert log[0]["headers"].get("Title") == "netwatch: port_opened (high)"
        assert log[0]["headers"].get("Priority") == "high"
        assert log[0]["headers"].get("Authorization") == "Bearer tkn"
        assert "port" in log[0]["body"]
    finally:
        server.shutdown()
        server.server_close()


def test_notify_telegram_sink(tmp_path):
    from netwatch import notify
    log = []
    server, port = _http_sink_server(log)
    try:
        cfg = _notify_config(tmp_path, [
            {"type": "telegram", "api_url": "http://127.0.0.1:%d" % port,
             "bot_token": "123:abc", "chat_id": "42"},
        ])
        result = notify.dispatch(cfg, [_high_event()])
        assert result == {"telegram": 1}
        assert log[0]["path"] == "/bot123:abc/sendMessage"
        payload = json.loads(log[0]["body"])
        assert payload["chat_id"] == "42"
        assert "port_opened" in payload["text"]
    finally:
        server.shutdown()
        server.server_close()


def test_notify_email_sink(monkeypatch, tmp_path):
    from netwatch import notify
    sent = {}

    class FakeSMTP:
        def __init__(self, host, port, timeout=None):
            sent["host"], sent["port"] = host, port

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def ehlo(self):
            pass

        def starttls(self):
            sent["starttls"] = True

        def login(self, user, password):
            sent["login"] = user

        def send_message(self, message):
            sent["message"] = message

    monkeypatch.setattr(notify.smtplib, "SMTP", FakeSMTP)
    cfg = _notify_config(tmp_path, [{
        "type": "email", "smtp_host": "smtp.example.com", "smtp_port": 587,
        "username": "user", "password": "secret",
        "from_addr": "nw@example.com", "to_addrs": ["ops@example.com"],
    }])
    result = notify.dispatch(cfg, [_high_event()])
    assert result == {"email": 1}
    assert sent["host"] == "smtp.example.com" and sent["port"] == 587
    assert sent["starttls"] and sent["login"] == "user"
    message = sent["message"]
    assert message["Subject"] == "netwatch: port_opened (high)"
    assert message["From"] == "nw@example.com"
    assert "ops@example.com" in message["To"]
    body = message.get_content()
    assert "port_opened" in body and "test-host" in body


def test_notify_fail_quiet_and_cooldown_state(tmp_path):
    from netwatch import notify, snapshot
    cfg = _notify_config(tmp_path, [
        {"type": "webhook", "url": "http://127.0.0.1:9/nope"},
    ], cooldown_seconds=3600)
    result = notify.dispatch(cfg, [_high_event()])
    assert result == {}
    state = json.load(open(os.path.join(str(tmp_path), "notify_state.json"),
                           encoding="utf-8"))
    assert "port_opened:192.168.1.99" in state["last_sent"]
    assert notify.dispatch(cfg, [_high_event()]) == {}
    atomic = snapshot.data_file(cfg, "notify_state.json")
    assert os.path.exists(atomic)
