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
