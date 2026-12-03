"""Minimal SNMP v2c client (BER/ASN.1) - stdlib only, no third-party deps.

Implements just enough BER to encode GET/GETNEXT requests and decode
responses, then polls device inventory (sysDescr/sysName/sysUpTime) and
interface counters (ifTable). Interface octet counters are diffed against
the previous poll (data/snmp_state.json) to derive bps rates.

Proprietary algorithm: device health scoring. Each device gets a
health score 0-100 penalized per risk signal (poll failure, no up
interfaces, high interface error ratio, stale counters).
"""

import json
import os
import socket
import time
from datetime import datetime, timezone

from . import otel
from .baseline import atomic_write_json

OID_SYS_DESCR = "1.3.6.1.2.1.1.1.0"
OID_SYS_NAME = "1.3.6.1.2.1.1.5.0"
OID_SYS_UPTIME = "1.3.6.1.2.1.1.3.0"
OID_IF_TABLE = "1.3.6.1.2.1.2.2.1"
IF_COLUMNS = {2: "ifDescr", 5: "ifSpeed", 7: "ifOperStatus", 8: "ifInErrors",
              10: "ifInOctets", 14: "ifInDiscards", 16: "ifOutOctets"}
OPER_STATUS = {1: "up", 2: "down", 3: "testing", 4: "unknown", 5: "dormant",
               6: "notPresent", 7: "lowerLayerDown"}


def utc_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# --- BER primitives -----------------------------------------------------------

def _tlv(tag, value):
    if len(value) < 127:
        return bytes([tag, len(value)]) + value
    length_bytes = len(value).to_bytes((len(value).bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(length_bytes)]) + length_bytes + value


def _int(i):
    if i == 0:
        return _tlv(0x02, b"\x00")
    return _tlv(0x02, i.to_bytes((i.bit_length() + 8) // 8, "big", signed=True))


def _octets(b):
    return _tlv(0x04, b)


def _oid_sub(value):
    out = bytearray([value & 0x7F])
    value >>= 7
    while value:
        out.append(0x80 | (value & 0x7F))
        value >>= 7
    return bytes(reversed(out))


def _oid(oid):
    parts = [int(p) for p in oid.split(".")]
    body = bytes([parts[0] * 40 + parts[1]]) + b"".join(_oid_sub(p) for p in parts[2:])
    return _tlv(0x06, body)


def _parse_tlv(data, pos=0):
    tag = data[pos]
    pos += 1
    length = data[pos]
    pos += 1
    if length & 0x80:
        n = length & 0x7F
        length = int.from_bytes(data[pos:pos + n], "big")
        pos += n
    return tag, data[pos:pos + length], pos + length


def _decode_oid(value):
    first = value[0]
    parts = [first // 40, first % 40]
    value = value[1:]
    while value:
        num = 0
        while value and value[0] & 0x80:
            num = (num << 7) | (value[0] & 0x7F)
            value = value[1:]
        if value:
            num = (num << 7) | value[0]
            value = value[1:]
        parts.append(num)
    return ".".join(str(p) for p in parts)


def _decode_value(tag, value):
    if tag == 0x02:
        return int.from_bytes(value, "big", signed=True)
    if tag == 0x06:
        return _decode_oid(value)
    if tag == 0x05:
        return None
    if tag == 0x43:
        return int.from_bytes(value, "big")
    if tag == 0x40:
        return socket.inet_ntoa(value)
    if tag in (0x41, 0x42, 0x43):
        return int.from_bytes(value, "big")
    if tag == 0x04:
        return value.decode("ascii", "replace").rstrip("\x00")
    return value


# --- request/response ----------------------------------------------------------

def encode_get(community, oids, request_id=1, next_=False):
    varbinds = b"".join(_tlv(0x30, _oid(oid) + _tlv(0x05, b"")) for oid in oids)
    pdu_tag = 0xA1 if next_ else 0xA0
    pdu = _tlv(pdu_tag, _int(request_id) + _tlv(0x02, b"\x00") + _tlv(0x02, b"\x00") + _tlv(0x30, varbinds))
    return _tlv(0x30, _int(1) + _octets(community.encode()) + pdu)


def parse_response(data):
    """Return [(oid, value)] from a GetResponse PDU, or raise ValueError."""
    tag, message, _ = _parse_tlv(data)
    if tag != 0x30:
        raise ValueError("not an SNMP message")
    _tag, _version, pos = _parse_tlv(message)
    _tag, _community, pos = _parse_tlv(message, pos)
    tag, pdu, _pos = _parse_tlv(message, pos)
    if tag != 0xA2:
        raise ValueError("not a GetResponse PDU (tag=0x%02x)" % tag)
    _tag, _reqid, pos = _parse_tlv(pdu)
    _tag, error_status, pos = _parse_tlv(pdu, pos)
    _tag, _error_index, pos = _parse_tlv(pdu, pos)
    if _decode_value(0x02, error_status) != 0:
        raise ValueError("SNMP error-status=%d" % _decode_value(0x02, error_status))
    _tag, varbind_list, _pos = _parse_tlv(pdu, pos)
    result = []
    vpos = 0
    while vpos < len(varbind_list):
        _vb_tag, varbind, vpos = _parse_tlv(varbind_list, vpos)
        t, oid_raw, inner = _parse_tlv(varbind)
        oid = _decode_oid(oid_raw)
        vtag, vraw, _vp = _parse_tlv(varbind, inner)
        result.append((oid, _decode_value(vtag, vraw)))
    return result


class SNMPClient:
    def __init__(self, host, community="public", timeout=2.0, retries=1, port=161):
        self.host = host
        self.community = community
        self.timeout = timeout
        self.retries = retries
        self.port = port
        self._request_id = int(time.time()) & 0x7FFFFFFF

    def _exchange(self, oids, next_=False):
        self._request_id = (self._request_id + 1) & 0x7FFFFFFF
        packet = encode_get(self.community, oids, self._request_id, next_=next_)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(self.timeout)
            for _ in range(self.retries + 1):
                sock.sendto(packet, (self.host, self.port))
                try:
                    data, _addr = sock.recvfrom(65535)
                    return parse_response(data)
                except socket.timeout:
                    continue
        raise TimeoutError("SNMP timeout talking to %s" % self.host)

    def get(self, oids):
        return dict(self._exchange(oids))

    def getnext(self, oid):
        result = self._exchange([oid], next_=True)
        return result[0] if result else (None, None)

    def walk(self, column_oid, max_rows=512):
        rows = {}
        oid = column_oid
        for _ in range(max_rows):
            next_oid, value = self.getnext(oid)
            if not next_oid or not next_oid.startswith(column_oid + "."):
                break
            rows[next_oid] = value
            oid = next_oid
        return rows


# --- proprietary health scoring -------------------------------------------------

def device_health_score(poll_ok, interfaces, stale_counters):
    """0-100; deductions: no up interfaces -40, error ratio >1%% -30,
    >0.1%% -15, stale sysUpTime -20, poll failure -> 0."""
    if not poll_ok:
        return 0
    score = 100
    interfaces = interfaces or {}
    up = [i for i in interfaces.values() if i.get("oper_status") == "up"]
    if interfaces and not up:
        score -= 40
    error_ratio = 0.0
    for iface in up:
        in_octets = iface.get("ifInOctets") or 0
        in_errors = iface.get("ifInErrors") or 0
        if in_octets:
            error_ratio = max(error_ratio, in_errors / in_octets)
    if error_ratio > 0.01:
        score -= 30
    elif error_ratio > 0.001:
        score -= 15
    if stale_counters:
        score -= 20
    return max(0, min(100, score))


# --- polling ---------------------------------------------------------------------

def poll_target(target, state, config):
    """Poll one SNMP target; returns (device_dict, events). Mutates state."""
    cfg = config.get("snmp", {}) or {}
    client = SNMPClient(
        target["host"],
        community=target.get("community", cfg.get("community", "public")),
        timeout=cfg.get("timeout_seconds", 2.0),
        retries=cfg.get("retries", 1),
        port=cfg.get("port", 161),
    )
    events = []
    now = time.time()
    previous = state.get("devices", {}).get(target["host"], {})
    device = {"host": target["host"], "polled_at": utc_iso(), "ok": False}
    try:
        system = client.get([OID_SYS_DESCR, OID_SYS_NAME, OID_SYS_UPTIME])
        device["sys_name"] = system.get(OID_SYS_NAME)
        device["sys_descr"] = system.get(OID_SYS_DESCR)
        device["sys_uptime_ticks"] = system.get(OID_SYS_UPTIME)
        if_table = client.walk(OID_IF_TABLE)
        interfaces = {}
        for suffix, value in if_table.items():
            parts = suffix.split(".")
            column, index = int(parts[-2]), parts[-1]
            name = IF_COLUMNS.get(column)
            if not name:
                continue
            iface = interfaces.setdefault(index, {"index": index})
            if name == "ifDescr":
                iface["descr"] = value
            elif name == "ifOperStatus":
                iface["oper_status"] = OPER_STATUS.get(value, str(value))
            else:
                iface[name] = value
        prev_ifaces = previous.get("interfaces", {})
        dt = now - previous.get("polled_epoch", 0)
        for iface in interfaces.values():
            prev = prev_ifaces.get(iface["index"], {})
            if dt > 0 and prev.get("ifInOctets") is not None and iface.get("ifInOctets") is not None \
                    and iface["ifInOctets"] >= prev["ifInOctets"]:
                iface["in_bps"] = int((iface["ifInOctets"] - prev["ifInOctets"]) * 8 / dt)
                iface["out_bps"] = int((iface["ifOutOctets"] - prev.get("ifOutOctets", 0)) * 8 / dt)
        device["interfaces"] = interfaces
        device["ok"] = True
        if previous.get("polled_epoch") and not previous.get("ok", True):
            events.append({
                "event": "snmp_device_recovered", "severity": "low",
                "device": {"key": target["host"], "mac": None, "ip": target["host"],
                           "hostname": device.get("sys_name"), "device_type": "snmp"},
                "details": {},
            })
    except (TimeoutError, ValueError, OSError) as exc:
        device["error"] = str(exc)
        if previous.get("ok"):
            events.append({
                "event": "snmp_device_down", "severity": "medium",
                "device": {"key": target["host"], "mac": None, "ip": target["host"],
                           "hostname": previous.get("sys_name"), "device_type": "snmp"},
                "details": {"error": str(exc)[:200]},
            })
    stale = bool(device["ok"] and previous.get("polled_epoch")
                 and device.get("sys_uptime_ticks") is not None
                 and device["sys_uptime_ticks"] == previous.get("sys_uptime_ticks"))
    device["health"] = device_health_score(device["ok"], device.get("interfaces"), stale)
    state.setdefault("devices", {})[target["host"]] = dict(device, polled_epoch=now)
    return device, events


def _escape(value):
    return str(value).replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def _load(path):
    if os.path.exists(path):
        try:
            with open(path, "r", encoding="utf-8") as handle:
                return json.load(handle)
        except (json.JSONDecodeError, OSError):
            return {}
    return {}


def poll_all(config):
    """Poll every configured target; write snmp.json + netwatch_snmp.prom + OTel."""
    cfg = config.get("snmp", {}) or {}
    targets = cfg.get("targets") or []
    state_path = os.path.join(config["data_dir"], "snmp_state.json")
    state = _load(state_path)
    devices, events = [], []
    for target in targets:
        device, target_events = poll_target(target, state, config)
        devices.append(device)
        events.extend(target_events)
    atomic_write_json(state_path, state)
    atomic_write_json(os.path.join(config["data_dir"], "snmp.json"),
                      {"polled_at": utc_iso(), "devices": devices})

    lines = [
        "# HELP netwatch_snmp_device_health Proprietary device health score (0-100).",
        "# TYPE netwatch_snmp_device_health gauge",
        "# HELP netwatch_snmp_interface_bps Interface throughput from ifTable diffs.",
        "# TYPE netwatch_snmp_interface_bps gauge",
        "# HELP netwatch_snmp_devices_polled Devices polled successfully.",
        "# TYPE netwatch_snmp_devices_polled gauge",
    ]
    ok_count = 0
    for device in devices:
        label = _escape(device["host"])
        lines.append('netwatch_snmp_device_health{host="%s",sys_name="%s"} %d' % (
            label, _escape(device.get("sys_name") or ""), device["health"]))
        if device["ok"]:
            ok_count += 1
        for iface in (device.get("interfaces") or {}).values():
            if "in_bps" in iface:
                name = _escape(iface.get("descr") or iface["index"])
                lines.append('netwatch_snmp_interface_bps{host="%s",interface="%s",direction="in"} %d' % (label, name, iface["in_bps"]))
                if "out_bps" in iface:
                    lines.append('netwatch_snmp_interface_bps{host="%s",interface="%s",direction="out"} %d' % (label, name, iface["out_bps"]))
    lines.append("netwatch_snmp_devices_polled %d" % ok_count)
    prom_path = os.path.join(config["data_dir"], cfg.get("metrics_path", "netwatch_snmp.prom"))
    with open(prom_path, "w", encoding="utf-8") as handle:
        handle.write("\n".join(lines) + "\n")

    log_path = os.path.join(config["data_dir"], "change_log.jsonl")
    if events:
        from . import changelog

        scan_id = "snmp-%s" % utc_iso().replace(":", "").replace("-", "")
        changelog.append(log_path, events, scan_id,
                         max_events=config.get("max_log_events"))
        from . import notify

        notify.dispatch(config, events, scan_id=scan_id)
    exporter = otel.OTLPExporter(config)
    if exporter.enabled:
        exporter.export_logs([dict(e, scan_id="snmp") for e in events])
        exporter.export_metrics(
            [("netwatch_snmp_device_health", d["health"], {"host": d["host"]}) for d in devices]
            + [("netwatch_snmp_devices_polled", ok_count, None)])
    return devices, events
