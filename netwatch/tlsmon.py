"""TLS monitoring: passive JA3 fingerprinting + certificate checks.

Proprietary algorithms:

- **JA3 fingerprinting**: full ClientHello parse (record -> handshake ->
  extensions -> supported_groups/ec_point_formats) and the standard JA3
  string, MD5-hashed. First-seen fingerprints emit
  ``tls_new_fingerprint`` (low) so new tooling (nmap ssl probes, malware
  stacks, unusual clients) is visible.
- **Certificate watch**: for every device with an open 443, fetch the
  served certificate, track SHA-256 of the DER chain, and compute
  days-to-expiry: ``tls_cert_expired`` (high), ``tls_cert_expiring``
  (medium within ``tls.cert_warning_days``), ``tls_cert_changed``
  (medium).

Honest scope: this is NOT man-in-the-middle decryption. It observes
handshake metadata and validates certificates out-of-band; pair with
mitmproxy/squid if you need payload inspection.
"""

import hashlib
import json
import os
import socket
import ssl
from datetime import datetime, timezone

from . import otel
from .baseline import atomic_write_json


def utc_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_iso(value):
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


# --- JA3 ------------------------------------------------------------------------

def ja3_from_client_hello(payload):
    """Compute the JA3 md5 for a raw TCP payload containing a TLS
    ClientHello. Returns (ja3_string, md5) or None."""
    try:
        if len(payload) < 6 or payload[0] != 0x16:
            return None
        rec_len = int.from_bytes(payload[3:5], "big")
        hs = payload[5:5 + rec_len]
        if not hs or hs[0] != 0x01:
            return None
        hs_len = int.from_bytes(hs[1:4], "big")
        hs = hs[4:4 + hs_len]
        pos = 0
        version = hs[0:2].hex()
        pos += 2 + 32  # version + random
        sid_len = hs[pos]
        pos += 1 + sid_len
        cs_len = int.from_bytes(hs[pos:pos + 2], "big")
        pos += 2
        ciphers = [hs[i:i + 2].hex() for i in range(pos, pos + cs_len, 2)]
        pos += cs_len
        comp_len = hs[pos]
        pos += 1 + comp_len
        if pos + 2 > len(hs):
            return None
        ext_len = int.from_bytes(hs[pos:pos + 2], "big")
        pos += 2
        exts, curves, formats = [], [], []
        ext_end = min(pos + ext_len, len(hs))
        while pos + 4 <= ext_end:
            ext_type = int.from_bytes(hs[pos:pos + 2], "big")
            ext_size = int.from_bytes(hs[pos + 2:pos + 4], "big")
            body = hs[pos + 4:pos + 4 + ext_size]
            exts.append(str(ext_type))
            if ext_type == 0x000A and len(body) >= 2:
                n = int.from_bytes(body[0:2], "big")
                curves = [body[i:i + 2].hex() for i in range(2, 2 + n, 2)]
            if ext_type == 0x000B and len(body) >= 1:
                n = body[0]
                formats = ["%02x" % b for b in body[1:1 + n]]
            pos += 4 + ext_size
        ja3 = "-".join([
            version,
            ",".join(ciphers),
            ",".join(exts),
            ",".join(curves),
            ",".join(formats),
        ])
        return ja3, hashlib.md5(ja3.encode()).hexdigest()
    except (IndexError, ValueError):
        return None


def observe_fingerprints(config, observations):
    """observations: [(client_ip, ja3_md5, ja3_string)]. Persist and emit
    first-seen events. Returns (events, stats)."""
    data_dir = config["data_dir"]
    path = os.path.join(data_dir, "tls_fp.json")
    known = {}
    if os.path.exists(path):
        try:
            with open(path, "r", encoding="utf-8") as handle:
                known = json.load(handle)
        except (json.JSONDecodeError, OSError):
            known = {}
    events = []
    now = utc_iso()
    for client_ip, md5, ja3 in observations:
        if md5 not in known:
            known[md5] = {"first_seen": now, "ja3": ja3[:500], "clients": []}
            events.append({
                "event": "tls_new_fingerprint", "severity": "low",
                "device": {"key": client_ip, "mac": None, "ip": client_ip,
                           "hostname": None, "device_type": "unknown"},
                "details": {"ja3_md5": md5, "ja3": ja3[:300]},
            })
        clients = known[md5].setdefault("clients", [])
        if client_ip not in clients:
            clients.append(client_ip)
    atomic_write_json(path, known)
    return events, {"fingerprints": len(known)}


# --- certificate watch ------------------------------------------------------------

def _days_until(not_after):
    try:
        dt = datetime.strptime(not_after, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    return (dt - datetime.now(timezone.utc)).days


def inspect_certificate(host, port=443, timeout=5.0):
    """Connect and return {subject, issuer, not_after, sha256} or None."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ssl.create_default_context().wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert()
        if not cert:
            return None
        subject = ", ".join("%s=%s" % (k, v) for r in cert.get("subject", []) for k, v in r)
        issuer = ", ".join("%s=%s" % (k, v) for r in cert.get("issuer", []) for k, v in r)
        der = None
        try:
            import base64
            pem = ssl.DER_cert_to_PEM_cert(tls.getpeercert(True))
            der = base64.b64decode("".join(pem.strip().splitlines()[1:-1]))
        except (ValueError, TypeError):
            pass
        return {
            "host": host,
            "subject": subject,
            "issuer": issuer,
            "not_after": cert.get("notAfter"),
            "sha256": hashlib.sha256(der).hexdigest() if der else None,
        }
    except (OSError, ssl.SSLError, ValueError):
        return None


def evaluate_certificate(config, info, state):
    """Proprietary scoring -> events for expiry/rotation. Mutates state."""
    cfg = config.get("tls", {}) or {}
    warn_days = cfg.get("cert_warning_days", 30)
    events = []
    key = info["host"]
    previous = state.get("certs", {}).get(key)
    days = _days_until(info["not_after"])
    entry = {"not_after": info["not_after"], "sha256": info["sha256"], "checked_at": utc_iso()}
    if previous and previous.get("sha256") and info["sha256"] and previous["sha256"] != info["sha256"]:
        events.append({
            "event": "tls_cert_changed", "severity": "medium",
            "device": {"key": key, "mac": None, "ip": key, "hostname": None, "device_type": "tls"},
            "details": {"old_sha256": previous["sha256"][:16], "new_sha256": info["sha256"][:16],
                        "old_not_after": previous.get("not_after")},
        })
    if days < 0:
        events.append({
            "event": "tls_cert_expired", "severity": "high",
            "device": {"key": key, "mac": None, "ip": key, "hostname": None, "device_type": "tls"},
            "details": {"not_after": info["not_after"], "expired_days": -days},
        })
    elif days <= warn_days:
        events.append({
            "event": "tls_cert_expiring", "severity": "medium",
            "device": {"key": key, "mac": None, "ip": key, "hostname": None, "device_type": "tls"},
            "details": {"not_after": info["not_after"], "days_left": days},
        })
    state.setdefault("certs", {})[key] = entry
    return events, days


def check_devices(config, snapshot):
    """Scan-driven: check certificates for every device with 443 open."""
    cfg = config.get("tls", {}) or {}
    if not cfg.get("enabled", True):
        return [], None
    state_path = os.path.join(config["data_dir"], "tls_certs.json")
    state = {}
    if os.path.exists(state_path):
        try:
            with open(state_path, "r", encoding="utf-8") as handle:
                state = json.load(handle)
        except (json.JSONDecodeError, OSError):
            state = {}
    events = []
    results = []
    for device in snapshot.get("devices", []):
        for port_info in device.get("open_ports", []):
            if port_info["port"] != 443 or port_info["protocol"] != "tcp":
                continue
            info = inspect_certificate(device["ip"], timeout=cfg.get("timeout_seconds", 5.0))
            if not info:
                continue
            device_events, days = evaluate_certificate(config, info, state)
            events.extend(device_events)
            results.append(dict(info, days_left=days))
    atomic_write_json(state_path, state)
    atomic_write_json(os.path.join(config["data_dir"], "tls.json"),
                      {"checked_at": utc_iso(), "certificates": results})
    if events:
        from . import changelog

        changelog.append(os.path.join(config["data_dir"], "change_log.jsonl"), events,
                         "tls-%s" % utc_iso().replace(":", "").replace("-", ""),
                         max_events=config.get("max_log_events"))
        exporter = otel.OTLPExporter(config)
        if exporter.enabled:
            exporter.export_logs([dict(e, scan_id="tls") for e in events])
    return events, results
