"""Discovery and port scanning via nmap; snapshot normalization and storage."""

import os
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

from .config import data_file


def utc_now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def scan_id_for(dt=None):
    dt = dt or datetime.now(timezone.utc)
    return dt.strftime("%Y%m%dT%H%M%SZ")


def normalize_mac(value):
    """Normalize a MAC address to lowercase colon-separated, or None."""
    if not value:
        return None
    cleaned = str(value).strip().lower().replace("-", ":")
    if cleaned in ("", "unknown", "null", "none"):
        return None
    parts = [p for p in cleaned.split(":") if p]
    if len(parts) != 6:
        return None
    if not all(len(p) == 2 and all(c in "0123456789abcdef" for c in p) for p in parts):
        return None
    return ":".join(parts)


def run_command(cmd, timeout):
    proc = subprocess.run(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            "command failed (%d): %s\n%s" % (proc.returncode, " ".join(cmd), proc.stderr.decode("utf-8", "replace")[:500])
        )
    return proc.stdout.decode("utf-8", "replace")


def parse_discovery(xml_text):
    """Parse ``nmap -sn`` XML into host dicts: ip, mac, hostname, vendor."""
    hosts = []
    root = ET.fromstring(xml_text)
    for host in root.findall("host"):
        ip = mac = hostname = vendor = None
        for addr in host.findall("address"):
            addrtype = addr.get("addrtype")
            if addrtype == "ipv4" and ip is None:
                ip = addr.get("addr")
            elif addrtype == "mac" and mac is None:
                mac = normalize_mac(addr.get("addr"))
                vendor = addr.get("vendor") or None
        hostnames = host.find("hostnames")
        if hostnames is not None:
            name = hostnames.find("hostname")
            if name is not None:
                hostname = name.get("name") or None
        else:
            name = host.find("hostname")
            if name is not None:
                hostname = name.get("name") or None
        if ip:
            hosts.append({"ip": ip, "mac": mac, "hostname": hostname, "vendor": vendor})
    return hosts


def parse_port_scan(xml_text):
    """Parse a port-scan XML into {ip: {"hostname": ..., "ports": [...]}}."""
    root = ET.fromstring(xml_text)
    result = {}
    for host in root.findall("host"):
        ip = None
        for addr in host.findall("address"):
            if addr.get("addrtype") == "ipv4":
                ip = addr.get("addr")
                break
        if not ip:
            continue
        hostname = None
        hostnames = host.find("hostnames")
        if hostnames is not None:
            name = hostnames.find("hostname")
            if name is not None:
                hostname = name.get("name") or None
        ports = []
        ports_el = host.find("ports")
        if ports_el is not None:
            for port_el in ports_el.findall("port"):
                state_el = port_el.find("state")
                if state_el is None or state_el.get("state") != "open":
                    continue
                service_el = port_el.find("service")
                service = (service_el.get("name") if service_el is not None else None) or "unknown"
                ports.append(
                    {
                        "port": int(port_el.get("portid")),
                        "protocol": port_el.get("protocol") or "tcp",
                        "service": service,
                    }
                )
        ports.sort(key=lambda p: (p["protocol"], p["port"]))
        result[ip] = {"hostname": hostname, "ports": ports}
    return result


def device_key(device):
    """Stable identity for a device: MAC when known, else IP."""
    return device.get("mac") or device["ip"]


def device_type_for(device, config):
    overrides = config.get("device_type_overrides") or {}
    mac = device.get("mac")
    if mac and mac in overrides:
        return overrides[mac]
    ip = device.get("ip")
    if ip and ip in overrides:
        return overrides[ip]
    if mac:
        prefix = mac[:8]
        for oui, dtype in (config.get("mac_prefix_types") or {}).items():
            normalized = str(oui).strip().lower().replace("-", ":")
            if normalized == prefix:
                return dtype
    return "unknown"


def build_snapshot(network, discovery_hosts, port_results, config, scan_id=None, timestamp=None):
    """Normalize discovery + port-scan results into a snapshot dict."""
    devices = []
    for host in discovery_hosts:
        scan = port_results.get(host["ip"], {})
        ports = scan.get("ports", [])
        device = {
            "mac": host.get("mac"),
            "ip": host["ip"],
            "hostname": host.get("hostname") or scan.get("hostname"),
            "device_type": device_type_for(host, config),
            "open_ports": [
                {"port": p["port"], "protocol": p["protocol"], "service": p["service"]}
                for p in sorted(ports, key=lambda p: (p["protocol"], p["port"]))
            ],
        }
        device["key"] = device_key(device)
        devices.append(device)
    devices.sort(key=lambda d: d["key"])
    return {
        "scan_id": scan_id or scan_id_for(),
        "timestamp": timestamp or utc_now_iso(),
        "network": network,
        "devices": devices,
    }


def snapshot_paths(config, scan_id):
    return data_file(config, "snapshots", "%s.json" % scan_id)


def save_snapshot(config, snapshot):
    path = snapshot_paths(config, snapshot["scan_id"])
    os.makedirs(os.path.dirname(path), exist_ok=True)
    atomic_write_json(path, snapshot)
    return path


def load_snapshot(path):
    import json

    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def atomic_write_json(path, payload):
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(os.path.abspath(path)), suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            import json

            json.dump(payload, handle, indent=2, sort_keys=False)
            handle.write("\n")
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def scan_network(config, target=None):
    """Run discovery + per-host port scans; return (snapshot, duration_seconds)."""
    scan_cfg = config["scan"]
    binary = scan_cfg["nmap_binary"]
    network = target or config["network"]
    timeout = scan_cfg["timeout_seconds"]
    started = datetime.now(timezone.utc)

    discovery_cmd = [binary] + scan_cfg["discovery_args"].split() + [network, "-oX", "-"]
    discovery_xml = run_command(discovery_cmd, timeout)
    hosts = parse_discovery(discovery_xml)

    port_results = {}
    ports = ",".join(str(p) for p in scan_cfg["ports"])
    for host in hosts:
        cmd = (
            [binary]
            + scan_cfg["port_scan_args"].split()
            + ["-p", ports, host["ip"], "-oX", "-"]
        )
        xml_text = run_command(cmd, timeout)
        port_results.update(parse_port_scan(xml_text))

    snapshot = build_snapshot(network, hosts, port_results, config)
    duration = (datetime.now(timezone.utc) - started).total_seconds()
    return snapshot, duration
