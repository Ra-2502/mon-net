"""Passive DNS/DHCP monitor (Linux AF_PACKET) with DNS-tunneling heuristics.

Captures Ethernet frames on one interface with a raw socket (no libpcap),
parses IPv4/UDP DNS (port 53) and DHCP (ports 67/68), and evaluates
sliding windows of traffic for:

- DNS tunneling: long/high-entropy labels, TXT query volume, unique
  subdomain bursts, NXDOMAIN surges -> ``dns_tunnel_suspected``
- Rogue DHCP servers: OFFER/ACK from a server identifier not in
  ``allowed_dhcp_servers`` -> ``dhcp_rogue_server``
- New DHCP clients: MAC never seen before -> ``dhcp_new_client``

Requires root (or CAP_NET_RAW) on Linux. Encrypted DNS (DoH/DoT) is not
visible to a passive sniffer - point clients at a local resolver or block
bypass at the firewall for full coverage.
"""

import json
import math
import os
import select
import socket
import struct
import sys
import time
from datetime import datetime, timezone

from . import changelog, otel, secmon
from .baseline import atomic_write_json

ETH_P_ALL = 0x0003
ETH_P_IPV4 = 0x0800

DEFAULT_TUNNEL = {
    "min_score": 60,
    "label_length_threshold": 45,
    "entropy_threshold": 3.5,
    "unique_subdomains": 50,
    "txt_queries": 20,
    "nxdomain_ratio": 0.5,
    "min_queries": 10,
}


def utc_now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def shannon_entropy(text):
    if not text:
        return 0.0
    counts = {}
    for char in text:
        counts[char] = counts.get(char, 0) + 1
    total = len(text)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def parse_dns(payload):
    """Parse a DNS message; returns dict or None (questions only)."""
    if len(payload) < 12:
        return None
    dns_id, flags, qdcount = struct.unpack(">HHH", payload[:6])
    qr = (flags >> 15) & 1
    rcode = flags & 0xF
    offset = 12
    questions = []
    for _ in range(qdcount):
        labels = []
        while offset < len(payload):
            length = payload[offset]
            if length == 0:
                offset += 1
                break
            if length & 0xC0:
                return None  # compressed name: stop parsing
            offset += 1
            if offset + length > len(payload):
                return None
            labels.append(payload[offset:offset + length].decode("ascii", "replace"))
            offset += length
        if offset + 4 > len(payload):
            return None
        qtype, _qclass = struct.unpack(">HH", payload[offset:offset + 4])
        offset += 4
        questions.append({"name": ".".join(labels), "qtype": qtype})
    if not questions and qr == 0:
        return None
    return {
        "qr": qr,
        "rcode": rcode,
        "questions": questions,
        "qtype": questions[0]["qtype"] if questions else None,
        "qname": questions[0]["name"] if questions else None,
    }


def parse_dhcp(payload, chaddr):
    """Parse a BOOTP/DHCP message; returns dict or None."""
    if len(payload) < 240:
        return None
    if payload[236:240] != b"\x63\x82\x53\x63":
        return None
    msg_type = server_id = requested_ip = None
    hostname = None
    offset = 240
    while offset < len(payload):
        code = payload[offset]
        if code == 0:
            offset += 1
            continue
        if code == 255:
            break
        if offset + 2 > len(payload):
            break
        length = payload[offset + 1]
        value = payload[offset + 2:offset + 2 + length]
        if code == 53 and length >= 1:
            msg_type = value[0]
        elif code == 54 and length == 4:
            server_id = socket.inet_ntoa(value)
        elif code == 50 and length == 4:
            requested_ip = socket.inet_ntoa(value)
        elif code == 12:
            hostname = value.decode("ascii", "replace")
        offset += 2 + length
    if msg_type is None:
        return None
    return {
        "msg_type": msg_type,
        "server_id": server_id,
        "requested_ip": requested_ip,
        "hostname": hostname,
        "chaddr": chaddr,
    }


class PacketSource:
    """AF_PACKET raw socket; injectable for tests."""

    def __init__(self, interface, promiscuous=True):
        self.interface = interface
        self.sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
        self.sock.bind((interface, ETH_P_ALL))
        if promiscuous:
            self._set_promisc(interface)

    def _set_promisc(self, interface):
        import fcntl
        import struct as _struct

        SIOCGIFFLAGS = 0x8913
        SIOCSIFFLAGS = 0x8914
        IFF_PROMISC = 0x100
        ifr = _struct.pack("16sH", interface.encode(), 0)
        ifr = fcntl.ioctl(self.sock.fileno(), SIOCGIFFLAGS, ifr)
        flags = _struct.unpack("16sH", ifr)[1]
        ifr = _struct.pack("16sH", interface.encode(), flags | IFF_PROMISC)
        fcntl.ioctl(self.sock.fileno(), SIOCSIFFLAGS, ifr)

    def fileno(self):
        return self.sock.fileno()

    def poll(self, timeout):
        ready, _, _ = select.select([self.sock], [], [], timeout)
        if not ready:
            return None
        return self.sock.recv(65535)

    def close(self):
        self.sock.close()


class DNSDHCPMonitor:
    def __init__(self, config, log_path=None):
        cfg = config.get("sniff", {}) or {}
        self.config = config
        self.log_path = log_path or os.path.join(config["data_dir"], changelog.LOG_FILENAME)
        self.window_seconds = cfg.get("window_seconds", 300)
        self.allowed_dhcp = set(cfg.get("allowed_dhcp_servers") or [])
        self.tunnel_cfg = dict(DEFAULT_TUNNEL)
        self.tunnel_cfg.update(cfg.get("dns_tunnel") or {})
        self.data_dir = config["data_dir"]
        os.makedirs(self.data_dir, exist_ok=True)
        self.threat = secmon.ThreatMonitor(config)
        self.reset_window()
        self.clients = self._load_json("dhcp_leases.json", {})
        self.rogue_seen = set()
        self._pending = []

    def _load_json(self, name, default):
        path = os.path.join(self.data_dir, name)
        if os.path.exists(path):
            try:
                with open(path, "r", encoding="utf-8") as handle:
                    return json.load(handle)
            except (json.JSONDecodeError, OSError):
                return default
        return default

    def reset_window(self):
        self.window_started = time.time()
        self._pending = []
        self.dns_clients = {}
        self.dns_totals = {"queries": 0, "responses": 0, "nxdomain": 0, "txt": 0}
        self.dhcp_totals = {"acks": 0, "discovers": 0, "rogue": 0}
        self.rogue_this_window = set()

    def handle_frame(self, frame):
        if len(frame) < 34 or struct.unpack(">H", frame[12:14])[0] != ETH_P_IPV4:
            return
        ip = frame[14:]
        ihl = (ip[0] & 0xF) * 4
        if ip[9] != 17 or len(ip) < ihl + 8:
            return
        src_ip = socket.inet_ntoa(ip[12:16])
        dst_ip = socket.inet_ntoa(ip[16:20])
        src_mac = ":".join("%02x" % b for b in frame[6:12])
        proto = ip[9]
        udp = ip[ihl:]
        sport, dport = struct.unpack(">HH", udp[:4])
        payload = udp[8:]
        if proto == 6:
            if len(udp) >= 14:
                tcp_flags = udp[13]
                self.threat.handle_tcp(src_ip, dst_ip, sport, dport, tcp_flags, mac=src_mac)
        elif proto == 1:
            if len(payload) >= 1:
                self.threat.handle_icmp(src_ip, dst_ip, payload[0], mac=src_mac)
        elif proto == 17:
            self.threat.handle_udp(src_ip, dst_ip, dport, mac=src_mac)
            if 53 in (sport, dport):
                self._handle_dns(payload, src_ip, dst_ip)
            elif 67 in (sport, dport) or 68 in (sport, dport):
                self._handle_dhcp(payload, src_ip, dst_ip)

    def _handle_dns(self, payload, src_ip, dst_ip):
        message = parse_dns(payload)
        if not message:
            return
        if message["qr"] == 0:
            client = src_ip
            self.dns_totals["queries"] += 1
            for question in message["questions"]:
                self._record_query(client, question, message)
        else:
            client = dst_ip
            self.dns_totals["responses"] += 1
            if message["rcode"] == 3:
                self.dns_totals["nxdomain"] += 1
                stats = self.dns_clients.setdefault(client, self._new_client_stats())
                stats["nxdomain"] += 1

    def _new_client_stats(self):
        return {
            "queries": 0,
            "unique_parents": set(),
            "unique_subdomains": set(),
            "max_label": 0,
            "max_entropy": 0.0,
            "max_qname_len": 0,
            "txt": 0,
            "nxdomain": 0,
            "sample_tunnel_qname": None,
        }

    def _record_query(self, client, question, message):
        name = question["name"]
        if not name:
            return
        stats = self.dns_clients.setdefault(client, self._new_client_stats())
        labels = name.split(".")
        parent = ".".join(labels[-2:]) if len(labels) >= 2 else name
        data_label = labels[0] if len(labels) > 2 else (labels[0] if len(labels) == 2 else "")
        stats["queries"] += 1
        stats["unique_parents"].add(parent)
        stats["unique_subdomains"].add(name)
        stats["max_label"] = max(stats["max_label"], max(len(l) for l in labels))
        stats["max_entropy"] = max(stats["max_entropy"], shannon_entropy(data_label))
        stats["max_qname_len"] = max(stats["max_qname_len"], len(name))
        if question["qtype"] == 16:
            stats["txt"] += 1
            self.dns_totals["txt"] += 1
        if (
            self.tunnel_cfg["label_length_threshold"] <= max(len(l) for l in labels)
            or len(name) >= 100
        ) and not stats.get("sample_tunnel_qname"):
            stats["sample_tunnel_qname"] = name[:253]

    def _handle_dhcp(self, payload, src_ip, dst_ip):
        chaddr_bytes = payload[28:44]
        mac = ":".join("%02x" % b for b in chaddr_bytes[:6])
        message = parse_dhcp(payload, mac)
        if not message:
            return
        msg_type = message["msg_type"]
        if msg_type == 1:
            self.dhcp_totals["discovers"] += 1
        elif msg_type == 5:
            self.dhcp_totals["acks"] += 1
        if msg_type in (2, 5) and message["server_id"]:
            server = message["server_id"]
            if self.allowed_dhcp and server not in self.allowed_dhcp and server not in self.rogue_seen:
                self.rogue_seen.add(server)
                self.rogue_this_window.add(server)
                self.dhcp_totals["rogue"] += 1
        if msg_type in (1, 3) and mac not in self.clients:
            self._pending.append(
                {
                    "event": "dhcp_new_client",
                    "severity": "low",
                    "device": {"key": mac, "mac": mac, "ip": message["requested_ip"], "hostname": message["hostname"], "device_type": "unknown"},
                    "details": {"msg_type": {1: "DISCOVER", 3: "REQUEST"}.get(msg_type, str(msg_type))},
                }
            )
        self._remember_lease(message)

    def _remember_lease(self, message):
        mac = message["chaddr"]
        self.clients[mac] = {
            "ip": message["requested_ip"],
            "hostname": message["hostname"],
            "server": message["server_id"],
            "last_seen": utc_now_iso(),
        }

    def evaluate(self, flush=False):
        """Evaluate tunnel + threat scores; returns (events, window_stats)."""
        now = time.time()
        events = list(self._pending)
        self._pending = []
        threat_events, threat_stats = self.threat.evaluate(flush=flush)
        events.extend(threat_events)
        min_queries = self.tunnel_cfg["min_queries"]
        suspected = []
        for client, stats in self.dns_clients.items():
            if stats["queries"] < min_queries:
                continue
            score, reasons = self._tunnel_score(stats)
            if score >= self.tunnel_cfg["min_score"]:
                parent = sorted(stats["unique_parents"], key=lambda p: -len(p))[0] if stats["unique_parents"] else "-"
                suspected.append(
                    {
                        "event": "dns_tunnel_suspected",
                        "severity": "high",
                        "device": {"key": client, "mac": None, "ip": client, "hostname": None, "device_type": "unknown"},
                        "details": {
                            "score": score,
                            "reasons": reasons,
                            "parent_domain": parent,
                            "queries": stats["queries"],
                            "unique_subdomains": len(stats["unique_subdomains"]),
                            "txt_queries": stats["txt"],
                            "max_label_length": stats["max_label"],
                            "max_entropy": round(stats["max_entropy"], 2),
                            "sample_qname": stats.get("sample_tunnel_qname"),
                        },
                    }
                )
        total_responses = self.dns_totals["responses"]
        nxdomain_ratio = (self.dns_totals["nxdomain"] / total_responses) if total_responses else 0.0
        if total_responses >= min_queries and nxdomain_ratio >= self.tunnel_cfg["nxdomain_ratio"]:
            events.append(
                {
                    "event": "dns_nxdomain_surge",
                    "severity": "medium",
                    "device": {"key": "-", "mac": None, "ip": None, "hostname": None, "device_type": "unknown"},
                    "details": {
                        "nxdomain_ratio": round(nxdomain_ratio, 2),
                        "responses": total_responses,
                    },
                }
            )
        for server in sorted(self.rogue_this_window):
            events.append(
                {
                    "event": "dhcp_rogue_server",
                    "severity": "high",
                    "device": {"key": server, "mac": None, "ip": server, "hostname": None, "device_type": "dhcp-server"},
                    "details": {"server_id": server},
                }
            )
        events.extend(suspected)
        stats = {
            "window_start": datetime.fromtimestamp(self.window_started, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "window_end": datetime.fromtimestamp(now, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "window_seconds": self.window_seconds,
            "dns": dict(self.dns_totals, nxdomain_ratio=round(nxdomain_ratio, 3)),
            "dhcp": dict(self.dhcp_totals, clients=len(self.clients)),
            "threat": threat_stats,
            "dns_clients": {
                ip: {
                    "queries": s["queries"],
                    "unique_domains": len(s["unique_parents"]),
                    "txt": s["txt"],
                    "nxdomain": s["nxdomain"],
                    "max_label": s["max_label"],
                    "max_entropy": round(s["max_entropy"], 2),
                }
                for ip, s in sorted(self.dns_clients.items(), key=lambda kv: -kv[1]["queries"])[:20]
            },
        }
        if flush:
            self.reset_window()
        return events, stats

    def _tunnel_score(self, stats):
        score = 0
        reasons = []
        if stats["max_label"] >= self.tunnel_cfg["label_length_threshold"]:
            score += 30
            reasons.append("long_labels(%d)" % stats["max_label"])
        if stats["max_entropy"] >= self.tunnel_cfg["entropy_threshold"]:
            score += 25
            reasons.append("high_entropy(%.2f)" % stats["max_entropy"])
        if len(stats["unique_subdomains"]) >= self.tunnel_cfg["unique_subdomains"]:
            score += 20
            reasons.append("subdomain_burst(%d)" % len(stats["unique_subdomains"]))
        if stats["txt"] >= self.tunnel_cfg["txt_queries"]:
            score += 15
            reasons.append("txt_volume(%d)" % stats["txt"])
        if stats["nxdomain"] and stats["queries"] and (stats["nxdomain"] / max(stats["queries"], 1)) >= self.tunnel_cfg["nxdomain_ratio"]:
            score += 10
            reasons.append("nxdomain_ratio")
        if stats["max_qname_len"] >= 100:
            score += 10
            reasons.append("long_qname(%d)" % stats["max_qname_len"])
        return min(score, 100), reasons

    def persist(self, stats):
        atomic_write_json(os.path.join(self.data_dir, "dns.json"), stats)
        atomic_write_json(os.path.join(self.data_dir, "dhcp_leases.json"), self.clients)

    def write_sec_metrics(self, stats):
        path = os.path.join(self.data_dir, (self.config.get("sniff", {}) or {}).get("sec_metrics_path", "netwatch_sec.prom"))
        threat = stats.get("threat", {})
        lines = [
            "# HELP netwatch_sec_suspects Sources flagged by the threat score.",
            "# TYPE netwatch_sec_suspects gauge",
            "netwatch_sec_suspects %d" % len(threat.get("suspects", [])),
            "# HELP netwatch_sec_tracked_sources Sources observed in the last window.",
            "# TYPE netwatch_sec_tracked_sources gauge",
            "netwatch_sec_tracked_sources %d" % len(threat.get("sources", {})),
        ]
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("\n".join(lines) + "\n")
        return path

    def commit_events(self, events, scan_id):
        created = []
        if events:
            created = changelog.append(self.log_path, events, scan_id, max_events=self.config.get("max_log_events"))
            from . import notify

            notify.dispatch(self.config, events, scan_id=scan_id)
        exporter = otel.OTLPExporter(self.config)
        if exporter.enabled:
            exporter.export_logs([dict(e, scan_id=scan_id) for e in events])
            gauges = [
                ("netwatch_dns_queries_total", self.dns_totals["queries"], None),
                ("netwatch_dns_nxdomain_ratio", self.dns_totals["nxdomain"] / max(self.dns_totals["responses"], 1), None),
                ("netwatch_dhcp_clients", len(self.clients), None),
                ("netwatch_dhcp_rogue_servers", len(self.rogue_seen), None),
            ]
            exporter.export_metrics(gauges)
        return created


def write_dns_metrics(config, stats):
    path = os.path.join(config["data_dir"], config.get("sniff", {}).get("metrics_path", "netwatch_dns.prom"))
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    dns = stats["dns"]
    dhcp = stats["dhcp"]
    lines = [
        "# HELP netwatch_dns_queries_total DNS queries observed in the last window.",
        "# TYPE netwatch_dns_queries_total counter",
        "netwatch_dns_queries_total %d" % dns["queries"],
        "# HELP netwatch_dns_nxdomain_ratio NXDOMAIN share of DNS responses.",
        "# TYPE netwatch_dns_nxdomain_ratio gauge",
        "netwatch_dns_nxdomain_ratio %s" % dns["nxdomain_ratio"],
        "# HELP netwatch_dns_txt_queries_total TXT queries observed in the last window.",
        "# TYPE netwatch_dns_txt_queries_total counter",
        "netwatch_dns_txt_queries_total %d" % dns.get("txt", 0),
        "# HELP netwatch_dhcp_clients Known DHCP clients.",
        "# TYPE netwatch_dhcp_clients gauge",
        "netwatch_dhcp_clients %d" % dhcp["clients"],
        "# HELP netwatch_dhcp_acks_total DHCP ACKs observed in the last window.",
        "# TYPE netwatch_dhcp_acks_total counter",
        "netwatch_dhcp_acks_total %d" % dhcp["acks"],
        "# HELP netwatch_dhcp_rogue_servers Rogue DHCP servers detected (cumulative).",
        "# TYPE netwatch_dhcp_rogue_servers counter",
        "netwatch_dhcp_rogue_servers %d" % dhcp["rogue"],
    ]
    with open(path, "w", encoding="utf-8") as handle:
        handle.write("\n".join(lines) + "\n")
    return path


def run_sniffer(config, duration_seconds=None, source=None, quiet=False):
    """Capture loop; returns number of windows flushed. Ctrl+C ends cleanly."""
    cfg = config.get("sniff", {}) or {}
    interface = cfg.get("interface") or "eth0"
    window = cfg.get("window_seconds", 300)
    duration = duration_seconds if duration_seconds is not None else cfg.get("duration_seconds") or None
    monitor = DNSDHCPMonitor(config)
    source = source or PacketSource(interface, promiscuous=cfg.get("promiscuous", True))
    if not quiet:
        print("netwatch sniff: listening on %s (window %ds%s)" % (
            interface, window, ", for %ds" % duration if duration else ", Ctrl+C to stop"))
    windows = 0
    started = time.time()
    try:
        while True:
            if duration is not None and time.time() - started >= duration:
                break
            frame = source.poll(1.0)
            if frame:
                monitor.handle_frame(frame)
            if time.time() - monitor.window_started >= window:
                events, stats = monitor.evaluate(flush=True)
                monitor.persist(stats)
                monitor.write_sec_metrics(stats)
                write_dns_metrics(config, stats)
                monitor.commit_events(events, "sniff-%s" % utc_now_iso().replace(":", "").replace("-", ""))
                windows += 1
                if not quiet:
                    print("window %s: %d queries, %d events" % (stats["window_end"], stats["dns"]["queries"], len(events)))
    except KeyboardInterrupt:
        pass
    finally:
        events, stats = monitor.evaluate(flush=True)
        if not windows or stats["dns"]["queries"] or stats["dhcp"]["acks"] or events:
            monitor.persist(stats)
            monitor.write_sec_metrics(stats)
            write_dns_metrics(config, stats)
            monitor.commit_events(events, "sniff-%s" % utc_now_iso().replace(":", "").replace("-", ""))
        source.close()
    return windows
