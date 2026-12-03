"""Proprietary threat-scoring engine for network attacks - pure logic.

Consumes TCP/ICMP observations from the passive sniffer and scores each
source per window. Algorithms (all weights/tunables in config
``sniff.sec``):

- **port_scan score** (0-100): distinct destination ports (+30 when over
  ``scan_distinct_ports``), SYN-no-SYN-ACK ratio over 0.8 with >= 10 SYNs
  (+25), contact to >= ``scan_distinct_hosts`` hosts (+15), flag anomalies
  (+20). Emits ``port_scan_suspected`` (high).
- **syn_flood**: >= ``syn_flood_packets`` SYNs to a single (dst, port)
  pair within the window with no completion → ``syn_flood_suspected``
  (high).
- **aggressive probes**: FIN-only / NULL / Xmas (FIN+PSH+URG) / bare-ACK
  flag combinations >= ``probe_packets`` → ``aggressive_probe_suspected``
  (high).
- **icmp_sweep**: echo requests to >= ``icmp_sweep_hosts`` distinct hosts
  → ``icmp_sweep_suspected`` (medium).
"""

FIN, SYN, RST, PSH, ACK, URG = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20

DEFAULTS = {
    "min_score": 60,
    "scan_distinct_ports": 20,
    "scan_distinct_hosts": 25,
    "syn_flood_packets": 200,
    "probe_packets": 10,
    "icmp_sweep_hosts": 50,
}


def _ref(ip, mac=None, hostname=None):
    return {"key": mac or ip, "mac": mac, "ip": ip, "hostname": hostname,
            "device_type": "unknown"}


class ThreatMonitor:
    """Per-source sliding-window state; pair with the sniff window loop."""

    def __init__(self, config):
        cfg = (config.get("sniff", {}) or {}).get("sec", {}) or {}
        self.thresholds = dict(DEFAULTS)
        self.thresholds.update(cfg)
        self.reset()

    def reset(self):
        self.sources = {}
        self._pending = []

    def _src(self, ip):
        return self.sources.setdefault(ip, {
            "syn": 0, "synack": 0, "rst": 0, "probes": 0, "probe_kinds": set(),
            "dst_ports": set(), "dst_hosts": set(),
            "flood": {}, "icmp_hosts": set(), "mac": None,
        })

    def handle_tcp(self, src_ip, dst_ip, sport, dport, flags, mac=None):
        src = self._src(src_ip)
        if mac and not src["mac"]:
            src["mac"] = mac
        if flags & SYN and not flags & ACK:
            src["syn"] += 1
            src["dst_ports"].add(dport)
            src["dst_hosts"].add(dst_ip)
            key = (dst_ip, dport)
            src["flood"][key] = src["flood"].get(key, 0) + 1
        elif flags & SYN and flags & ACK:
            src["synack"] += 1
        elif flags & RST:
            src["rst"] += 1
        if flags & FIN and flags & PSH and flags & URG:
            src["probes"] += 1
            src["probe_kinds"].add("xmas")
        elif flags & SYN and not flags & ACK and flags & FIN and flags & URG:
            src["probes"] += 1
            src["probe_kinds"].add("syn-fin")
        elif flags & FIN and not (flags & SYN or flags & ACK):
            src["probes"] += 1
            src["probe_kinds"].add("fin")
        elif flags == 0:
            src["probes"] += 1
            src["probe_kinds"].add("null")
        elif flags & ACK and not (flags & SYN or flags & FIN):
            src["probes"] += 1
            src["probe_kinds"].add("ack")

    def handle_icmp(self, src_ip, dst_ip, icmp_type, mac=None):
        if icmp_type == 8:
            src = self._src(src_ip)
            if mac and not src["mac"]:
                src["mac"] = mac
            src["icmp_hosts"].add(dst_ip)

    def handle_udp(self, src_ip, dst_ip, dport, mac=None):
        src = self._src(src_ip)
        if mac and not src["mac"]:
            src["mac"] = mac
        src["dst_hosts"].add(dst_ip)

    def source_scan_score(self, src):
        score = 0
        reasons = []
        if len(src["dst_ports"]) >= self.thresholds["scan_distinct_ports"]:
            score += 30
            reasons.append("distinct_ports(%d)" % len(src["dst_ports"]))
        if src["syn"] >= 10 and src["synack"] == 0:
            score += 25
            reasons.append("syn_no_handshake(%d)" % src["syn"])
        if len(src["dst_hosts"]) >= self.thresholds["scan_distinct_hosts"]:
            score += 15
            reasons.append("host_sweep(%d)" % len(src["dst_hosts"]))
        if src["probes"] >= self.thresholds["probe_packets"]:
            score += 20
            reasons.append("flag_probes(%s)" % ",".join(sorted(src["probe_kinds"])))
        return min(score, 100), reasons

    def evaluate(self, flush=False):
        events = list(self._pending)
        self._pending = []
        suspects = []
        for src_ip, src in self.sources.items():
            for (dst_ip, dport), count in src["flood"].items():
                if count >= self.thresholds["syn_flood_packets"]:
                    events.append({
                        "event": "syn_flood_suspected", "severity": "high",
                        "device": _ref(src_ip, src["mac"]),
                        "details": {"target": "%s:%d" % (dst_ip, dport), "syn_packets": count},
                    })
            if src["probes"] >= self.thresholds["probe_packets"]:
                events.append({
                    "event": "aggressive_probe_suspected", "severity": "high",
                    "device": _ref(src_ip, src["mac"]),
                    "details": {"probe_packets": src["probes"],
                                "kinds": sorted(src["probe_kinds"])},
                })
            if len(src["icmp_hosts"]) >= self.thresholds["icmp_sweep_hosts"]:
                events.append({
                    "event": "icmp_sweep_suspected", "severity": "medium",
                    "device": _ref(src_ip, src["mac"]),
                    "details": {"distinct_hosts": len(src["icmp_hosts"])},
                })
            score, reasons = self.source_scan_score(src)
            if score >= self.thresholds["min_score"]:
                events.append({
                    "event": "port_scan_suspected", "severity": "high",
                    "device": _ref(src_ip, src["mac"]),
                    "details": {"score": score, "reasons": reasons,
                                "syn_packets": src["syn"],
                                "distinct_ports": len(src["dst_ports"]),
                                "distinct_hosts": len(src["dst_hosts"])},
                })
                suspects.append({"src_ip": src_ip, "score": score,
                                 "reasons": reasons})
        stats = {
            "sources": {
                ip: {
                    "syn": s["syn"], "synack": s["synack"], "probes": s["probes"],
                    "distinct_ports": len(s["dst_ports"]),
                    "distinct_hosts": len(s["dst_hosts"]),
                    "icmp_hosts": len(s["icmp_hosts"]),
                }
                for ip, s in sorted(self.sources.items(),
                                    key=lambda kv: -(kv[1]["syn"] + kv[1]["probes"]))[:20]
            },
            "suspects": suspects,
        }
        if flush:
            self.reset()
        return events, stats
