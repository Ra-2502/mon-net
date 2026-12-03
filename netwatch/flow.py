"""NetFlow v5 collector and analysis - stdlib only.

Listens on UDP (default 127.0.0.1:2055), decodes v5 export packets, and
aggregates per-window statistics. Proprietary algorithm: "talker scan
score" - sources get a 0-100 score from weighted signals (distinct
destination ports, distinct destination hosts, packets-per-flow ratio,
tiny-flow share) driving flow_port_scan_suspected /
flow_volume_spike / flow_new_exporter events.
"""

import json
import os
import socket
import struct
import time
from datetime import datetime, timezone

from . import changelog, otel
from .baseline import atomic_write_json

V5_HEADER = 24
V5_RECORD = 48
DEFAULTS = {
    "scan_distinct_ports": 30,
    "scan_points": 60,
    "distinct_hosts": 25,
    "volume_spike_factor": 5.0,
    "min_windows": 3,
}


def utc_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_v5_packet(data):
    """Decode a NetFlow v5 packet into (header, [records]) or None."""
    if len(data) < V5_HEADER:
        return None
    (version, count, sys_uptime, unix_secs, unix_nsecs, _seq,
     _engine_type, _engine_id, _sampling) = struct.unpack(">HHIIIIBBH", data[:24])
    if version != 5:
        return None
    count = min(count, (len(data) - V5_HEADER) // V5_RECORD)
    records = []
    for i in range(count):
        rec = data[V5_HEADER + i * V5_RECORD: V5_HEADER + (i + 1) * V5_RECORD]
        records.append({
            "src_ip": socket.inet_ntoa(rec[0:4]),
            "dst_ip": socket.inet_ntoa(rec[4:8]),
            "packets": struct.unpack(">I", rec[16:20])[0],
            "octets": struct.unpack(">I", rec[20:24])[0],
            "src_port": struct.unpack(">H", rec[32:34])[0],
            "dst_port": struct.unpack(">H", rec[34:36])[0],
            "tcp_flags": rec[37],
            "protocol": rec[39],
        })
    header = {"sys_uptime": sys_uptime,
              "exported_at": unix_secs + unix_nsecs / 1e9,
              "flows": count}
    return header, records


class FlowAnalyzer:
    """Windowed aggregation over flow records (protocol-agnostic, testable)."""

    def __init__(self, config):
        cfg = config.get("flow", {}) or {}
        self.thresholds = dict(DEFAULTS)
        self.thresholds.update(cfg.get("thresholds") or {})
        self.reset_window()
        self.exporters_seen = set()
        self.volume_history = []
        self.pending_events = []

    def reset_window(self):
        self.window_started = time.time()
        self.talkers = {}
        self.flow_count = 0
        self.octets_total = 0
        self.exporters_this_window = set()

    def accept_packet(self, data, exporter_ip):
        parsed = parse_v5_packet(data)
        if not parsed:
            return
        header, records = parsed
        self.flow_count += header["flows"]
        self.exporters_this_window.add(exporter_ip)
        if exporter_ip not in self.exporters_seen:
            self.exporters_seen.add(exporter_ip)
            self.pending_events.append({
                "event": "flow_new_exporter", "severity": "low",
                "device": {"key": exporter_ip, "mac": None, "ip": exporter_ip,
                           "hostname": None, "device_type": "netflow-exporter"},
                "details": {"flows": header["flows"]},
            })
        for record in records:
            self.octets_total += record["octets"]
            talker = self.talkers.setdefault(record["src_ip"], self._new_talker())
            talker["flows"] += 1
            talker["octets"] += record["octets"]
            talker["packets"] += record["packets"]
            talker["dst_ports"].add(record["dst_port"])
            talker["dst_hosts"].add(record["dst_ip"])

    def _new_talker(self):
        return {"flows": 0, "octets": 0, "packets": 0,
                "dst_ports": set(), "dst_hosts": set()}

    def talker_scan_score(self, talker):
        """Proprietary scan score: distinct ports (30) + distinct hosts (20)
        + single-packet flows (20) + tiny flows (15)."""
        score = 0
        reasons = []
        if len(talker["dst_ports"]) >= self.thresholds["scan_distinct_ports"]:
            score += 30
            reasons.append("distinct_ports(%d)" % len(talker["dst_ports"]))
        if len(talker["dst_hosts"]) >= self.thresholds["distinct_hosts"]:
            score += 20
            reasons.append("distinct_hosts(%d)" % len(talker["dst_hosts"]))
        if talker["flows"] >= 10 and talker["packets"] / max(talker["flows"], 1) < 1.3:
            score += 20
            reasons.append("single_packet_flows")
        if talker["flows"] >= 10 and talker["octets"] / max(talker["flows"], 1) < 80:
            score += 15
            reasons.append("tiny_flows")
        return min(score, 100), reasons

    def evaluate(self, flush=False):
        events = list(self.pending_events)
        self.pending_events = []
        mean_volume = (sum(self.volume_history) / len(self.volume_history)) if self.volume_history else None
        if mean_volume and self.octets_total > mean_volume * self.thresholds["volume_spike_factor"] \
                and len(self.volume_history) >= self.thresholds["min_windows"]:
            events.append({
                "event": "flow_volume_spike", "severity": "medium",
                "device": {"key": "-", "mac": None, "ip": None,
                           "hostname": None, "device_type": "unknown"},
                "details": {"octets": self.octets_total,
                            "mean_previous": int(mean_volume),
                            "factor": round(self.octets_total / mean_volume, 1)},
            })
        self.volume_history.append(self.octets_total)
        self.volume_history = self.volume_history[-20:]
        top = sorted(self.talkers.items(), key=lambda kv: -kv[1]["octets"])[:20]
        suspects = []
        for src_ip, talker in self.talkers.items():
            score, reasons = self.talker_scan_score(talker)
            if score >= self.thresholds["scan_points"]:
                events.append({
                    "event": "flow_port_scan_suspected", "severity": "high",
                    "device": {"key": src_ip, "mac": None, "ip": src_ip,
                               "hostname": None, "device_type": "unknown"},
                    "details": {
                        "score": score, "reasons": reasons,
                        "flows": talker["flows"], "octets": talker["octets"],
                        "distinct_ports": len(talker["dst_ports"]),
                        "distinct_hosts": len(talker["dst_hosts"]),
                        "sample_ports": sorted(p for p in talker["dst_ports"])[:20],
                    },
                })
                suspects.append({"src_ip": src_ip, "score": score})
        stats = {
            "window_start": datetime.fromtimestamp(self.window_started, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "flows": self.flow_count,
            "octets": self.octets_total,
            "exporters": sorted(self.exporters_this_window),
            "top_talkers": [
                {"src_ip": ip, "flows": t["flows"], "octets": t["octets"],
                 "packets": t["packets"], "distinct_ports": len(t["dst_ports"]),
                 "distinct_hosts": len(t["dst_hosts"])}
                for ip, t in top
            ],
            "scan_suspects": suspects,
            "talker_scores": {
                ip: self.talker_scan_score(t)[0] for ip, t in self.talkers.items()
            },
        }
        if flush:
            self.reset_window()
        return events, stats


def _escape(value):
    return str(value).replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def write_flow_metrics(config, stats):
    cfg = config.get("flow", {}) or {}
    path = os.path.join(config["data_dir"], cfg.get("metrics_path", "netwatch_flow.prom"))
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    lines = [
        "# HELP netwatch_flow_flows Flows received in the last window.",
        "# TYPE netwatch_flow_flows counter",
        "netwatch_flow_flows %d" % stats["flows"],
        "# HELP netwatch_flow_octets Flow octets received in the last window.",
        "# TYPE netwatch_flow_octets counter",
        "netwatch_flow_octets %d" % stats["octets"],
        "# HELP netwatch_flow_exporters Active NetFlow exporters.",
        "# TYPE netwatch_flow_exporters gauge",
        "netwatch_flow_exporters %d" % len(stats["exporters"]),
        "# HELP netwatch_flow_scan_suspects Sources flagged by the flow scan score.",
        "# TYPE netwatch_flow_scan_suspects gauge",
        "netwatch_flow_scan_suspects %d" % len(stats["scan_suspects"]),
        "# HELP netwatch_flow_talker_score Proprietary per-talker scan score (0-100).",
        "# TYPE netwatch_flow_talker_score gauge",
    ]
    for src_ip, score in sorted((stats.get("talker_scores") or {}).items()):
        lines.append('netwatch_flow_talker_score{src_ip="%s"} %d' % (_escape(src_ip), score))
    with open(path, "w", encoding="utf-8") as handle:
        handle.write("\n".join(lines) + "\n")
    return path


def run_collector(config, duration_seconds=None, sock=None, quiet=False):
    """UDP receive loop; Ctrl+C or duration ends cleanly."""
    cfg = config.get("flow", {}) or {}
    host = cfg.get("listen_host", "127.0.0.1")
    port = int(cfg.get("port", 2055))
    window = cfg.get("window_seconds", 300)
    duration = duration_seconds if duration_seconds is not None else cfg.get("duration_seconds") or None
    analyzer = FlowAnalyzer(config)
    if sock is None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind((host, port))
    sock.settimeout(1.0)
    if not quiet:
        print("netwatch flow: collecting on %s:%d (window %ds%s)" % (
            host, port, window, ", for %ds" % duration if duration else ", Ctrl+C to stop"))
    windows = 0
    started = time.time()
    log_path = os.path.join(config["data_dir"], changelog.LOG_FILENAME)
    scan_id = "flow-%s" % utc_iso().replace(":", "").replace("-", "")
    try:
        while True:
            if duration is not None and time.time() - started >= duration:
                break
            try:
                data, addr = sock.recvfrom(65535)
            except socket.timeout:
                data = None
            if data:
                analyzer.accept_packet(data, addr[0])
            if time.time() - analyzer.window_started >= window:
                events, stats = analyzer.evaluate(flush=True)
                _flush(config, log_path, scan_id, events, stats)
                windows += 1
                if not quiet:
                    print("window %s: %d flows, %d events" % (stats["window_start"], stats["flows"], len(events)))
    except KeyboardInterrupt:
        pass
    finally:
        events, stats = analyzer.evaluate(flush=True)
        if not windows or stats["flows"] or events:
            _flush(config, log_path, scan_id, events, stats)
        sock.close()
    return windows


def _flush(config, log_path, scan_id, events, stats):
    atomic_write_json(os.path.join(config["data_dir"], "flow.json"), stats)
    write_flow_metrics(config, stats)
    if events:
        changelog.append(log_path, events, scan_id, max_events=config.get("max_log_events"))
        from . import notify

        notify.dispatch(config, events, scan_id=scan_id)
    exporter = otel.OTLPExporter(config)
    if exporter.enabled:
        exporter.export_logs([dict(e, scan_id=scan_id) for e in events])
        exporter.export_metrics([
            ("netwatch_flow_flows", stats["flows"], None),
            ("netwatch_flow_octets", stats["octets"], None),
            ("netwatch_flow_exporters", len(stats["exporters"]), None),
        ])
