"""Tiny agent-based infrastructure monitoring - stdlib only, Linux.

``netwatch-agent`` (console script) collects host metrics from /proc and
os.statvfs and POSTs them to a netwatch serve ingest endpoint with a
shared-token. For remote agents, forward the monitor's loopback port over
SSH (``ssh -R 9876:127.0.0.1:9876 host``) - the server never binds a
public interface.

Proprietary algorithm: agent "staleness score" - expected reporting
cadence vs observed last_seen drives agent_down / agent_registered
events and netwatch_agents_down.
"""

import hashlib
import json
import os
import socket
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

from .baseline import atomic_write_json


def utc_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def machine_id():
    for path in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8") as handle:
                return handle.read().strip()[:32]
    return hashlib.sha256(socket.gethostname().encode()).hexdigest()[:32]


def collect(interval_hint=5.0):
    """One metrics sample. ``interval_hint`` spaces the two /proc/stat reads."""
    with open("/proc/stat", "r", encoding="utf-8") as handle:
        cpu1 = [int(x) for x in next(line.split()[1:] for line in handle if line.startswith("cpu "))]
    time.sleep(min(interval_hint, 1.0))
    with open("/proc/stat", "r", encoding="utf-8") as handle:
        cpu2 = [int(x) for x in next(line.split()[1:] for line in handle if line.startswith("cpu "))]
    d = sum(b - a for a, b in zip(cpu1, cpu2)) or 1
    cpu_percent = round(100.0 * (1.0 - (cpu2[3] - cpu1[3]) / d), 1)
    mem = {}
    with open("/proc/meminfo", "r", encoding="utf-8") as handle:
        for line in handle:
            key, _, rest = line.partition(":")
            mem[key.strip()] = int(rest.strip().split()[0]) * 1024
    mem_total, mem_avail = mem.get("MemTotal", 0), mem.get("MemAvailable", 0)
    load1, load5, load15 = (float(x) for x in open("/proc/loadavg").read().split()[:3])
    disk = os.statvfs("/")
    metrics = {
        "cpu_percent": cpu_percent,
        "mem_percent": round(100.0 * (mem_total - mem_avail) / mem_total, 1) if mem_total else 0,
        "mem_total_bytes": mem_total,
        "load1": load1, "load5": load5, "load15": load15,
        "disk_root_percent": round(100.0 * (1.0 - disk.f_bavail / disk.f_blocks), 1),
        "uptime_seconds": int(float(open("/proc/uptime").read().split()[0])),
    }
    return metrics


def agent_id():
    return "%s-%s" % (socket.gethostname(), machine_id()[:8])


def report_once(config):
    cfg = config.get("agent", {}) or {}
    payload = json.dumps({
        "agent_id": agent_id(),
        "hostname": socket.gethostname(),
        "timestamp": utc_iso(),
        "metrics": collect(cfg.get("interval_seconds", 60)),
    }).encode("utf-8")
    request = urllib.request.Request(
        cfg.get("endpoint", "http://127.0.0.1:9876/agent/ingest"),
        data=payload,
        headers={"Content-Type": "application/json", "X-NetWatch-Token": cfg.get("token", "change-me")},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=cfg.get("timeout_seconds", 10)) as response:
        return response.status == 200


def run(config):
    cfg = config.get("agent", {}) or {}
    interval = cfg.get("interval_seconds", 60)
    print("netwatch agent: %s -> %s every %ds" % (agent_id(), cfg.get("endpoint"), interval))
    while True:
        try:
            report_once(config)
        except (urllib.error.URLError, OSError, ValueError) as exc:
            print("agent report failed: %s" % exc, file=sys.stderr)
        try:
            time.sleep(interval)
        except KeyboardInterrupt:
            return 0


def agent_health(config, now=None):
    """Proprietary staleness check -> agent_down/agent_registered events."""
    cfg = config.get("agent", {}) or {}
    interval = cfg.get("interval_seconds", 60)
    grace = cfg.get("down_after_misses", 3) * interval
    path = os.path.join(config["data_dir"], "agents.json")
    if not os.path.exists(path):
        return [], {"agents": 0, "down": 0}
    with open(path, "r", encoding="utf-8") as handle:
        agents = json.load(handle)
    now = now or time.time()
    events = []
    down = 0
    for aid, info in agents.items():
        try:
            last = datetime.strptime(info["last_seen"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()
        except (KeyError, ValueError):
            continue
        if not info.get("announced"):
            info["announced"] = True
            events.append({
                "event": "agent_registered", "severity": "low",
                "device": {"key": aid, "mac": None, "ip": info.get("ip"), "hostname": info.get("hostname"), "device_type": "agent"},
                "details": {},
            })
        if now - last > grace:
            down += 1
            if not info.get("down"):
                info["down"] = True
                events.append({
                    "event": "agent_down", "severity": "medium",
                    "device": {"key": aid, "mac": None, "ip": info.get("ip"), "hostname": info.get("hostname"), "device_type": "agent"},
                    "details": {"last_seen": info["last_seen"], "silent_seconds": int(now - last)},
                })
        elif info.get("down"):
            info["down"] = False
            events.append({
                "event": "agent_recovered", "severity": "low",
                "device": {"key": aid, "mac": None, "ip": info.get("ip"), "hostname": info.get("hostname"), "device_type": "agent"},
                "details": {},
            })
    atomic_write_json(path, agents)
    return events, {"agents": len(agents), "down": down}


def write_agent_metrics(config, health):
    path = os.path.join(config["data_dir"], "netwatch_agents.prom")
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    lines = [
        "# HELP netwatch_agents_total Registered agents.",
        "# TYPE netwatch_agents_total gauge",
        "netwatch_agents_total %d" % health["agents"],
        "# HELP netwatch_agents_down Agents silent beyond the grace window.",
        "# TYPE netwatch_agents_down gauge",
        "netwatch_agents_down %d" % health["down"],
    ]
    agents_path = os.path.join(config["data_dir"], "agents.json")
    if os.path.exists(agents_path):
        with open(agents_path, "r", encoding="utf-8") as handle:
            agents = json.load(handle)
        for aid, info in agents.items():
            metrics = info.get("metrics", {})
            for name in ("cpu_percent", "mem_percent", "disk_root_percent", "load1"):
                if name in metrics:
                    lines.append('netwatch_agent_%s{agent="%s",hostname="%s"} %s' % (
                        name, aid.replace('"', ''), str(info.get("hostname", "")).replace('"', ''), metrics[name]))
    with open(path, "w", encoding="utf-8") as handle:
        handle.write("\n".join(lines) + "\n")
    return path
