"""Configuration loading with deep merge over defaults."""

import copy
import json
import os

DEFAULTS = {
    "network": "192.168.1.0/24",
    "data_dir": "data",
    "scan": {
        "nmap_binary": "nmap",
        "discovery_args": "-sn",
        "port_scan_args": "-Pn -n -sT",
        "ports": [22, 80, 443, 8080],
        "timeout_seconds": 600,
    },
    "device_type_overrides": {},
    "mac_prefix_types": {},
    "severity": {
        "new_device": "medium",
        "device_gone": "medium",
        "ip_changed": "medium",
        "port_opened": "high",
        "port_closed": "low",
        "new_service": "high",
        "host_down": "medium",
        "host_recovered": "low",
        "snmp_device_down": "medium",
        "snmp_device_recovered": "low",
        "flow_port_scan_suspected": "high",
        "flow_volume_spike": "medium",
        "flow_new_exporter": "low",
        "port_scan_suspected": "high",
        "syn_flood_suspected": "high",
        "aggressive_probe_suspected": "high",
        "icmp_sweep_suspected": "medium",
        "tls_cert_expiring": "medium",
        "tls_cert_expired": "high",
        "tls_cert_changed": "medium",
        "tls_new_fingerprint": "low",
        "agent_registered": "low",
        "agent_down": "medium",
        "agent_recovered": "low",
    },
    "host_down_after_checks": 2,
    "otel": {
        "enabled": False,
        "endpoint": "http://127.0.0.1:4318",
        "service_name": "netwatch",
        "timeout_seconds": 5,
        "headers": {}
    },
    "sniff": {
        "enabled": True,
        "interface": "eth0",
        "promiscuous": True,
        "duration_seconds": 0,
        "window_seconds": 300,
        "allowed_dhcp_servers": [],
        "metrics_path": "netwatch_dns.prom",
        "sec": {
            "min_score": 60,
            "scan_distinct_ports": 20,
            "scan_distinct_hosts": 25,
            "syn_flood_packets": 200,
            "probe_packets": 10,
            "icmp_sweep_hosts": 50,
        },
        "dns_tunnel": {
            "min_score": 60,
            "label_length_threshold": 45,
            "entropy_threshold": 3.5,
            "unique_subdomains": 50,
            "txt_queries": 20,
            "nxdomain_ratio": 0.5,
            "min_queries": 10
        }
    },
    "snmp": {
        "targets": [],
        "community": "public",
        "timeout_seconds": 2.0,
        "retries": 1,
        "port": 161,
        "metrics_path": "netwatch_snmp.prom",
    },
    "flow": {
        "listen_host": "127.0.0.1",
        "port": 2055,
        "window_seconds": 300,
        "duration_seconds": 0,
        "metrics_path": "netwatch_flow.prom",
        "thresholds": {
            "scan_distinct_ports": 30,
            "scan_points": 60,
            "distinct_hosts": 25,
            "volume_spike_factor": 5.0,
            "min_windows": 3,
        },
    },
    "tls": {
        "enabled": True,
        "cert_warning_days": 30,
        "timeout_seconds": 5.0,
    },
    "agent": {
        "token": "change-me",
        "interval_seconds": 60,
        "endpoint": "http://127.0.0.1:9876/agent/ingest",
        "down_after_misses": 3,
    },
    "notifications": {
        "enabled": False,
        "severity_floor": "high",
        "cooldown_seconds": 300,
        "quiet_hours": None,
        "state_path": "notify_state.json",
        "sinks": [],
    },
    "report": {
        "enabled": True,
        "path": "report.md",
    },
    "metrics": {
        "enabled": True,
        "path": "netwatch.prom",
    },
    "serve": {
        "host": "127.0.0.1",
        "port": 9876,
    },
    "max_log_events": 5000,
}


def deep_merge(base, override):
    """Return a deep merge of ``override`` on top of ``base`` (new dict)."""
    result = copy.deepcopy(base)
    for key, value in (override or {}).items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = deep_merge(result[key], value)
        else:
            result[key] = copy.deepcopy(value)
    return result


def load_config(path=None):
    """Load config from ``path`` (JSON), deep-merged over DEFAULTS.

    If ``path`` is None, use ./config.json when present, otherwise defaults.
    """
    if path is None:
        path = os.path.join(os.getcwd(), "config.json")
        if not os.path.isfile(path):
            return copy.deepcopy(DEFAULTS)
    with open(path, "r", encoding="utf-8") as handle:
        user_config = json.load(handle)
    return deep_merge(DEFAULTS, user_config)


def data_file(config, *parts):
    """Resolve a path inside the configured data directory."""
    return os.path.join(config["data_dir"], *parts)


def severity_for(config, event):
    return config["severity"].get(event, "medium")
