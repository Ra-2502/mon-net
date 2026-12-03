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
