"""Baseline promotion and host-down state tracking (atomic JSON writes)."""

import json
import os
import tempfile

from .snapshot import utc_now_iso


def baseline_path(data_dir):
    return os.path.join(data_dir, "baseline.json")


def state_path(data_dir):
    return os.path.join(data_dir, "state.json")


def atomic_write_json(path, payload):
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=directory, suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2)
            handle.write("\n")
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def promote(snapshot, data_dir, source_path=None):
    """Promote a snapshot to the baseline, stamping baseline_metadata."""
    baseline = dict(snapshot)
    baseline["baseline_metadata"] = {
        "promoted_at": utc_now_iso(),
        "promoted_from": source_path or snapshot.get("scan_id", "unknown"),
    }
    atomic_write_json(baseline_path(data_dir), baseline)
    return baseline


def load_baseline(data_dir):
    path = baseline_path(data_dir)
    if not os.path.exists(path):
        return None
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def load_state(data_dir):
    path = state_path(data_dir)
    if not os.path.exists(path):
        return {"devices": {}}
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def save_state(data_dir, state):
    atomic_write_json(state_path(data_dir), state)


def _ref(device):
    device = device or {}
    return {
        "key": device.get("key") or device.get("mac") or device.get("ip"),
        "mac": device.get("mac"),
        "ip": device.get("ip"),
        "hostname": device.get("hostname"),
        "device_type": device.get("device_type"),
    }


def host_state_events(state, baseline, current, threshold):
    """Update miss counters; return (host_down/host_recovered events, state).

    A baseline device missing from the current snapshot accumulates
    consecutive misses; after ``threshold`` consecutive misses host_down
    fires once. A previously-down device that reappears emits
    host_recovered and its counter resets.
    """
    devices = state.setdefault("devices", {})
    current_keys = {
        d.get("key") or d.get("mac") or d.get("ip") for d in current.get("devices", [])
    }
    events = []
    baseline_devices = (baseline or {}).get("devices", [])
    watched = {d.get("key") or d.get("mac") or d.get("ip"): d for d in baseline_devices}
    for key, device in watched.items():
        entry = devices.get(key) or {
            "misses": 0,
            "down": False,
            "device": _ref(device),
        }
        entry.setdefault("device", _ref(device))
        if key in current_keys:
            if entry.get("down"):
                events.append(
                    {
                        "event": "host_recovered",
                        "severity": "low",
                        "device": entry["device"],
                        "details": {},
                    }
                )
            devices[key] = {"misses": 0, "down": False, "device": entry["device"]}
        else:
            entry["misses"] = entry.get("misses", 0) + 1
            if not entry.get("down") and entry["misses"] >= threshold:
                entry["down"] = True
                events.append(
                    {
                        "event": "host_down",
                        "severity": "medium",
                        "device": entry["device"],
                        "details": {"consecutive_misses": entry["misses"]},
                    }
                )
            devices[key] = entry
    return events, state
