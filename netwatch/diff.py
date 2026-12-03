"""Pure diffing of snapshots into change events. No I/O here."""

DEFAULT_SEVERITY = {
    "new_device": "medium",
    "device_gone": "medium",
    "ip_changed": "medium",
    "port_opened": "high",
    "port_closed": "low",
    "new_service": "high",
    "host_down": "medium",
    "host_recovered": "low",
}


def _device_ref(device):
    return {
        "key": device.get("key") or device.get("mac") or device.get("ip"),
        "mac": device.get("mac"),
        "ip": device.get("ip"),
        "hostname": device.get("hostname"),
        "device_type": device.get("device_type"),
    }


def _index_devices(snapshot):
    index = {}
    for device in snapshot.get("devices", []):
        index[device.get("key") or device.get("mac") or device.get("ip")] = device
    return index


def _make_event(event, device, details, severity_map):
    return {
        "event": event,
        "severity": (severity_map or {}).get(event, DEFAULT_SEVERITY.get(event, "medium")),
        "device": _device_ref(device),
        "details": details,
    }


def diff_snapshots(baseline, current, severity=None):
    """Compare two snapshots and return a list of event dicts.

    Events cover: new_device, device_gone, ip_changed, port_opened,
    port_closed, new_service.
    """
    severity_map = dict(DEFAULT_SEVERITY)
    if severity:
        severity_map.update(severity)

    old_devices = _index_devices(baseline)
    new_devices = _index_devices(current)
    events = []

    for key, old in old_devices.items():
        new = new_devices.get(key)
        if new is None:
            events.append(_make_event("device_gone", old, {}, severity_map))
            continue
        if new.get("ip") != old.get("ip"):
            events.append(
                _make_event(
                    "ip_changed",
                    new,
                    {"old_ip": old.get("ip"), "new_ip": new.get("ip")},
                    severity_map,
                )
            )
        old_ports = {(p["protocol"], p["port"]): p for p in old.get("open_ports", [])}
        new_ports = {(p["protocol"], p["port"]): p for p in new.get("open_ports", [])}
        for proto_port in sorted(set(new_ports) - set(old_ports)):
            p = new_ports[proto_port]
            events.append(
                _make_event(
                    "port_opened",
                    new,
                    {"port": p["port"], "protocol": p["protocol"], "service": p["service"]},
                    severity_map,
                )
            )
        for proto_port in sorted(set(old_ports) - set(new_ports)):
            p = old_ports[proto_port]
            events.append(
                _make_event(
                    "port_closed",
                    new,
                    {"port": p["port"], "protocol": p["protocol"], "service": p["service"]},
                    severity_map,
                )
            )
        for proto_port in sorted(set(old_ports) & set(new_ports)):
            old_p = old_ports[proto_port]
            new_p = new_ports[proto_port]
            if old_p["service"] != new_p["service"]:
                events.append(
                    _make_event(
                        "new_service",
                        new,
                        {
                            "port": new_p["port"],
                            "protocol": new_p["protocol"],
                            "old_service": old_p["service"],
                            "new_service": new_p["service"],
                        },
                        severity_map,
                    )
                )
    for key, new in new_devices.items():
        if key not in old_devices:
            events.append(_make_event("new_device", new, {}, severity_map))

    return events


def summarize(snapshot):
    """Return device/port statistics for a snapshot."""
    devices = snapshot.get("devices", [])
    by_type = {}
    open_ports = 0
    for device in devices:
        by_type[device.get("device_type") or "unknown"] = (
            by_type.get(device.get("device_type") or "unknown", 0) + 1
        )
        open_ports += len(device.get("open_ports", []))
    return {
        "scan_id": snapshot.get("scan_id"),
        "timestamp": snapshot.get("timestamp"),
        "network": snapshot.get("network"),
        "devices_total": len(devices),
        "open_ports_total": open_ports,
        "devices_by_type": by_type,
    }


def changed_device_keys(events):
    keys = set()
    for event in events:
        key = (event.get("device") or {}).get("key")
        if key:
            keys.add(key)
    return keys


def drift_percent(baseline, current, events=None):
    """Percentage of baseline devices that are gone or changed.

    A baseline device counts as drifted when it is missing from the current
    snapshot or when at least one diff event was produced for it.
    """
    events = events if events is not None else diff_snapshots(baseline, current)
    baseline_devices = baseline.get("devices", [])
    if not baseline_devices:
        return 0.0
    baseline_keys = {
        d.get("key") or d.get("mac") or d.get("ip") for d in baseline_devices
    }
    drifted = changed_device_keys(events) & baseline_keys
    return round(100.0 * len(drifted) / len(baseline_keys), 1)
