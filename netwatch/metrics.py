"""Prometheus textfile metrics and Grafana-friendly JSON outputs."""

import json
import os

from .changelog import read, unresolved, unresolved_older_than
from .diff import summarize
from .snapshot import atomic_write_json, utc_now_iso


def _parse_iso_to_epoch(value):
    from datetime import datetime, timezone

    if not value:
        return 0
    try:
        dt = datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        return int(dt.timestamp())
    except (TypeError, ValueError):
        return 0


def _escape_label(value):
    if value is None:
        return ""
    return str(value).replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def render_metrics(config, snapshot, duration_seconds, events, baseline, drift,
                   log_path, unresolved_old=0):
    lines = []
    now_epoch = _parse_iso_to_epoch(utc_now_iso())

    lines.append("# HELP netwatch_last_scan_timestamp Last scan time in unix seconds.")
    lines.append("# TYPE netwatch_last_scan_timestamp gauge")
    lines.append("netwatch_last_scan_timestamp %d" % _parse_iso_to_epoch(snapshot.get("timestamp")))

    lines.append("# HELP netwatch_scan_duration_seconds Duration of the last scan.")
    lines.append("# TYPE netwatch_scan_duration_seconds gauge")
    lines.append("netwatch_scan_duration_seconds %.3f" % (duration_seconds or 0.0))

    summary = summarize(snapshot)
    lines.append("# HELP netwatch_devices_total Devices in the last snapshot.")
    lines.append("# TYPE netwatch_devices_total gauge")
    lines.append("netwatch_devices_total %d" % summary["devices_total"])

    lines.append("# HELP netwatch_devices_by_type Devices grouped by type.")
    lines.append("# TYPE netwatch_devices_by_type gauge")
    for dtype in sorted(summary["devices_by_type"]):
        lines.append(
            'netwatch_devices_by_type{type="%s"} %d'
            % (_escape_label(dtype), summary["devices_by_type"][dtype])
        )

    lines.append("# HELP netwatch_open_ports_total Open ports in the last snapshot.")
    lines.append("# TYPE netwatch_open_ports_total gauge")
    lines.append("netwatch_open_ports_total %d" % summary["open_ports_total"])

    lines.append("# HELP netwatch_device_open_ports Open ports per device.")
    lines.append("# TYPE netwatch_device_open_ports gauge")
    for device in snapshot.get("devices", []):
        lines.append(
            'netwatch_device_open_ports{ip="%s",mac="%s",hostname="%s"} %d'
            % (
                _escape_label(device.get("ip")),
                _escape_label(device.get("mac") or ""),
                _escape_label(device.get("hostname") or ""),
                len(device.get("open_ports", [])),
            )
        )

    lines.append("# HELP netwatch_events Change events per type in the last scan.")
    lines.append("# TYPE netwatch_events gauge")
    counts = {}
    for event in events:
        counts[event["event"]] = counts.get(event["event"], 0) + 1
    for event_type in sorted(counts):
        lines.append('netwatch_events{type="%s"} %d' % (_escape_label(event_type), counts[event_type]))

    lines.append("# HELP netwatch_baseline_drift_percent Share of baseline devices gone or changed.")
    lines.append("# TYPE netwatch_baseline_drift_percent gauge")
    lines.append("netwatch_baseline_drift_percent %s" % drift)

    lines.append("# HELP netwatch_baseline_timestamp Baseline promotion time in unix seconds.")
    lines.append("# TYPE netwatch_baseline_timestamp gauge")
    meta = (baseline or {}).get("baseline_metadata", {})
    lines.append("netwatch_baseline_timestamp %d" % _parse_iso_to_epoch(meta.get("promoted_at")))

    unres = unresolved(log_path)
    lines.append("# HELP netwatch_unresolved_events Change log entries awaiting authorization.")
    lines.append("# TYPE netwatch_unresolved_events gauge")
    lines.append("netwatch_unresolved_events %d" % len(unres))

    lines.append("# HELP netwatch_unresolved_events_older_24h Unresolved entries older than 24h.")
    lines.append("# TYPE netwatch_unresolved_events_older_24h gauge")
    lines.append("netwatch_unresolved_events_older_24h %d" % unresolved_old)

    return "\n".join(lines) + "\n"


def write_outputs(config, snapshot, duration_seconds, scan_events, baseline, drift,
                  unresolved_old=0):
    """Write netwatch.prom, events.json, changelog.json, latest.json."""
    data_dir = config["data_dir"]
    os.makedirs(data_dir, exist_ok=True)
    from .changelog import LOG_FILENAME

    log_path = os.path.join(data_dir, LOG_FILENAME)

    outputs = {}
    if config.get("metrics", {}).get("enabled", True):
        prom = render_metrics(
            config, snapshot, duration_seconds, scan_events, baseline, drift,
            log_path, unresolved_old=unresolved_old,
        )
        prom_path = os.path.join(data_dir, config["metrics"].get("path", "netwatch.prom"))
        os.makedirs(os.path.dirname(os.path.abspath(prom_path)), exist_ok=True)
        with open(prom_path, "w", encoding="utf-8") as handle:
            handle.write(prom)
        outputs["metrics"] = prom_path

    events_path = os.path.join(data_dir, "events.json")
    atomic_write_json(events_path, scan_events)
    outputs["events"] = events_path

    changelog_entries = read(log_path)[-200:]
    changelog_path = os.path.join(data_dir, "changelog.json")
    atomic_write_json(changelog_path, changelog_entries)
    outputs["changelog"] = changelog_path

    latest = dict(snapshot)
    latest["summary"] = summarize(snapshot)
    if baseline:
        latest["baseline_metadata"] = baseline.get("baseline_metadata")
    latest_path = os.path.join(data_dir, "latest.json")
    atomic_write_json(latest_path, latest)
    outputs["latest"] = latest_path

    last_scan_path = os.path.join(data_dir, "last_scan.txt")
    with open(last_scan_path, "w", encoding="utf-8") as handle:
        handle.write("%s\n" % snapshot.get("scan_id"))
    outputs["last_scan"] = last_scan_path

    return outputs
