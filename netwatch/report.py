"""Markdown report generation for the latest scan."""

import os

from .changelog import read, unresolved

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, None: 3}


def _ports_text(device):
    return ", ".join(
        "%s/%s %s" % (p["port"], p["protocol"], p["service"])
        for p in device.get("open_ports", [])
    ) or "-"


def _device_name(device):
    parts = []
    if device.get("hostname"):
        parts.append(device["hostname"])
    parts.append(device.get("ip") or "?")
    if device.get("mac"):
        parts.append(device["mac"])
    return " ".join(parts)


def _details_text(details):
    if not details:
        return "-"
    return ", ".join("%s=%s" % (k, v) for k, v in details.items())


def render_report(snapshot, events, log_path):
    lines = []
    lines.append("# NetWatch report")
    lines.append("")
    lines.append(
        "- **Scan:** %s (%s)" % (snapshot.get("scan_id"), snapshot.get("timestamp"))
    )
    lines.append("- **Network:** %s" % snapshot.get("network"))
    lines.append("- **Devices:** %d" % len(snapshot.get("devices", [])))
    lines.append("")

    lines.append("## Devices")
    lines.append("")
    lines.append("| MAC | IP | Hostname | Type | Open ports |")
    lines.append("| --- | --- | --- | --- | --- |")
    for device in snapshot.get("devices", []):
        lines.append(
            "| %s | %s | %s | %s | %s |"
            % (
                device.get("mac") or "-",
                device.get("ip") or "-",
                device.get("hostname") or "-",
                device.get("device_type") or "unknown",
                _ports_text(device),
            )
        )
    lines.append("")

    lines.append("## Changes (this scan)")
    lines.append("")
    if events:
        lines.append("| Severity | Event | Device | Details |")
        lines.append("| --- | --- | --- | --- |")
        for event in sorted(events, key=lambda e: SEVERITY_ORDER.get(e.get("severity"), 3)):
            lines.append(
                "| %s | %s | %s | %s |"
                % (
                    event.get("severity") or "-",
                    event.get("event"),
                    _device_name(event.get("device") or {}),
                    _details_text(event.get("details")),
                )
            )
    else:
        lines.append("_No changes against the baseline._")
    lines.append("")

    lines.append("## Unresolved change-log entries")
    lines.append("")
    unres = unresolved(log_path)
    if unres:
        for entry in unres:
            lines.append(
                "- `%s` %s (%s, %s) %s"
                % (
                    entry.get("id"),
                    entry.get("event"),
                    _device_name(entry.get("device") or {}),
                    entry.get("severity"),
                    _details_text(entry.get("details")),
                )
            )
        lines.append("")
        lines.append(
            "Authorize with: `netwatch log authorize EVENT_ID --authorized yes --note \"reviewed\"`"
        )
    else:
        lines.append("_Nothing awaiting authorization._")
    lines.append("")

    lines.append("## Full change log (latest %d entries)" % min(len(read(log_path)), 20))
    lines.append("")
    for entry in read(log_path)[-20:]:
        lines.append(
            "- `%s` %s %s %s (%s)"
            % (
                entry.get("id"),
                entry.get("timestamp"),
                entry.get("event"),
                _device_name(entry.get("device") or {}),
                entry.get("severity"),
            )
        )
    lines.append("")
    return "\n".join(lines)


def write_report(config, snapshot, events):
    report_cfg = config.get("report", {})
    if not report_cfg.get("enabled", True):
        return None
    path = os.path.join(config["data_dir"], report_cfg.get("path", "report.md"))
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    log_path = os.path.join(config["data_dir"], "change_log.jsonl")
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(render_report(snapshot, events, log_path))
    return path
