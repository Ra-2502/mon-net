"""Append-only JSONL change log with authorization updates and trimming."""

import json
import os
import tempfile
from datetime import datetime, timedelta, timezone

from .snapshot import utc_now_iso

LOG_FILENAME = "change_log.jsonl"


def now_utc():
    return datetime.now(timezone.utc)


def _parse_ts(value):
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None


def append(log_path, events, scan_id, timestamp=None, max_events=None):
    """Append diff events as log entries; returns the created entries.

    Each entry: {id, timestamp, scan_id, event, severity, device, details,
    authorized: null, note: ""}.
    """
    entries = read(log_path)
    existing_for_scan = sum(1 for e in entries if e.get("scan_id") == scan_id)
    created = []
    seq = existing_for_scan
    for event in events:
        seq += 1
        created.append(
            {
                "id": "evt-%s-%d" % (scan_id, seq),
                "timestamp": timestamp or event.get("timestamp") or utc_now_iso(),
                "scan_id": scan_id,
                "event": event["event"],
                "severity": event.get("severity"),
                "device": event.get("device"),
                "details": event.get("details", {}),
                "authorized": None,
                "note": "",
            }
        )
    entries.extend(created)
    write(entries, log_path, max_events)
    return created


def read(log_path):
    if not os.path.exists(log_path):
        return []
    entries = []
    with open(log_path, "r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            try:
                entries.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return entries


def write(entries, log_path, max_events=None):
    if max_events is not None:
        entries = trim(entries, max_events)
    directory = os.path.dirname(os.path.abspath(log_path))
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=directory, suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            for entry in entries:
                handle.write(json.dumps(entry) + "\n")
        os.replace(tmp, log_path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def trim(entries, max_events):
    """Keep only the most recent ``max_events`` entries."""
    if max_events is None or len(entries) <= max_events:
        return entries
    return entries[-max_events:]


def trim_file(log_path, max_events):
    entries = read(log_path)
    trimmed = trim(entries, max_events)
    if len(trimmed) != len(entries):
        write(trimmed, log_path)
    return trimmed


def update(log_path, event_id, authorized, note=None):
    """Set authorized (bool) and optional note on an entry. Returns entry/None."""
    entries = read(log_path)
    updated = None
    for entry in entries:
        if entry.get("id") == event_id:
            entry["authorized"] = bool(authorized)
            if note is not None:
                entry["note"] = note
            updated = entry
    if updated is not None:
        write(entries, log_path)
    return updated


def unresolved(log_path):
    return [e for e in read(log_path) if e.get("authorized") is None]


def unresolved_older_than(log_path, seconds=86400, now=None):
    now = now or now_utc()
    cutoff = now - timedelta(seconds=seconds)
    result = []
    for entry in unresolved(log_path):
        ts = _parse_ts(entry.get("timestamp"))
        if ts is not None and ts < cutoff:
            result.append(entry)
    return result
