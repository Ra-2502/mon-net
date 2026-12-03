"""Alert dispatch: netwatch events -> webhook / email / telegram / ntfy.

Stdlib-only. Every send failure is reported on stderr once per dispatch and
never raises into the monitoring pipeline.
"""

import json
import smtplib
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone

from .snapshot import atomic_write_json

SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2}


def _warn(message):
    print("netwatch notify: %s" % message, file=sys.stderr)


def severity_floor(config):
    floor = (config.get("notifications", {}) or {}).get("severity_floor", "high")
    return SEVERITY_ORDER.get(floor, 2)


def _within_quiet_hours(quiet, now):
    """Quiet window config: {"start": "23:00", "end": "07:00"}. Supports
    windows that cross midnight."""
    if not quiet or not quiet.get("start") or not quiet.get("end"):
        return False
    try:
        start_h, start_m = (int(x) for x in quiet["start"].split(":"))
        end_h, end_m = (int(x) for x in quiet["end"].split(":"))
    except ValueError:
        return False
    minutes = now.hour * 60 + now.minute
    start, end = start_h * 60 + start_m, end_h * 60 + end_m
    if start == end:
        return False
    if start < end:
        return start <= minutes < end
    return minutes >= start or minutes < end


def _event_key(event):
    device = event.get("device") or {}
    return "%s:%s" % (event.get("event"), device.get("key") or "-")


def _load_state(path):
    if not path:
        return {}
    try:
        with open(path, "r", encoding="utf-8") as handle:
            state = json.load(handle)
        return state if isinstance(state, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def _format_message(event):
    device = event.get("device") or {}
    details = json.dumps(event.get("details") or {}, sort_keys=True)
    subject = "netwatch: %s (%s)" % (event.get("event"), event.get("severity"))
    body = "\n".join([
        "Event:    %s" % event.get("event"),
        "Severity: %s" % event.get("severity"),
        "Device:   %s (ip=%s mac=%s type=%s)" % (
            device.get("hostname") or "-",
            device.get("ip") or "-",
            device.get("mac") or "-",
            device.get("device_type") or "-"),
        "Details:  %s" % details,
        "Scan:     %s" % (event.get("scan_id") or "-"),
        "Time:     %s" % event.get("timestamp"),
    ])
    return subject, body


def _http_json(url, payload, headers=None, timeout=10):
    request = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers=dict({"Content-Type": "application/json"}, **(headers or {})),
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.status


def _send_webhook(sink, subject, body, severity):
    headers = {"X-NetWatch-Severity": severity}
    headers.update(sink.get("headers") or {})
    return _http_json(sink["url"], {"title": subject, "body": body,
                                    "severity": severity}, headers)


def _send_ntfy(sink, subject, body, severity):
    server = sink.get("server", "https://ntfy.sh").rstrip("/")
    url = "%s/%s" % (server, sink["topic"])
    headers = {
        "Title": subject,
        "Priority": {"high": "high", "medium": "default", "low": "low"}[severity],
        "Tags": "netwatch",
    }
    if sink.get("token"):
        headers["Authorization"] = "Bearer %s" % sink["token"]
    request = urllib.request.Request(
        url, data=body.encode("utf-8"), headers=headers, method="POST")
    with urllib.request.urlopen(request, timeout=10) as response:
        return response.status


def _send_telegram(sink, subject, body, severity=None):
    api = sink.get("api_url", "https://api.telegram.org").rstrip("/")
    url = "%s/bot%s/sendMessage" % (api, sink["bot_token"])
    text = "*%s*\n%s" % (subject, body)
    return _http_json(url, {"chat_id": sink["chat_id"], "text": text,
                            "parse_mode": "Markdown"})


def _send_email(sink, subject, body, severity=None):
    from email.message import EmailMessage

    message = EmailMessage()
    message["Subject"] = subject
    message["From"] = sink["from_addr"]
    message["To"] = ", ".join(sink["to_addrs"])
    message.set_content(body)
    port = int(sink.get("smtp_port", 587))
    with smtplib.SMTP(sink["smtp_host"], port, timeout=15) as smtp:
        smtp.ehlo()
        if sink.get("use_starttls", True):
            smtp.starttls()
            smtp.ehlo()
        if sink.get("username"):
            smtp.login(sink["username"], sink["password"])
        smtp.send_message(message)


SENDERS = {
    "webhook": _send_webhook,
    "ntfy": _send_ntfy,
    "telegram": _send_telegram,
    "email": _send_email,
}


def dispatch(config, events, scan_id=None):
    """Send qualifying events to every configured sink. Fail-quiet.

    Returns the number of notifications actually dispatched per sink type:
    e.g. {"webhook": 2, "ntfy": 2}.
    """
    cfg = (config.get("notifications", {}) or {}) if config else {}
    if not cfg.get("enabled") or not events:
        return {}
    floor = severity_floor(config)
    cooldown = int(cfg.get("cooldown_seconds", 300))
    state_path = cfg.get("state_path")
    if state_path:
        import os
        state_path = os.path.join(config["data_dir"], state_path)
    state = _load_state(state_path)
    now = datetime.now(timezone.utc)
    quiet = cfg.get("quiet_hours")
    quiet_active = _within_quiet_hours(quiet, now)

    sent = {}
    for event in events:
        if SEVERITY_ORDER.get(event.get("severity"), 1) < floor:
            continue
        if quiet_active:
            continue
        key = _event_key(event)
        last = state.get(key, 0)
        if now.timestamp() - last < cooldown:
            continue
        state[key] = now.timestamp()
        subject, body = _format_message(event)
        body_with_scan = body
        if scan_id and not event.get("scan_id"):
            body_with_scan = body.replace(
                "Scan:     -", "Scan:     %s" % scan_id)
        for sink in cfg.get("sinks", []):
            sender = SENDERS.get(sink.get("type"))
            if not sender:
                _warn("unknown sink type %r" % sink.get("type"))
                continue
            try:
                sender(sink, subject, body_with_scan,
                       event.get("severity", "medium"))
                sent[sink["type"]] = sent.get(sink["type"], 0) + 1
            except (urllib.error.URLError, OSError, smtplib.SMTPException,
                    ValueError, KeyError) as exc:
                _warn("%s sink failed: %s" % (sink.get("type"), exc))
    if state_path and state:
        atomic_write_json(state_path, {"last_sent": state})
    return sent
