"""OpenTelemetry export via OTLP/HTTP JSON - stdlib only, no SDK.

Emits change events as OTel log records, scan/sniff metrics as OTel gauges,
and a span per scan. Point ``otel.endpoint`` at any OTLP/HTTP receiver
(OpenTelemetry Collector default port 4318, Grafana Cloud, etc.).

All export failures are swallowed after a single stderr warning: telemetry
must never break monitoring.
"""

import json
import os
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

SEVERITY_NUMBER = {"high": 17, "medium": 13, "low": 9}
SEVERITY_TEXT = {"high": "ERROR", "medium": "WARN", "low": "INFO"}


def _now_ns():
    return str(time.time_ns())


def _attr(key, value):
    if isinstance(value, bool):
        return {"key": key, "value": {"boolValue": value}}
    if isinstance(value, (int, float)):
        return {"key": key, "value": {"doubleValue": float(value)}}
    return {"key": key, "value": {"stringValue": str(value)}}


def _resource(service_name):
    return {"attributes": [_attr("service.name", service_name)]}


class OTLPExporter:
    def __init__(self, config):
        cfg = config.get("otel", {}) or {}
        self.enabled = bool(cfg.get("enabled", False))
        self.endpoint = (cfg.get("endpoint") or "http://127.0.0.1:4318").rstrip("/")
        self.service_name = cfg.get("service_name") or "netwatch"
        self.timeout = cfg.get("timeout_seconds", 5)
        self.headers = dict(cfg.get("headers") or {})
        self._warned = False

    def _post(self, path, payload):
        if not self.enabled:
            return False
        data = json.dumps(payload).encode("utf-8")
        request = urllib.request.Request(
            self.endpoint + path,
            data=data,
            headers={"Content-Type": "application/json", **self.headers},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                response.read()
            return True
        except (urllib.error.URLError, OSError, ValueError) as exc:
            if not self._warned:
                print("otel export to %s failed: %s (further failures silenced)" % (self.endpoint, exc), file=sys.stderr)
                self._warned = True
            return False

    def export_logs(self, records):
        """records: dicts with event, severity, device, details, timestamp, scan_id."""
        log_records = []
        for rec in records:
            severity = rec.get("severity") or "low"
            device = rec.get("device") or {}
            body = "%s on %s@%s" % (
                rec.get("event"),
                device.get("mac") or "-",
                device.get("ip") or "-",
            )
            attributes = [
                _attr("netwatch.event", rec.get("event")),
                _attr("netwatch.severity", severity),
                _attr("netwatch.scan_id", rec.get("scan_id") or ""),
            ]
            for key in ("mac", "ip", "hostname", "device_type", "key"):
                if device.get(key):
                    attributes.append(_attr("netwatch.device.%s" % key, device[key]))
            for key, value in (rec.get("details") or {}).items():
                attributes.append(_attr("netwatch.detail.%s" % key, value))
            ts = rec.get("timestamp") or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            try:
                ts_ns = str(int(datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp() * 1e9))
            except (TypeError, ValueError):
                ts_ns = _now_ns()
            log_records.append(
                {
                    "timeUnixNano": ts_ns,
                    "observedTimeUnixNano": _now_ns(),
                    "severityText": SEVERITY_TEXT.get(severity, "INFO"),
                    "severityNumber": SEVERITY_NUMBER.get(severity, 9),
                    "body": {"stringValue": body},
                    "attributes": attributes,
                }
            )
        if not log_records:
            return False
        payload = {
            "resourceLogs": [
                {
                    "resource": _resource(self.service_name),
                    "scopeLogs": [{"scope": {"name": "netwatch"}, "logRecords": log_records}],
                }
            ]
        }
        return self._post("/v1/logs", payload)

    def export_metrics(self, gauges):
        """gauges: list of (name, value, attributes_dict_or_None)."""
        metrics = []
        for name, value, attrs in gauges:
            point = {"timeUnixNano": _now_ns(), "asDouble": float(value)}
            if attrs:
                point["attributes"] = [_attr(k, v) for k, v in attrs.items()]
            metrics.append({"name": name, "gauge": {"dataPoints": [point]}})
        if not metrics:
            return False
        payload = {
            "resourceMetrics": [
                {
                    "resource": _resource(self.service_name),
                    "scopeMetrics": [{"scope": {"name": "netwatch"}, "metrics": metrics}],
                }
            ]
        }
        return self._post("/v1/metrics", payload)

    def export_span(self, name, start_epoch, end_epoch, attributes=None):
        trace_id = os.urandom(16).hex()
        span_id = os.urandom(8).hex()
        span = {
            "traceId": trace_id,
            "spanId": span_id,
            "name": name,
            "kind": 1,
            "startTimeUnixNano": str(int(start_epoch * 1e9)),
            "endTimeUnixNano": str(int(end_epoch * 1e9)),
            "attributes": [_attr(k, v) for k, v in (attributes or {}).items()],
            "status": {"code": 1},
        }
        payload = {
            "resourceSpans": [
                {
                    "resource": _resource(self.service_name),
                    "scopeSpans": [{"scope": {"name": "netwatch"}, "spans": [span]}],
                }
            ]
        }
        return self._post("/v1/traces", payload)


def export_scan(config, snapshot, events, duration_seconds, drift):
    """Send scan telemetry (span + event logs + gauges). No-op when disabled."""
    exporter = OTLPExporter(config)
    if not exporter.enabled:
        return
    now = time.time()
    exporter.export_span(
        "netwatch.scan",
        now - (duration_seconds or 0.0),
        now,
        {
            "netwatch.scan_id": snapshot.get("scan_id"),
            "netwatch.network": snapshot.get("network"),
            "netwatch.devices": len(snapshot.get("devices", [])),
            "netwatch.drift_percent": drift,
        },
    )
    scan_id = snapshot.get("scan_id")
    exporter.export_logs([dict(e, scan_id=scan_id) for e in events])
    from .diff import summarize

    summary = summarize(snapshot)
    gauges = [
        ("netwatch_devices_total", summary["devices_total"], None),
        ("netwatch_open_ports_total", summary["open_ports_total"], None),
        ("netwatch_baseline_drift_percent", drift, None),
    ]
    for event_type, count in sorted(
        {e["event"]: 1 for e in events}.items()
    ):
        gauges.append(("netwatch_events", sum(1 for e in events if e["event"] == event_type), {"type": event_type}))
    for dtype, count in sorted(summary["devices_by_type"].items()):
        gauges.append(("netwatch_devices_by_type", count, {"type": dtype}))
    exporter.export_metrics(gauges)
