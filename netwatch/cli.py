"""Command-line interface for netwatch."""

import argparse
import json
import os
import sys

from . import __version__
from . import baseline as baseline_mod
from . import changelog, diff, metrics, report as report_mod, serve, snapshot
from .config import data_file, load_config


def _add_config_arg(parser):
    parser.add_argument(
        "--config",
        default=None,
        help="Path to netwatch config JSON (default: ./config.json).",
    )


def build_parser():
    parser = argparse.ArgumentParser(
        prog="netwatch",
        description="Network change monitoring: discover, snapshot, diff, authorize.",
    )
    parser.add_argument("--version", action="version", version="netwatch %s" % __version__)
    parser.add_argument("--config", default=None, help="Path to netwatch config JSON.")
    sub = parser.add_subparsers(dest="command")

    p_scan = sub.add_parser("scan", help="Run discovery + port scan, diff, log, report.")
    _add_config_arg(p_scan)
    p_scan.add_argument("--target", default=None, help="Override the configured network/CIDR.")
    p_scan.add_argument(
        "--no-log", action="store_true", help="Do not append events to the change log."
    )

    p_diff = sub.add_parser("diff", help="Diff a snapshot against the baseline.")
    _add_config_arg(p_diff)
    p_diff.add_argument("snapshot", help="Path to a snapshot JSON file.")
    p_diff.add_argument("--baseline", default=None, help="Baseline path (default: <data_dir>/baseline.json).")

    p_base = sub.add_parser("baseline", help="Show or promote the baseline.")
    _add_config_arg(p_base)
    base_sub = p_base.add_subparsers(dest="baseline_command")
    base_show = base_sub.add_parser("show", help="Print baseline summary.")
    _add_config_arg(base_show)
    base_promote = base_sub.add_parser("promote", help="Promote a snapshot to baseline.")
    _add_config_arg(base_promote)
    base_promote.add_argument("snapshot", help="Path to a snapshot JSON file.")

    p_log = sub.add_parser("log", help="Inspect and manage the change log.")
    _add_config_arg(p_log)
    log_sub = p_log.add_subparsers(dest="log_command")
    log_list = log_sub.add_parser("list", help="List recent change-log entries.")
    _add_config_arg(log_list)
    log_list.add_argument("--limit", type=int, default=20)
    log_unres = log_sub.add_parser("unresolved", help="List entries awaiting authorization.")
    _add_config_arg(log_unres)
    log_unres.add_argument("--limit", type=int, default=20)
    log_auth = log_sub.add_parser("authorize", help="Authorize or reject an event.")
    _add_config_arg(log_auth)
    log_auth.add_argument("event_id")
    log_auth.add_argument("--authorized", choices=("yes", "no"), required=True)
    log_auth.add_argument("--note", default=None)
    log_auth.add_argument("--limit", type=int, default=20)

    p_report = sub.add_parser("report", help="Regenerate data/report.md from the latest snapshot.")
    _add_config_arg(p_report)

    p_serve = sub.add_parser("serve", help="Serve events/changelog/latest JSON on loopback.")
    _add_config_arg(p_serve)

    p_sniff = sub.add_parser("sniff", help="Passive DNS/DHCP monitor (Linux, root) with DNS-tunnel detection.")
    _add_config_arg(p_sniff)
    p_sniff.add_argument("--interface", default=None, help="Capture interface (default: config sniff.interface).")
    p_sniff.add_argument(
        "--duration", type=int, default=None,
        help="Seconds to capture (default: config sniff.duration_seconds, 0 = until Ctrl+C).",
    )

    p_snmp = sub.add_parser("snmp", help="Poll SNMP v2c device health and interface rates.")
    _add_config_arg(p_snmp)

    p_flow = sub.add_parser("flow", help="Collect NetFlow v5 and score talkers for scans.")
    _add_config_arg(p_flow)
    p_flow.add_argument(
        "--duration", type=int, default=None,
        help="Seconds to listen (default: config flow.duration_seconds, 0 = until Ctrl+C).",
    )

    p_agent = sub.add_parser("agent", help="Run the local host agent (report to netwatch serve).")
    _add_config_arg(p_agent)

    return parser


def _print_entries(entries):
    if not entries:
        print("(no entries)")
        return
    for entry in entries:
        device = entry.get("device") or {}
        auth = entry.get("authorized")
        auth_text = "unresolved" if auth is None else ("authorized" if auth else "rejected")
        print(
            "%s  %s  %-14s %-8s %-8s %s@%s  %s  %s"
            % (
                entry.get("id"),
                entry.get("timestamp"),
                entry.get("event"),
                entry.get("severity"),
                auth_text,
                device.get("mac") or "-",
                device.get("ip") or "-",
                json.dumps(entry.get("details") or {}, sort_keys=True),
                entry.get("note") or "",
            )
        )


def cmd_scan(args, config):
    snapshot_dict, duration = snapshot.scan_network(config, target=args.target)
    snap_path = snapshot.save_snapshot(config, snapshot_dict)

    baseline = baseline_mod.load_baseline(config["data_dir"])
    scan_events = []
    drift = 0.0
    if baseline:
        scan_events = diff.diff_snapshots(
            baseline, snapshot_dict, severity=config.get("severity")
        )
        drift = diff.drift_percent(baseline, snapshot_dict, scan_events)

    state = baseline_mod.load_state(config["data_dir"])
    threshold = config.get("host_down_after_checks", 2)
    host_events, state = baseline_mod.host_state_events(
        state, baseline, snapshot_dict, threshold
    )
    baseline_mod.save_state(config["data_dir"], state)
    scan_events.extend(host_events)

    from . import agent as agent_mod, tlsmon

    try:
        tls_events, _tls_results = tlsmon.check_devices(config, snapshot_dict)
        scan_events.extend(tls_events)
    except Exception as exc:
        print("tls check failed: %s" % exc, file=sys.stderr)
    try:
        agent_events, agent_health = agent_mod.agent_health(config)
        scan_events.extend(agent_events)
        agent_mod.write_agent_metrics(config, agent_health)
    except Exception as exc:
        print("agent health check failed: %s" % exc, file=sys.stderr)

    log_path = data_file(config, changelog.LOG_FILENAME)
    if not args.no_log and scan_events:
        changelog.append(
            log_path,
            scan_events,
            snapshot_dict["scan_id"],
            max_events=config.get("max_log_events"),
        )
    elif config.get("max_log_events") is not None:
        changelog.trim_file(log_path, config["max_log_events"])
    if scan_events:
        from . import notify

        notify.dispatch(config, scan_events, scan_id=snapshot_dict["scan_id"])

    from .changelog import unresolved_older_than

    unresolved_old = len(unresolved_older_than(log_path))
    outputs = metrics.write_outputs(
        config,
        snapshot_dict,
        duration,
        scan_events,
        baseline,
        drift,
        unresolved_old=unresolved_old,
    )
    report_path = report_mod.write_report(config, snapshot_dict, scan_events)

    from . import otel

    try:
        otel.export_scan(config, snapshot_dict, scan_events, duration, drift)
    except Exception as exc:
        print("otel export failed: %s" % exc, file=sys.stderr)

    summary = diff.summarize(snapshot_dict)
    print("scan_id:   %s" % snapshot_dict["scan_id"])
    print("snapshot:  %s" % snap_path)
    print("network:   %s" % snapshot_dict["network"])
    print("devices:   %d" % summary["devices_total"])
    print("open ports:%d" % summary["open_ports_total"])
    print("duration:  %.1fs" % duration)
    print("drift:     %s%%" % drift)
    if baseline:
        print("events:    %d" % len(scan_events))
        for event in scan_events:
            device = event.get("device") or {}
            print(
                "  - %-8s %-14s %s (ip=%s mac=%s) %s"
                % (
                    event.get("severity"),
                    event.get("event"),
                    device.get("key"),
                    device.get("ip"),
                    device.get("mac"),
                    json.dumps(event.get("details") or {}, sort_keys=True),
                )
            )
    else:
        print("events:    0 (no baseline yet - run 'netwatch baseline promote %s')" % snap_path)
    if report_path:
        print("report:    %s" % report_path)
    print("metrics:   %s" % outputs.get("metrics"))
    return 0


def cmd_diff(args, config):
    current = snapshot.load_snapshot(args.snapshot)
    baseline_path = args.baseline or baseline_mod.baseline_path(config["data_dir"])
    if not os.path.exists(baseline_path):
        print("no baseline at %s" % baseline_path, file=sys.stderr)
        return 1
    baseline = snapshot.load_snapshot(baseline_path)
    events = diff.diff_snapshots(baseline, current, severity=config.get("severity"))
    print("drift: %.1f%%" % diff.drift_percent(baseline, current, events))
    if not events:
        print("(no changes)")
    for event in events:
        device = event.get("device") or {}
        print(
            "%-8s %-14s %s %s"
            % (
                event.get("severity"),
                event.get("event"),
                device.get("key"),
                json.dumps(event.get("details") or {}, sort_keys=True),
            )
        )
    return 0


def cmd_baseline(args, config):
    if args.baseline_command in ("show", None):
        baseline = baseline_mod.load_baseline(config["data_dir"])
        if not baseline:
            print("no baseline (run: netwatch scan, then netwatch baseline promote <snapshot>)")
            return 1
        summary = diff.summarize(baseline)
        meta = baseline.get("baseline_metadata", {})
        print("scan_id:       %s" % baseline.get("scan_id"))
        print("timestamp:     %s" % baseline.get("timestamp"))
        print("network:       %s" % baseline.get("network"))
        print("devices:       %d" % summary["devices_total"])
        print("open ports:    %d" % summary["open_ports_total"])
        print("promoted_at:   %s" % meta.get("promoted_at"))
        print("promoted_from: %s" % meta.get("promoted_from"))
        return 0
    if args.baseline_command == "promote":
        snap = snapshot.load_snapshot(args.snapshot)
        baseline = baseline_mod.promote(snap, config["data_dir"], source_path=args.snapshot)
        print("baseline promoted from %s (promoted_at=%s)" % (
            args.snapshot, baseline["baseline_metadata"]["promoted_at"]))
        return 0
    return 1


def cmd_log(args, config):
    log_path = data_file(config, changelog.LOG_FILENAME)
    max_events = config.get("max_log_events")
    if args.log_command == "list":
        _print_entries(changelog.read(log_path)[-args.limit:][::-1])
        return 0
    if args.log_command == "unresolved":
        _print_entries(changelog.unresolved(log_path)[-args.limit:][::-1])
        return 0
    if args.log_command == "authorize":
        authorized = args.authorized == "yes"
        entry = changelog.update(log_path, args.event_id, authorized, note=args.note)
        if not entry:
            print("event not found: %s" % args.event_id, file=sys.stderr)
            return 1
        print("%s -> %s%s" % (
            entry["id"],
            "authorized" if authorized else "rejected",
            " (note: %s)" % entry["note"] if entry.get("note") else "",
        ))
        return 0
    return 1


def cmd_report(args, config):
    latest_path = data_file(config, "latest.json")
    if not os.path.exists(latest_path):
        print("no snapshot yet (run: netwatch scan)", file=sys.stderr)
        return 1
    snap = snapshot.load_snapshot(latest_path)
    snap.pop("summary", None)
    log_path = data_file(config, changelog.LOG_FILENAME)
    baseline = baseline_mod.load_baseline(config["data_dir"])
    events = []
    if baseline:
        events = diff.diff_snapshots(baseline, snap, severity=config.get("severity"))
    path = report_mod.write_report(config, snap, events)
    print("report written to %s" % path)
    return 0


def cmd_serve(args, config):
    serve.serve(config)
    return 0


def cmd_sniff(args, config):
    from . import sniff as sniff_mod

    if args.interface:
        config.setdefault("sniff", {})["interface"] = args.interface
    windows = sniff_mod.run_sniffer(config, duration_seconds=args.duration)
    print("sniff finished: %d window(s) flushed" % windows)
    return 0


def cmd_snmp(args, config):
    from . import snmp as snmp_mod

    stats, events = snmp_mod.poll_all(config)
    print("snmp poll: %d device(s) polled, %d event(s)" % (stats.get("polled", 0), len(events)))
    for event in events:
        device = event.get("device") or {}
        print("  - %-8s %-22s %s %s" % (
            event.get("severity"), event.get("event"), device.get("key"),
            json.dumps(event.get("details") or {}, sort_keys=True)))
    return 0


def cmd_flow(args, config):
    from . import flow as flow_mod

    windows = flow_mod.run_collector(config, duration_seconds=args.duration)
    print("flow collector finished: %d window(s) flushed" % windows)
    return 0


def cmd_agent(args, config):
    from . import agent as agent_mod

    agent_mod.run(config)
    return 0


COMMANDS = {
    "scan": cmd_scan,
    "diff": cmd_diff,
    "baseline": cmd_baseline,
    "log": cmd_log,
    "report": cmd_report,
    "serve": cmd_serve,
    "sniff": cmd_sniff,
    "snmp": cmd_snmp,
    "flow": cmd_flow,
    "agent": cmd_agent,
}


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "command", None):
        parser.print_help()
        return 2
    config = load_config(getattr(args, "config", None))
    return COMMANDS[args.command](args, config)


if __name__ == "__main__":
    sys.exit(main())
