"""Loopback-only HTTP server exposing Grafana-friendly JSON files."""

import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ALLOWED_FILES = ("events.json", "changelog.json", "latest.json", "dns.json")


class NetWatchHandler(BaseHTTPRequestHandler):
    data_dir = "data"
    netwatch_config = {}

    def do_POST(self):
        if self.path.split("?")[0] != "/agent/ingest":
            self._send(404, {"error": "not found"})
            return
        length = int(self.headers.get("Content-Length") or 0)
        if length > 1_000_000:
            self._send(413, {"error": "payload too large"})
            return
        try:
            payload = json.loads(self.rfile.read(length))
            agent_id = str(payload.get("agent_id", ""))[:64]
            if not agent_id:
                raise ValueError("missing agent_id")
        except (ValueError, json.JSONDecodeError):
            self._send(400, {"error": "invalid payload"})
            return
        config = getattr(self, "netwatch_config", {}) or {}
        token = (config.get("agent", {}) or {}).get("token", "change-me")
        if self.headers.get("X-NetWatch-Token") != token:
            self._send(403, {"error": "bad token"})
            return
        agents_path = os.path.join(self.data_dir, "agents.json")
        agents = {}
        if os.path.isfile(agents_path):
            try:
                with open(agents_path, "r", encoding="utf-8") as handle:
                    agents = json.load(handle)
            except (json.JSONDecodeError, OSError):
                agents = {}
        from .agent import utc_iso, write_agent_metrics

        agents[agent_id] = {
            "hostname": str(payload.get("hostname", ""))[:128],
            "ip": self.client_address[0],
            "last_seen": utc_iso(),
            "metrics": payload.get("metrics", {}),
            "announced": agents.get(agent_id, {}).get("announced", False),
            "down": False,
        }
        atomic_write(agents_path, agents)
        health = {"agents": len(agents), "down": sum(1 for a in agents.values() if a.get("down"))}
        try:
            write_agent_metrics({"data_dir": self.data_dir}, health)
        except OSError:
            pass
        self._send(200, {"ok": True})

    def do_GET(self):
        name = os.path.basename(self.path.split("?")[0])
        if self.path.split("?")[0] != "/" + name or name not in ALLOWED_FILES:
            self._send(404, {"error": "not found"})
            return
        path = os.path.join(self.data_dir, name)
        if not os.path.isfile(path):
            self._send(404, {"error": "not available yet"})
            return
        try:
            with open(path, "rb") as handle:
                body = handle.read()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except OSError:
            self._send(500, {"error": "read failed"})

    def _send(self, code, payload):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        pass


def atomic_write(path, payload):
    import tempfile

    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(os.path.abspath(path)), suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def make_server(host, port, data_dir, config=None):
    handler = type("BoundNetWatchHandler", (NetWatchHandler,),
                   {"data_dir": data_dir, "netwatch_config": config or {}})
    return ThreadingHTTPServer((host, port), handler)


def serve(config):
    host = config.get("serve", {}).get("host", "127.0.0.1")
    port = int(config.get("serve", {}).get("port", 9876))
    data_dir = config["data_dir"]
    if host not in ("127.0.0.1", "localhost", "::1"):
        print(
            "refusing to bind non-loopback address %s (netwatch serves local data only)" % host,
            file=sys.stderr,
        )
        raise SystemExit(2)
    httpd = make_server(host, port, data_dir, config)
    print("netwatch serve listening on http://%s:%d (files: %s)" % (host, port, ", ".join(ALLOWED_FILES)))
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
