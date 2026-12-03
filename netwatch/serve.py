"""Loopback-only HTTP server exposing Grafana-friendly JSON files."""

import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ALLOWED_FILES = ("events.json", "changelog.json", "latest.json", "dns.json")


class NetWatchHandler(BaseHTTPRequestHandler):
    data_dir = "data"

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


def make_server(host, port, data_dir):
    handler = type("BoundNetWatchHandler", (NetWatchHandler,), {"data_dir": data_dir})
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
    httpd = make_server(host, port, data_dir)
    print("netwatch serve listening on http://%s:%d (files: %s)" % (host, port, ", ".join(ALLOWED_FILES)))
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
