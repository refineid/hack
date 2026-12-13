#!/usr/bin/env python3
# Copyright 2026 Petri Koistinen. Licensed under the Apache License, Version 2.0.
"""Development server for the passkey guestbook.

Serves the same `application()` the CGI entry point uses, over HTTP on
localhost, which browsers treat as a secure context. The relying party
identifier defaults to `localhost` and the origin to the URL the server
prints, so a local run needs no configuration.

    python3 devserver.py --port 8080
"""

from __future__ import annotations

import argparse
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

import passkeydemo

HOST = "127.0.0.1"
DEFAULT_PORT = 8080


class Handler(BaseHTTPRequestHandler):
    server_version = "passkeydemo-dev"
    sys_version = ""

    def do_GET(self) -> None:  # noqa: N802 - http.server names the methods
        self.dispatch(b"")

    def do_POST(self) -> None:  # noqa: N802 - http.server names the methods
        length = int(self.headers.get("Content-Length", "0"))
        self.dispatch(self.rfile.read(length))

    def dispatch(self, body: bytes) -> None:
        parts = urlsplit(self.path)
        environ = {
            "REQUEST_METHOD": self.command,
            "PATH_INFO": parts.path,
            "QUERY_STRING": parts.query,
            "CONTENT_TYPE": self.headers.get("Content-Type", ""),
            "REMOTE_ADDR": self.client_address[0],
        }
        status, headers, payload = passkeydemo.application(environ, body, self.server.config)
        code = int(status.split(" ", 1)[0])
        self.send_response(code)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, format: str, *args: object) -> None:
        print(f"{self.command} {self.path} -> {args[1] if len(args) > 1 else ''}".strip())


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--database", type=Path, default=None)
    arguments = parser.parse_args()
    origin = f"http://localhost:{arguments.port}"
    config = passkeydemo.Config(
        origin=os.environ.get("PASSKEYDEMO_ORIGIN", origin),
        rp_id=os.environ.get("PASSKEYDEMO_RP_ID", "localhost"),
        database=arguments.database or passkeydemo.BASE_DIR / "data" / "dev.sqlite3",
        key=passkeydemo.BASE_DIR / "data" / "dev.key",
    )
    server = ThreadingHTTPServer((HOST, arguments.port), Handler)
    server.config = config
    print(f"passkeydemo on {config.origin} (rp_id {config.rp_id})")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
