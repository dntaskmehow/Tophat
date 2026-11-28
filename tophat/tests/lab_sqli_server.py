#!/usr/bin/env python3
"""Minimal intentional SQLi lab (localhost only)."""
from __future__ import annotations

import json
import sqlite3
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

PORT = 48777


def _db() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE users (id INTEGER, name TEXT, secret TEXT)")
    conn.execute("CREATE TABLE config (k TEXT, v TEXT)")
    conn.executemany(
        "INSERT INTO users VALUES (?,?,?)",
        [(1, "admin", "tophat-demo-secret"), (2, "guest", "nothing-here")],
    )
    conn.executemany("INSERT INTO config VALUES (?,?)", [("version", "sqlite-lab-1.0")])
    return conn


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args) -> None:
        print(f"[lab] {self.address_string()} {fmt % args}", flush=True)

    def do_GET(self) -> None:  # noqa: N802
        qs = parse_qs(urlparse(self.path).query)
        id_ = qs.get("id", ["1"])[0]
        conn = _db()
        body = ""
        try:
            q = f"SELECT id,name,secret FROM users WHERE id={id_}"
            rows = conn.execute(q).fetchall()
            body = json.dumps({"ok": True, "rows": rows})
        except sqlite3.Error as e:
            body = json.dumps({"ok": False, "error": str(e), "driver": "sqlite"})
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body.encode())

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length).decode("utf-8", errors="replace")
        try:
            data = json.loads(raw) if raw else {}
        except json.JSONDecodeError:
            data = {}
        user = str(data.get("username", "x"))
        conn = _db()
        try:
            q = f"SELECT id FROM users WHERE name='{user}'"
            rows = conn.execute(q).fetchall()
            body = json.dumps({"ok": True, "match": len(rows)})
        except sqlite3.Error as e:
            body = json.dumps({"ok": False, "error": str(e), "sqlstate": "syntax"})
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body.encode())


def main() -> None:
    srv = HTTPServer(("127.0.0.1", PORT), Handler)
    print(f"lab SQLi server http://127.0.0.1:{PORT}/sql?id=1", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()