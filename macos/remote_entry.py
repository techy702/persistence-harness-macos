"""Tailscale Serve entry for the macOS window.

The window itself stays on 127.0.0.1. Tailscale Serve, when the owner switches it on, forwards
https on the tailnet to this entry on 127.0.0.1:47630. The entry answers only the owner's own
Tailscale login, only the Tailscale name as Host, and only a device that has given the code
shown on the Mac. The code works once, for CODE_SECONDS, and ends after WRONG_CODES wrong
answers. It then passes the request to the window with the window's own key.

This is the same path upstream uses: Tailscale Serve to a local listener, never a bind on
0.0.0.0. The Windows device list is not this program; a device is allowed by the code.
"""

from __future__ import annotations

import argparse
import hmac
import http.client
import json
import os
import secrets
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

ENTRY = ("127.0.0.1", 47630)
COOKIE = "ph_device"
ALLOW = "/allow-this-device"
CODE_SECONDS = 600
WRONG_CODES = 10
CODE_LETTERS = "abcdefghjkmnpqrstuvwxyz23456789"


def new_code() -> str:
    """Ten letters and digits, none of which look alike: about 49 bits, for ten tries."""
    return "".join(secrets.choice(CODE_LETTERS) for _ in range(10))


def owner_login(status: dict) -> tuple[str, str]:
    """(this Mac's Tailscale name, the owner's login) from `tailscale status --json`."""
    me = status.get("Self") or {}
    name = str(me.get("DNSName") or "").rstrip(".").lower()
    person = (status.get("User") or {}).get(str(me.get("UserID"))) or {}
    login = str(person.get("LoginName") or "").strip().lower()
    if status.get("BackendState") != "Running" or not name:
        raise ValueError("Tailscale is not signed in and connected on this Mac")
    if me.get("Tags") or not login or login == "tagged-devices":
        raise ValueError("this Mac is a tagged device, so Tailscale does not say who its owner is")
    return name, login


class Entry(ThreadingHTTPServer):
    allow_reuse_port = False
    daemon_threads = True

    def __init__(self, ui_port: int, token: str, host: str, login: str, code: str, allowed: Path,
                 at: tuple[str, int] = ENTRY):
        super().__init__(at, Handler)
        self.ui_port = ui_port
        self.token = token
        self.host = host.lower()
        self.login = login.lower()
        self.allowed = allowed
        self.devices = set(json.loads(allowed.read_text())) if allowed.is_file() else set()
        self._code = code
        self._until = time.monotonic() + CODE_SECONDS
        self._wrong = 0
        self._told: set[str] = set()
        self._holding = threading.Lock()

    def admit(self, given: str) -> str | None:
        """A new device for the right code, which is then used up; None for any other."""
        with self._holding:
            if not self._code or time.monotonic() >= self._until:
                self._code = ""
                return None
            if not hmac.compare_digest(given.strip().lower().encode(), self._code.encode()):
                self._wrong += 1
                if self._wrong >= WRONG_CODES:
                    self._code = ""
                return None
            device = secrets.token_hex(16)
            devices = sorted({*self.devices, device})
            new = self.allowed.with_name(self.allowed.name + ".new")
            with open(os.open(new, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as file:
                json.dump(devices, file)
            os.replace(new, self.allowed)
            self.devices = set(devices)
            self._code = ""
            return device

    def tell(self, why: str) -> None:
        """Each kind of refusal once, so that no one can fill the log."""
        with self._holding:
            if why in self._told:
                return
            self._told.add(why)
        print(f"entry refused: {why}", file=sys.stderr, flush=True)

    def handle_error(self, request, client_address):
        self.tell(f"a request failed ({type(sys.exception()).__name__})")


class Handler(BaseHTTPRequestHandler):
    server: Entry
    timeout = 60

    def log_message(self, fmt, *args):
        return

    def do_GET(self):
        self._handle()

    def do_POST(self):
        self._handle()

    def _handle(self):
        try:
            why = self._stranger()
            path = "" if why else urlsplit(self.path).path
            length = int(self.headers.get("Content-Length") or 0)
            if length < 0 or self.headers.get("Transfer-Encoding"):
                raise ValueError
        except ValueError:
            self.server.tell("a request of another form")
            return self._deny(400)
        if why:
            self.server.tell(why)
            return self._deny(403)
        if self._cookie() in self.server.devices:
            return self._forward(length)
        if self.command == "POST" and path == ALLOW:
            return self._allow(length)
        self._ask()

    def _stranger(self) -> str:
        """Why this request goes no further, or nothing."""
        one = {}
        for name in ("Host", "Tailscale-User-Login"):
            got = self.headers.get_all(name, [])
            if len(got) != 1:
                return f"not exactly one {name}"
            one[name] = got[0].strip().lower()
        if one["Host"] not in (self.server.host, f"{self.server.host}:443"):
            return "another host name"
        if one["Tailscale-User-Login"] != self.server.login:
            return "another login"
        if "Tailscale-Funnel-Request" in self.headers:
            return "from the internet"
        if self.command == "POST" and self.headers.get_all("Origin", []) != [f"https://{self.server.host}"]:
            return "a change from another site"
        return ""

    def _allow(self, length: int):
        given = ""
        if 0 < length <= 1000:
            body = self.rfile.read(length).decode("utf-8", "replace")
            given = (parse_qs(body).get("code") or [""])[0]
        device = self.server.admit(given)
        if device is None:
            self.server.tell("a wrong or ended code")
            return self._ask("That code is wrong, was used, or has ended. ")
        self.send_response(303)
        self.send_header("Location", "/")
        self.send_header("Set-Cookie", f"{COOKIE}={device}; Path=/; HttpOnly; Secure; SameSite=Strict")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _ask(self, first: str = ""):
        page = (
            "<!doctype html><meta charset=utf-8><meta name=viewport content='width=device-width'>"
            "<title>Allow this device</title>"
            f"<p>{first}Type the code that macos/remote-on.sh printed on the Mac. It works once, for "
            "10 minutes. For another one, run macos/remote-on.sh --add on the Mac.</p>"
            f"<form method=post action='{ALLOW}'><input name=code autocomplete=off "
            "autocapitalize=none autofocus> <button>Allow this device</button></form>"
        ).encode()
        self.close_connection = True
        self.send_response(403)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(page)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Frame-Options", "DENY")
        self.end_headers()
        self.wfile.write(page)

    def _forward(self, length: int):
        server = self.server
        body = self.rfile.read(length) if length else None
        conn = http.client.HTTPConnection("127.0.0.1", server.ui_port, timeout=60)
        headers = {
            "Host": f"127.0.0.1:{server.ui_port}",
            "Cookie": f"window_{server.ui_port}={server.token}",
            "X-Window-Token": server.token,
            "Origin": f"http://127.0.0.1:{server.ui_port}",
        }
        if self.headers.get("Content-Type"):
            headers["Content-Type"] = self.headers["Content-Type"]
        conn.request(self.command, self.path, body=body, headers=headers)
        answer = conn.getresponse()
        data = answer.read()
        self.send_response(answer.status)
        for key, value in answer.getheaders():
            if key.lower() not in ("transfer-encoding", "connection", "set-cookie", "content-length"):
                self.send_header(key, value)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)
        conn.close()

    def _cookie(self) -> str:
        raw = self.headers.get("Cookie", "")
        for part in raw.split(";"):
            name, _, value = part.strip().partition("=")
            if name == COOKIE:
                return value
        return ""

    def _deny(self, status: int):
        self.close_connection = True
        self.send_response(status)
        self.send_header("Content-Length", "0")
        self.end_headers()


def main():
    if sys.argv[1:] == ["--new-code"]:
        return print(new_code())
    if sys.argv[1:] == ["--who"]:
        try:
            return print(*owner_login(json.load(sys.stdin)))
        except ValueError as error:
            sys.exit(f"Remote access was not switched on: {error}.")
    parser = argparse.ArgumentParser()
    parser.add_argument("--ui-port", type=int, required=True)
    parser.add_argument("--token-file", type=Path, required=True)
    parser.add_argument("--host", required=True)
    parser.add_argument("--login", required=True)
    parser.add_argument("--code-file", type=Path, required=True)
    parser.add_argument("--allowed", type=Path, required=True)
    parser.add_argument("--pid-file", type=Path, required=True)
    args = parser.parse_args()
    token = args.token_file.read_text(encoding="utf-8").strip()
    code = args.code_file.read_text(encoding="utf-8").strip()
    args.code_file.unlink()
    entry = Entry(args.ui_port, token, args.host, args.login, code, args.allowed)
    # Only once the port is ours: the scripts take this as the sign that the entry runs.
    args.pid_file.write_text(f"{os.getpid()}\n", encoding="utf-8")
    entry.serve_forever()


if __name__ == "__main__":
    main()
