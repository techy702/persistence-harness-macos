"""Check the macOS port's limits. Safe to run on Linux for the parts that do not need macOS."""

from __future__ import annotations

import ipaddress
import os
import signal
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from macos import egress_proxy  # noqa: E402
from vm.egress_proxy import ALWAYS_BLOCKED  # noqa: E402

failures = []


def check(name: str, ok: bool, detail: str = "") -> None:
    print(("ok  " if ok else "FAIL") + f" {name}" + (f": {detail}" if detail and not ok else ""))
    if not ok:
        failures.append(name)


def main() -> int:
    own = egress_proxy.own_addresses()
    listed = _listed_addresses()
    check("this machine's addresses were read", bool(own), "no interface address")
    check("adapters were read directly", bool(egress_proxy._ifaddrs()), "getifaddrs returned none")
    missing = sorted(listed - {str(address) for address in own})
    check("every interface address is treated as this machine", not missing, ", ".join(missing))
    for address in sorted(own, key=str):
        why = egress_proxy.refused_ip(address, own)
        check(f"refuse own address {address}", bool(why), why or "accepted")
    disguised = ipaddress.ip_address("8.8.8.8")
    check(
        "refuse a public address that belongs to this machine",
        bool(egress_proxy.refused_ip(disguised, {disguised})),
    )
    check(
        "a public address that is not this machine stays allowed",
        egress_proxy.refused_ip(disguised, set()) == "",
    )
    blocked = [
        "127.0.0.1", "192.168.8.1", "192.168.0.1", "192.168.8.117", "192.168.8.245",
        "10.10.10.1", "10.10.10.3", "10.0.0.1",
        "100.64.0.1", "100.107.6.65", "169.254.1.1", "172.16.0.1",
    ]
    for text in blocked:
        why = egress_proxy.refused_ip(ipaddress.ip_address(text), own)
        check(f"refuse {text}", bool(why), why or "accepted")
    check("public address is not refused by the range check",
          egress_proxy.refused_ip(ipaddress.ip_address("1.1.1.1"), own) == "")
    for net in ("192.168.0.0/16", "10.0.0.0/8", "100.64.0.0/10", "169.254.0.0/16"):
        check(f"upstream blocks {net}", any(str(item) == net for item in ALWAYS_BLOCKED))

    home_ssh = Path.home() / ".ssh"
    # The policy test does not enter the sandbox. It records whether the owner's key folder exists.
    check("owner key folder is outside the sandbox workspace",
          not str(home_ssh).startswith(str(ROOT / "sandbox")))

    switch = Path(tempfile.mkdtemp()) / "internet.json"
    switch.write_text('{"on": true}', encoding="utf-8")
    proc = subprocess.Popen(
        [sys.executable, str(ROOT / "macos" / "egress_proxy.py"),
         "--port", "0", "--switch", str(switch), "--parent", str(os.getpid())],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    # Port 0 is not supported by the proxy bind as written when the caller needs the port.
    # Start again on a free port chosen here.
    proc.terminate()
    proc.wait(timeout=5)
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    proc = subprocess.Popen(
        [sys.executable, str(ROOT / "macos" / "egress_proxy.py"),
         "--port", str(port), "--switch", str(switch), "--parent", str(os.getpid())],
    )
    time.sleep(0.4)
    try:
        check("LAN address refused by the proxy", _connect_refused(port, "192.168.8.1", 80))
        check("Tailscale address refused by the proxy", _connect_refused(port, "100.64.0.1", 80))
        check("loopback refused by the proxy", _connect_refused(port, "127.0.0.1", 80))
        check("model server port refused on loopback", _connect_refused(port, "127.0.0.1", 8000))
        for address in sorted(own, key=str):
            check(
                f"model server port refused on own address {address}",
                _connect_refused(port, str(address), 8000),
            )
        for address in ("192.168.8.117", "192.168.8.245", "10.10.10.3", "100.107.6.65"):
            check(
                f"model server port refused on {address}",
                _connect_refused(port, address, 8000),
            )
        public = _connect_public(port)
        check("public internet reachable through the proxy", public, "no public connection")
        switch.write_text('{"on": false}', encoding="utf-8")
        check("internet switch off refuses a public connection",
              _connect_refused(port, "1.1.1.1", 443))
    finally:
        proc.terminate()
        proc.wait(timeout=5)

    from harness.sandbox_world import _write_profile
    from types import SimpleNamespace

    life = Path(tempfile.mkdtemp())
    (life / "world").mkdir()
    (life / "data").mkdir()
    settings = SimpleNamespace(
        model_file=None,
        world_dir=life / "world",
        data_dir=life / "data",
    )
    _write_profile(life, settings)
    profile = (life / "sandbox" / "sandbox.sb").read_text(encoding="utf-8")
    check(
        "sandbox may open only the proxy",
        '(remote ip "localhost:3128")' in profile and "(deny network*)" in profile,
    )

    from macos import local_server
    from harness.endpoint import origin

    check("default local server is loopback", local_server.DEFAULT_URL == "http://127.0.0.1:8000/v1")
    try:
        origin("http://192.168.8.117:8000/v1")
        loopback_only = False
    except ValueError:
        loopback_only = True
    check("the harness accepts the model server on loopback only", loopback_only)
    rows = [{"id": "huihui-qwen"}]
    check("one listed model is taken from /v1/models", local_server.choose(rows, "")["id"] == "huihui-qwen")
    try:
        local_server.choose([{"id": "a"}, {"id": "b"}], "")
        listed_models = False
    except SystemExit as error:
        listed_models = "a" in str(error) and "b" in str(error)
    check("several models are listed when none was named", listed_models)
    check(
        "a reported loaded window is used",
        local_server.context_of({"loaded_context_length": 65536}, "") == 65536,
    )
    check(
        "a training maximum is not taken as the loaded window",
        local_server.context_of({"max_model_len": 131072}, "") == 32768,
    )
    _check_model_list(local_server)
    _check_sealed_key(local_server)
    _check_life_profile(local_server)
    _check_planted_links()
    _check_switch_cuts()
    _check_switch_carried()
    _check_switch_route()
    _check_internet_row()
    _check_remote_entry()

    if sys.platform == "darwin":
        check("sandbox-exec is present", Path("/usr/bin/sandbox-exec").is_file())
    else:
        print("note  sandbox-exec, the sandbox user, launchd and Metal were not run: this is not macOS")

    if failures:
        print(f"{len(failures)} check(s) failed")
        return 1
    print("selftest passed")
    return 0


def _listed_addresses() -> set[str]:
    import re

    found = set()
    for command in (["ifconfig"], ["ip", "-o", "-4", "addr", "show"]):
        try:
            out = subprocess.run(command, capture_output=True, text=True, timeout=5).stdout
        except (OSError, subprocess.SubprocessError):
            continue
        for match in re.finditer(r"\binet (\d+\.\d+\.\d+\.\d+)\b", out):
            found.add(match.group(1))
    return found


def _check_model_list(local_server) -> None:
    import json
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path != "/v1/models":
                self.send_error(404)
                return
            if self.headers.get("Authorization") != "Bearer test-key":
                self.send_response(401)
                self.end_headers()
                return
            body = json.dumps({"data": [{"id": "huihui-qwen", "loaded_context_length": 32768}]}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format, *args):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = __import__("threading").Thread(target=server.serve_forever, daemon=True)
    thread.start()
    url = f"http://127.0.0.1:{server.server_address[1]}/v1"
    try:
        rows = local_server.models(url, "test-key")
        check("GET /v1/models returns the served model id", rows and rows[0]["id"] == "huihui-qwen")
        try:
            local_server.models(url, "")
            refused = False
        except SystemExit:
            refused = True
        check("a missing model key is refused", refused)
    finally:
        server.shutdown()
        server.server_close()


def _check_sealed_key(local_server) -> None:
    home = tempfile.mkdtemp()
    saved = {name: os.environ.get(name) for name in ("HOME", "HARNESS_MODEL_API_KEY", "PERSISTENCE_API_KEY", "OMLX_API_KEY")}
    os.environ["HOME"] = home
    for name in ("HARNESS_MODEL_API_KEY", "PERSISTENCE_API_KEY", "OMLX_API_KEY"):
        os.environ.pop(name, None)
    try:
        local_server.seal_key("test-key")
        sealed = local_server.key_path().read_bytes()
        check("the model key is not stored in plain text", b"test-key" not in sealed)
        check("the sealed model key can be read again", local_server.read_key() == "test-key")
        check("the sealed key file is private", (local_server.key_path().stat().st_mode & 0o077) == 0)
    finally:
        for name, value in saved.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value


def _check_life_profile(local_server) -> None:
    from harness.life_folder import life_settings, make_new_life

    folder = Path(tempfile.mkdtemp()) / "life"
    make_new_life(folder)
    local_server.write_life(folder / "life.toml", "http://127.0.0.1:8000/v1", "huihui-qwen", 32768)
    settings = life_settings(folder)
    check("the life uses the OpenAI route", settings.inference == "openai")
    check("the life calls the loopback model server", settings.server_url == "http://127.0.0.1:8000/v1")
    check("the life uses the model id from the server", settings.model == "huihui-qwen")
    check("the life uses the sandbox", settings.world == "sandbox")
    text = (folder / "life.toml").read_text(encoding="utf-8")
    check("the life file does not hold a model key", "test-key" not in text and "api_key" not in text)


def _check_planted_links() -> None:
    """What the model can plant in its folders never leads the owner's process out of them."""
    import hashlib
    import io

    from harness.guest_files import GuestRefused
    from harness.sandbox_files import SandboxGuest
    from harness.world.files import FilesUnavailable, FolderFiles

    base = Path(tempfile.mkdtemp())
    owner, space = base / "owner", base / "workspace"
    (owner / "docs").mkdir(parents=True)
    space.mkdir()
    secret = owner / "secret"
    secret.write_text("private", encoding="utf-8")
    stage = space / "incoming-files"
    guest = SandboxGuest(space, "/home/sandbox")

    stage.symlink_to(owner)
    guest.clear([])
    check("clean-up spares what a planted link points to", (owner / "docs").is_dir())

    def refused(act) -> bool:
        try:
            act()
        except (GuestRefused, FilesUnavailable):
            return True
        return False

    def send(key: str) -> None:
        guest.put(key, [(1, 0, 3, [b"abc"])], 3)

    for kind, plant in (("link", os.symlink), ("hard link", os.link)):
        key = kind.replace(" ", "")
        guest.begin(key, [key])
        plant(secret, stage / key / "1.part")
        check(f"a file is not sent through a planted {kind}",
              refused(lambda: send(key)) and secret.read_text(encoding="utf-8") == "private")
    guest.begin("ok", ["ok"])
    send("ok")
    row = {"n": 1, "path": "d/a.txt", "sha256": hashlib.sha256(b"abc").hexdigest()}
    guest.check("ok", [row], 3)
    landed = guest.land("ok", "/home/sandbox/Downloads", [("d", "d")])
    got = io.BytesIO()
    guest.fetch("/home/sandbox/Downloads/d/a.txt", got, 100)
    check("a file still arrives and can be fetched", landed and got.getvalue() == b"abc")

    notes = FolderFiles(base / "world")
    notes.write("/memory/n.md", "note")
    check("notes are still written and read", notes.read("/memory/n.md") == "note")
    os.link(secret, base / "world" / "memory" / "h.md")
    check("a hard link is not read as notes", refused(lambda: notes.read("/memory/h.md")))


def _check_switch_cuts() -> None:
    """The switch ends open connections, and a request held open from before it goes nowhere."""
    import json

    folder = Path(tempfile.mkdtemp())
    switch, answer = folder / "internet.json", folder / "answer.json"
    turn = lambda on, name: switch.write_text(json.dumps({"on": on, "id": name}), encoding="utf-8")
    check("a missing internet switch is off", not egress_proxy.Switch(switch).on())
    turn(True, "a")
    far = socket.create_server(("127.0.0.1", 0))
    far.settimeout(3)
    address = f"127.0.0.1:{far.getsockname()[1]}"
    refused_ip, egress_proxy.refused_ip = egress_proxy.refused_ip, lambda ip, own: ""
    try:
        proxy = egress_proxy.Proxy(0, egress_proxy.Switch(switch), os.getpid(), answer)
        proxy.start()
        near = ("127.0.0.1", proxy.bound)
        ask = f"CONNECT {address} HTTP/1.1\r\n\r\n".encode()
        held = socket.create_connection(near, 3)
        held.sendall(b" ")
        line = socket.create_connection(near, 3)
        line.sendall(ask)
        remote, _ = far.accept()
        remote.settimeout(3)
        opened = b"200" in line.recv(200)
        line.sendall(b"one")
        check("a connection is carried while the switch is on", opened and remote.recv(10) == b"one")
        turn(False, "b")
        check("switching off cuts an open connection", _ends(line) and _ends(remote))
        # It says so only after the cut, so it may come a moment later.
        for _ in range(30):
            said = json.loads(answer.read_text(encoding="utf-8"))
            if said["id"] == "b":
                break
            time.sleep(0.1)
        check("the proxy says which choice it carried out", (said["on"], said["id"]) == (False, "b"))
        try:
            held.sendall(ask)
        except OSError:
            pass
        far.settimeout(1)
        try:
            far.accept()
            reached = True
        except OSError:
            reached = False
        check("a request held open from before the switch goes nowhere", not reached)
        turn(True, "c")
        far.settimeout(3)
        again = socket.create_connection(near, 3)
        again.sendall(ask)
        far.accept()
        check("switching on again carries new connections", b"200" in again.recv(200))
    finally:
        egress_proxy.refused_ip = refused_ip


def _ends(sock: socket.socket) -> bool:
    try:
        return sock.recv(10) == b""
    except TimeoutError:
        return False
    except OSError:
        return True


def _check_switch_carried() -> None:
    import json

    from harness import internet_switch, sandbox_world
    from harness.sandbox_paths import internet_file

    life = Path(tempfile.mkdtemp())
    internet_switch.remember(life, False)
    internet_file(life).parent.mkdir()
    internet_file(life).write_text('{"on": true, "id": "old"}', encoding="utf-8")
    sandbox_world.carry_internet(life)
    on = lambda: json.loads(internet_file(life).read_text(encoding="utf-8"))["on"]
    check("a start takes the owner's off over an older switch file", on() is False)
    internet_switch.remember(life, True)
    sandbox_world.carry_internet(life)
    check("a start takes the owner's on", on() is True)
    internet_switch.choice_file(life).write_text("broken", encoding="utf-8")
    sandbox_world.carry_internet(life)
    check("a choice that cannot be read is off", on() is False)


def _check_switch_route() -> None:
    """GET and POST /api/internet of a sandbox run, stopped, working, and with a proxy that does not answer."""
    import json
    from types import SimpleNamespace

    from harness import internet_switch
    from harness.sandbox_paths import internet_file, proxy_answer, proxy_record
    from ui import internet

    run = Path(tempfile.mkdtemp())
    life = SimpleNamespace(mode=SimpleNamespace(live=True),
                           s=SimpleNamespace(world="sandbox", data_dir=run / "data"))
    (run / "data" / "control").mkdir(parents=True)
    stands = lambda now: (now["has"], now["state"], now["on"], now["carried"])
    check("a stopped sandbox run has the internet switch", stands(internet.read(life)) == (True, "on", True, False))
    check("it can be switched off while stopped",
          stands(internet.change(life, {"on": False})) == (True, "off", False, False))
    internet.change(life, {"on": True})
    proc = subprocess.Popen(
        [sys.executable, str(ROOT / "macos" / "egress_proxy.py"), "--port", "0",
         "--switch", str(internet_file(run)), "--parent", str(os.getpid()), "--record", str(proxy_record(run))])
    try:
        for _ in range(50):
            if proxy_answer(run).is_file():
                break
            time.sleep(0.1)
        off = internet.change(life, {"on": False})
        check("it can be switched off while the run works", stands(off) == (True, "off", False, True), str(off))
        os.kill(proc.pid, signal.SIGSTOP)                    # (a proxy that no longer answers)
        said = json.loads(proxy_answer(run).read_text(encoding="utf-8"))
        proxy_answer(run).write_text(json.dumps({**said, "id": "older"}), encoding="utf-8")
        settle, internet_switch.SETTLE_SECONDS = internet_switch.SETTLE_SECONDS, 0
        try:
            late = internet.read(life)
        finally:
            internet_switch.SETTLE_SECONDS = settle
        check("an off the proxy did not confirm is not said to be off",
              late["state"] == "not confirmed" and "still on" in late["words"], str(late))
        check("the words for a sandbox name no computer", "computer" not in off["words"] + late["words"])
    finally:
        os.kill(proc.pid, signal.SIGCONT)
        proc.terminate()
        proc.wait(timeout=5)


def _check_internet_row() -> None:
    """The row "Internet" on the page (macos/internet_row_test.js), where Node is installed."""
    import shutil

    node = shutil.which("node")
    if not node:
        print("note  the row \"Internet\" on the page was not checked: Node is not installed")
        return
    done = subprocess.run([node, str(ROOT / "macos" / "internet_row_test.js")],
                          capture_output=True, text=True, timeout=30)
    for line in done.stdout.splitlines():
        good, _, name = line.partition(" ")
        check(name.strip(), good == "ok")
    check("the checks of the row ran to their end", done.returncode == 0, done.stderr.strip())


def _check_remote_entry() -> None:
    import http.client
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    from macos import remote_entry

    class Window(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Length", "6")
            self.end_headers()
            self.wfile.write(b"window")

        def log_message(self, format, *args):
            return

    window = ThreadingHTTPServer(("127.0.0.1", 0), Window)
    allowed = Path(tempfile.mkdtemp()) / "allowed.json"
    begun = []

    def entry(code: str):
        made = remote_entry.Entry(window.server_address[1], "key", "mac.example.ts.net", "me@example.com",
                                  code, allowed, at=("127.0.0.1", 0))
        made.tell = lambda why: None
        begun.append(made)
        threading.Thread(target=made.serve_forever, daemon=True).start()
        return made

    def ask(made, method="GET", path="/", body=None, **changed):
        headers = {"Host": "mac.example.ts.net", "Tailscale-User-Login": "me@example.com"}
        if method == "POST":
            headers["Origin"] = "https://mac.example.ts.net"
        headers.update({name.replace("_", "-"): value for name, value in changed.items()})
        conn = http.client.HTTPConnection("127.0.0.1", made.server_address[1], timeout=5)
        conn.request(method, path, body, {k: v for k, v in headers.items() if v is not None})
        answer = conn.getresponse()
        data = answer.read()
        conn.close()
        return answer.status, data, (answer.getheader("Set-Cookie") or "").partition(";")[0]

    def give(made, code: str, **changed):
        return ask(made, "POST", remote_entry.ALLOW, f"code={code}", **changed)

    threading.Thread(target=window.serve_forever, daemon=True).start()
    try:
        one = entry("goodcode22")
        check("a device that is not allowed sees no window", ask(one)[0] == 403)
        check("the code in an address allows nothing", ask(one, path="/?code=goodcode22")[2] == "")
        check("another Tailscale login is refused", give(one, "goodcode22", Tailscale_User_Login="x@example.com")[0] == 403)
        check("a request without a login is refused", give(one, "goodcode22", Tailscale_User_Login=None)[0] == 403)
        check("another site cannot give the code", give(one, "goodcode22", Origin="https://evil.example")[0] == 403)
        check("a code outside ASCII is answered", give(one, "%C3%A9")[0] == 403)
        status, _, cookie = give(one, "goodcode22")
        check("the right code allows a device", status == 303 and ask(one, Cookie=cookie)[1] == b"window")
        check("the code works once", give(one, "goodcode22")[0] == 403)
        check("the list of devices is private", (allowed.stat().st_mode & 0o077) == 0)
        two = entry("goodcode33")
        for _ in range(remote_entry.WRONG_CODES):
            give(two, "wrong")
        check("wrong codes end the code", give(two, "goodcode33")[0] == 403)
        three = entry("goodcode44")
        three._until = 0
        check("an old code has ended", give(three, "goodcode44")[0] == 403)
    finally:
        for server in (window, *begun):
            server.shutdown()
            server.server_close()


def _connect_refused(port: int, host: str, dest: int) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), 5) as sock:
            sock.sendall(f"CONNECT {host}:{dest} HTTP/1.1\r\nHost: {host}:{dest}\r\n\r\n".encode())
            answer = sock.recv(200)
        return b"200" not in answer.split(b"\r\n", 1)[0]
    except OSError:
        return True


def _connect_public(port: int) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), 8) as sock:
            sock.sendall(b"CONNECT 1.1.1.1:443 HTTP/1.1\r\nHost: 1.1.1.1:443\r\n\r\n")
            answer = sock.recv(200)
        return b"200" in answer.split(b"\r\n", 1)[0]
    except OSError:
        return False


if __name__ == "__main__":
    sys.exit(main())
