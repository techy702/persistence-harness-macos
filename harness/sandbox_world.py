"""The model's computer on macOS: a confined workspace, a browser, and the limited internet.

No virtual machine. Commands run under sandbox-exec when that program is there, and as the
dedicated sandbox user when setup created one and a limited sudo rule allows that one switch.
The model server is not reachable from these commands. The only network path is the egress
proxy on 127.0.0.1.
"""

from __future__ import annotations

import hashlib
import json
import re
import os
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

from . import internet_switch
from .sandbox_paths import PROXY_PORT, USER, internet_file, profile_file, proxy_answer, proxy_record, root, screen_file, workspace
from .world.desktop import DesktopError, DesktopUnavailable
from .world.files import FolderFiles
from .world.shell import MAX_BYTES, ShellResult
from .world.web import CurlFetcher
from .world.websearch import WebSearch
from .world_tools import World

BROWSER_CANDIDATES = (
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Chromium.app/Contents/MacOS/Chromium",
    "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
    "chromium",
    "google-chrome",
    "chromium-browser",
)


def sandbox_world(settings) -> World:
    life = Path(settings.data_dir).parent
    home = workspace(life)
    home.mkdir(parents=True, exist_ok=True)
    (home / "home").mkdir(exist_ok=True)
    (Path(settings.world_dir) / "memory").mkdir(parents=True, exist_ok=True)
    (Path(settings.world_dir) / "screens").mkdir(parents=True, exist_ok=True)
    _write_profile(life, settings)
    _ensure_proxy(life)
    shell = SandboxShell(life, home, Path(settings.world_dir))
    fetcher = CurlFetcher(shell, proxy=f"http://127.0.0.1:{PROXY_PORT}")
    search = WebSearch.of(fetcher, tuple(getattr(settings, "search_sites", ())))
    files = FolderFiles(settings.world_dir)
    desktop = SandboxDesktop(life, shell)
    return World(shell, fetcher, search, desktop, files)


class SandboxShell:
    """Runs one command inside the sandbox. `own_user` lets file sending use the same path."""

    own_user = USER
    takes_own = False
    local_proxy = True

    def __init__(self, life: Path, home: Path, world_dir: Path):
        self.life = Path(life)
        self.home = Path(home)
        self.world_dir = Path(world_dir)

    def run(self, command: str, timeout: float, login: bool = True, **_ignored) -> ShellResult:
        if command.strip() == "df -P -B1 / | tail -n 1":
            return self._disk()
        argv = self._argv(self._guest_paths(command))
        try:
            # In a group of its own, so that a time-out ends what the command started too, and
            # not only the sudo or shell this process sees.
            running = subprocess.Popen(
                argv, cwd=self.home, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, env=_clean_env(self.home), start_new_session=True,
            )
        except OSError as error:
            return ShellResult(f"the sandbox could not run the command ({error})", 127, False)
        try:
            out, err = running.communicate(timeout=max(1, timeout))
        except subprocess.TimeoutExpired as ended:
            _end_group(running, switched=argv[0] == "sudo")
            try:
                out, err = running.communicate(timeout=5)
            except subprocess.TimeoutExpired as still:
                # A process that left the group holds the output open. The next stop ends it.
                out, err = still.stdout or ended.stdout or b"", still.stderr or ended.stderr or b""
                for pipe in (running.stdout, running.stderr):
                    pipe.close()
            return ShellResult((out + err).decode("utf-8", "replace")[:MAX_BYTES], None, True)
        except BaseException:
            _end_group(running, switched=argv[0] == "sudo")
            raise
        output = (out + err)[:MAX_BYTES]
        return ShellResult(output.decode("utf-8", "replace"), running.returncode, False)

    def _argv(self, command: str) -> list[str]:
        limited = (
            "ulimit -t 300 2>/dev/null; ulimit -n 256 2>/dev/null; "
            "ulimit -f 1048576 2>/dev/null; " + command
        )
        inner = ["/bin/bash", "--noprofile", "--norc", "-c", limited]
        wrapped = inner
        if shutil.which("sandbox-exec") and profile_file(self.life).is_file():
            # sudo adds SUDO_USER, SUDO_HOME, SUDO_UID, SUDO_GID and SUDO_COMMAND, which name
            # the owner. Inside the sandbox, start the command again with only the clean
            # environment. The sudo rule allows only sandbox-exec, so env goes after it.
            clean = [f"{key}={value}" for key, value in _clean_env(self.home).items()]
            wrapped = ["sandbox-exec", "-f", str(profile_file(self.life)), "/usr/bin/env", "-i", *clean, *inner]
        if _can_switch_user():
            wrapped = ["sudo", "-n", "-u", USER, "--", *wrapped]
        return wrapped

    def _disk(self) -> ShellResult:
        usage = shutil.disk_usage(self.home)
        used, free = usage.used, usage.free
        line = f"/dev/sandbox {used + free} {used} {free} 1% /\n"
        return ShellResult(line, 0, False)

    def end_runs(self, tokens, seconds, cancel=None, give_up=None):
        """End what commands left running. Commands here carry no token, so it is all or nothing."""
        ended, _ = end_commands()
        return {token: "gone" if ended else "left" for token in tokens}

    def _guest_paths(self, command: str) -> str:
        """The model is told /memory and /home/sandbox. Those names are folders of this life."""
        memory = str(self.world_dir / "memory")
        guest_home = str(self.home / "home")
        command = re.sub(r"/memory(?=/|\"|'|\s|$)", memory, command)
        command = re.sub(r"/home/sandbox(?=/|\"|'|\s|$)", guest_home, command)
        return command


class SandboxDesktop:
    """A browser the model drives. There is no full macOS desktop and no window manager."""

    def __init__(self, life: Path, shell: SandboxShell):
        self.life = Path(life)
        self.shell = shell
        self.url = "about:blank"

    def screenshot(self) -> bytes:
        browser = _browser()
        if not browser:
            raise DesktopUnavailable("no browser is installed for the sandbox to drive")
        target = Path(self.shell.world_dir) / "screens" / "latest.png"
        target.parent.mkdir(parents=True, exist_ok=True)
        profile = root(self.life) / "browser"
        profile.mkdir(parents=True, exist_ok=True)
        command = (
            f"{_quote(browser)} --headless=new --disable-gpu --no-first-run "
            f"--user-data-dir={_quote(str(profile))} --window-size=1280,800 "
            f"--proxy-server=http://127.0.0.1:{PROXY_PORT} "
            f"--screenshot={_quote(str(target))} {_quote(self.url)}"
        )
        result = self.shell.run(command, 40, login=False)
        if not target.is_file():
            raise DesktopUnavailable(result.output.strip() or "the browser made no picture")
        data = target.read_bytes()
        if data[:8] != b"\x89PNG\r\n\x1a\n":
            raise DesktopUnavailable("the browser picture was not a PNG")
        return data

    def size(self) -> tuple[int, int]:
        return 1280, 800

    def move(self, x: int, y: int) -> None:
        self._note(f"move {x} {y}")

    def click(self, x: int, y: int, button: str = "left", double: bool = False) -> None:
        self._note(f"click {button} {x} {y}{' twice' if double else ''}")

    def type_text(self, text: str) -> None:
        if text.startswith("http://") or text.startswith("https://"):
            self.url = text.split()[0]
        self._note("type")

    def key(self, combo: str) -> None:
        if combo.lower() in ("return", "enter") and self.url == "about:blank":
            pass
        self._note(f"key {combo}")

    def scroll(self, x: int, y: int, amount: int) -> None:
        self._note(f"scroll {amount}")

    def _note(self, what: str) -> None:
        path = root(self.life) / "desktop.log"
        with path.open("a", encoding="utf-8") as log:
            log.write(f"{time.time():.0f} {what}\n")


def stop_sandbox(life: Path) -> tuple[bool, str]:
    """End the proxy, then every process of the sandbox account: the model's commands, what they
    left running, and its browser. True only when none is left."""
    way_out, said = _end_proxy(proxy_record(life))
    ended, commands = end_commands()
    return way_out and ended, f"{said}; {commands}"


def end_commands(seconds: float = 10.0) -> tuple[bool, str]:
    """End every process of the sandbox account, and look that none is left.

    A process can leave its group or session but not its account, so the account is what is
    ended, whichever life it worked for. The sudo rule of setup-sandbox.sh allows sandbox-exec
    as that account, so the signal is sent by the account itself; -1 is all of its processes
    and no one else's."""
    uid = _account()
    if uid is None:
        return False, ("there is no sandbox account (macos/setup-sandbox.sh makes it), so what the "
                       "model's commands left running cannot be told from the owner's processes")
    deadline, first = time.monotonic() + seconds, None
    while True:
        left = _processes_of(uid)
        if left is None:
            return False, "NOT KNOWN: the processes of the sandbox account could not be listed"
        first = len(left) if first is None else first
        if not left:
            return True, f"{first} process(es) of the model's commands ended" if first else \
                "no command of the model was running"
        if time.monotonic() >= deadline:
            return False, (f"NOT ENDED: {len(left)} process(es) of the sandbox account still run "
                           f"({', '.join(map(str, left[:10]))}). To end them: "
                           f"sudo pkill -KILL -u {USER}")
        _signal_as_account("-1")
        time.sleep(0.1)


def _account() -> int | None:
    try:
        import pwd
        return pwd.getpwnam(USER).pw_uid
    except (ImportError, KeyError):
        return None


def _processes_of(uid: int) -> list[int] | None:
    try:
        done = subprocess.run(["/bin/ps", "-axo", "uid=,ruid=,pid=,stat="], capture_output=True,
                              text=True, timeout=5)
    except (OSError, subprocess.SubprocessError):
        return None
    rows = [line.split() for line in done.stdout.splitlines()]
    if done.returncode or not rows:
        return None
    return [int(row[2]) for row in rows
            if len(row) == 4 and str(uid) in row[:2] and not row[3].startswith("Z")]


def _signal_as_account(target: str) -> None:
    """SIGKILL as the sandbox account. Whether it worked is looked at, not taken from here."""
    try:
        subprocess.run(
            ["sudo", "-n", "-u", USER, "--", "/usr/bin/sandbox-exec", "-p",
             "(version 1)(allow default)", "/bin/kill", "-KILL", "--", target],
            stdin=subprocess.DEVNULL, capture_output=True, timeout=5,
        )
    except (OSError, subprocess.SubprocessError):
        pass


def _end_group(running: subprocess.Popen, switched: bool) -> None:
    """End a command with all that is still in its group."""
    if switched:
        _signal_as_account(f"-{running.pid}")
        return
    try:
        os.killpg(running.pid, signal.SIGKILL)
    except OSError:
        pass


def _proxy_pid(record: Path) -> int | None:
    """The proxy's id, only while that process is the proxy: the record outlives it, and the id
    may be another program's by now."""
    try:
        pid = json.loads(record.read_text(encoding="utf-8")).get("pid")
    except (OSError, ValueError, AttributeError):
        return None
    if type(pid) is not int or pid < 2:
        return None
    try:
        line = subprocess.run(["/bin/ps", "-ww", "-o", "command=", "-p", str(pid)],
                              capture_output=True, text=True, timeout=5).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    return pid if "egress_proxy.py" in line else None


def _end_proxy(record: Path) -> tuple[bool, str]:
    pid = _proxy_pid(record)
    if pid is None:
        return True, "no sandbox proxy was running"
    for sign in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.kill(pid, sign)
        except ProcessLookupError:
            pass
        except OSError as error:
            return False, f"the sandbox proxy could not be ended ({error})"
        for _ in range(20):
            if _proxy_pid(record) is None:
                record.unlink(missing_ok=True)
                return True, "the sandbox proxy ended"
            time.sleep(0.1)
    return False, f"NOT ENDED: the sandbox proxy (process {pid}) still runs"


def _write_profile(life: Path, settings) -> None:
    home = workspace(life)
    model = Path(settings.model_file).resolve() if settings.model_file else None
    model_dir = model.parent if model else Path("/Volumes/LLM Models")
    world = Path(settings.world_dir)
    data = Path(settings.data_dir)
    profile = f"""(version 1)
(deny default)
(allow process-exec)
(allow process-fork)
(allow signal (target self))
(allow sysctl-read)
(allow mach-lookup
    (global-name "com.apple.system.opendirectoryd.libinfo")
    (global-name "com.apple.TrustEvaluationAgent"))
(allow file-read-metadata)
(allow file-read*
    (subpath "{home}")
    (subpath "{world}")
    (subpath "/usr")
    (subpath "/bin")
    (subpath "/sbin")
    (subpath "/System")
    (subpath "/Library/Ruby/Gems/2.6.0/specifications")
    (subpath "/Library/Ruby/Gems/2.6.0/gems")
    (subpath "/opt/homebrew")
    (subpath "/usr/local")
    (subpath "/private/var/db/timezone")
    (literal "/private/etc/ssl/openssl.cnf")
    (literal "/private/etc/ssl/cert.pem")
    (subpath "{model_dir}")
    (literal "/dev/null")
    (literal "/")
    (literal "/dev/urandom")
    (literal "/dev/random"))
(allow file-write*
    (subpath "{home}")
    (subpath "{world}")
    (subpath "{root(life) / "browser"}")
    (literal "/dev/null"))
(allow network-outbound
    (remote ip "localhost:{PROXY_PORT}"))
(deny network*)
(deny file-read* (subpath "{Path.home()}"))
(deny file-read* (subpath "/Users"))
(deny file-read* (subpath "{data}"))
(deny file-write* (subpath "{data}"))
(deny file-write* (subpath "{model_dir}"))
"""
    path = profile_file(life)
    path.parent.mkdir(parents=True, exist_ok=True)
    # The workspace and the notes folder must stay usable. The deny of the home folder is
    # wider, so those two are allowed again after it. Seatbelt uses the last matching rule.
    path.write_text(
        profile
        + f'(allow file-read* (subpath "{home}"))\n'
        + f'(allow file-write* (subpath "{home}"))\n'
        + f'(allow file-read* (subpath "{world}"))\n'
        + f'(allow file-write* (subpath "{world}"))\n',
        encoding="utf-8",
    )


def carry_internet(life: Path) -> None:
    """Write the switch the proxy obeys from what the owner chose for this run. A choice that
    cannot be read is off. Under one lock, and read inside it, so the newest choice stays."""
    machine = root(life)
    machine.mkdir(parents=True, exist_ok=True)
    with internet_switch._locked(machine):
        try:
            choice = internet_switch.wanted(life)
            said = {"on": choice.on, "id": choice.id, "run": ""}
        except ValueError:
            said = {"on": False, "id": "", "run": ""}
        internet_switch._write(internet_file(life), said)


def proxy_carried(life: Path) -> tuple[bool, str] | None:
    """(on, id) as the running proxy last carried it out; None while it has said nothing."""
    try:
        said = json.loads(proxy_answer(life).read_text(encoding="utf-8"))
        return said["on"] is True, str(said["id"])
    except (OSError, ValueError, KeyError, TypeError):
        return None


def proxy_runs(life: Path) -> bool:
    return _proxy_pid(proxy_record(life)) is not None


def _ensure_proxy(life: Path) -> None:
    record = root(life) / "run" / "proxy.pid"
    # Before the proxy starts: a checkpoint load may have put an older switch file back.
    carry_internet(life)
    if _proxy_pid(record) is not None:
        return
    record.unlink(missing_ok=True)
    proxy_answer(life).unlink(missing_ok=True)
    switch = internet_file(life)
    log = root(life) / "logs" / "egress"
    log.mkdir(parents=True, exist_ok=True)
    subprocess.Popen(
        [sys.executable, str(Path(__file__).resolve().parents[1] / "macos" / "egress_proxy.py"),
         "--port", str(PROXY_PORT), "--switch", str(switch), "--parent", str(os.getpid()),
         "--record", str(record)],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True,
    )
    for _ in range(50):
        if record.is_file():
            return
        time.sleep(0.1)


def _can_switch_user() -> bool:
    if os.geteuid() == 0:
        return False
    try:
        import pwd
        pwd.getpwnam(USER)
    except (ImportError, KeyError):
        return False
    try:
        done = subprocess.run(["sudo", "-n", "-u", USER, "--", "/usr/bin/true"], capture_output=True, timeout=5)
    except (OSError, subprocess.SubprocessError):
        return False
    return done.returncode == 0


def _browser() -> str:
    for candidate in BROWSER_CANDIDATES:
        if os.path.isabs(candidate) and os.path.isfile(candidate):
            return candidate
        found = shutil.which(candidate)
        if found:
            return found
    return ""


def _clean_env(home: Path) -> dict:
    return {
        "PATH": "/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin",
        "HOME": str(home),
        "TMPDIR": str(home / "tmp"),
        "LANG": "C.UTF-8",
        "http_proxy": f"http://127.0.0.1:{PROXY_PORT}",
        "https_proxy": f"http://127.0.0.1:{PROXY_PORT}",
        "HTTP_PROXY": f"http://127.0.0.1:{PROXY_PORT}",
        "HTTPS_PROXY": f"http://127.0.0.1:{PROXY_PORT}",
    }


def _quote(text: str) -> str:
    return "'" + text.replace("'", "'\\''") + "'"
