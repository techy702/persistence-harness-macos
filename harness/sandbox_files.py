"""Owner files into the macOS sandbox workspace, and files the model sends back.

The Windows path runs a program inside the virtual machine. Here the same acts write the
life's own workspace folder. A path that leaves that folder is refused.
"""

from __future__ import annotations

import errno
import hashlib
import os
import shutil
import stat
from contextlib import contextmanager
from pathlib import Path, PurePosixPath

from .guest_files import GuestRefused, GuestUnavailable
from .world.files import open_real_file, open_real_folder

STAGE = "incoming-files"


class SandboxGuest:
    def __init__(self, workspace: Path, home: str):
        self.root = Path(workspace)
        self.home = home
        self.stage_root = self.root / STAGE

    # The model can change everything below the workspace at any moment, and this runs as the
    # owner. So each folder is opened first, with no link followed, and files are made, read
    # and moved through the opened folder. A link in the way is a refusal.

    def begin(self, key: str, keep, stop=None):
        self.clear(keep)
        have = {}
        with self._staged(key, make=True) as stage:
            for name in os.listdir(stage):
                number, dot, rest = name.partition(".")
                if dot and rest == "part" and number.isdigit():
                    info = os.stat(name, dir_fd=stage, follow_symlinks=False)
                    if _ordinary(info):
                        have[int(number)] = info.st_size
        free = shutil.disk_usage(self.root).free
        return free, have, set()

    def put(self, key: str, pieces, size: int, stop=None) -> None:
        with self._staged(key, make=True) as stage:
            for number, at, length, blocks in pieces:
                with _part(stage, f"{int(number)}.part") as out:
                    out.truncate(at)
                    out.seek(at)
                    written = 0
                    for block in blocks:
                        out.write(block)
                        written += len(block)
                    if written != length:
                        raise GuestUnavailable("a piece did not come whole")

    def check(self, key: str, files: list[dict], size: int, stop=None):
        bad = []
        with self._staged(key, make=True) as stage:
            for one in files:
                try:
                    with open(open_real_file(stage, f"{int(one['n'])}.part"), "rb") as part:
                        digest = hashlib.file_digest(part, "sha256").hexdigest()
                except OSError:
                    bad.append(one["n"])
                    continue
                if digest != one.get("sha256"):
                    bad.append(one["n"])
            if not bad:
                for one in files:
                    *above, name = PurePosixPath(one["path"]).parts
                    with self._opened((STAGE, key, *above), make=True) as folder:
                        os.replace(f"{int(one['n'])}.part", name, src_dir_fd=stage, dst_dir_fd=folder)
        return bad, {}

    def plan(self, key: str, into: str, names: list[str], stop=None) -> list[str]:
        with self._opened(self._parts(into), make=True) as folder:
            taken = set(os.listdir(folder))
        found = []
        for name in names:
            chosen = name
            n = 1
            while chosen in taken:
                stem, dot, suffix = name.partition(".")
                chosen = f"{stem}-{n}{dot}{suffix}"
                n += 1
            taken.add(chosen)
            found.append(chosen)
        return found

    def land(self, key: str, into: str, moves: list[tuple[str, str]], stop=None) -> bool:
        with self._staged(key, make=True) as stage, self._opened(self._parts(into), make=True) as dest:
            for source, name in moves:
                target = Path(name).name
                if _there(dest, target):
                    return False
                if "/" in source or source in ("", ".", ".."):
                    raise GuestRefused("place")
                if not _there(stage, source):
                    raise GuestRefused("lost")
                os.replace(source, target, src_dir_fd=stage, dst_dir_fd=dest)
        return True

    def clear(self, keep) -> None:
        """Everything staged but `keep` goes. The model can write here, so nothing is
        deleted through a link: one in place of the staging folder is itself removed."""
        kept = set(keep)
        try:
            root = open_real_folder(self.root)
        except OSError:
            return
        try:
            try:
                stage = open_real_folder(self.root, (STAGE,))
            except FileNotFoundError:
                return
            except OSError:
                try:
                    os.unlink(STAGE, dir_fd=root)
                except OSError:
                    pass
                return
            try:
                for name in os.listdir(stage):
                    if name not in kept:
                        shutil.rmtree(name, ignore_errors=True, dir_fd=stage)
            finally:
                os.close(stage)
        finally:
            os.close(root)

    def drop(self, key: str) -> None:
        self._stage(key)
        self._remove((STAGE,), key)

    def _remove(self, parents: tuple[str, ...], name: str) -> None:
        """Delete one folder of the workspace, never through a link."""
        try:
            folder = open_real_folder(self.root, parents)
        except OSError:
            return
        try:
            shutil.rmtree(name, ignore_errors=True, dir_fd=folder)
        finally:
            os.close(folder)

    def fetch(self, path: str, file, most: int) -> tuple[int, str]:
        parts = self._parts(path)
        if not parts:
            raise GuestRefused("missing")
        try:
            with self._opened(parts[:-1]) as folder:
                with open(open_real_file(folder, parts[-1]), "rb") as found:
                    size = os.fstat(found.fileno()).st_size
                    data = found.read(most + 1)
        except OSError as error:
            raise GuestRefused("missing") from error
        if len(data) > most:
            raise GuestRefused("large", max(size, len(data)))
        file.write(data)
        return len(data), hashlib.sha256(data).hexdigest()

    def beside(self, folder: str, most: int) -> list[str]:
        try:
            with self._opened(self._parts(folder)) as held, os.scandir(held) as entries:
                names = sorted(one.name for one in entries if one.is_file(follow_symlinks=False))
        except OSError:
            return []
        return names[: most + 1]

    def forget(self, folder: str) -> None:
        local = self._place(folder)
        self._remove(self._inside(local.parent), local.name)

    @contextmanager
    def _opened(self, parts: tuple[str, ...], make: bool = False):
        """The folder `parts` below the workspace, open. A link in the way is refused."""
        try:
            folder = open_real_folder(self.root, parts, make=make)
        except OSError as error:
            if error.errno in (errno.ELOOP, errno.ENOTDIR, errno.EINVAL):
                raise GuestRefused("place") from error
            raise
        try:
            yield folder
        finally:
            os.close(folder)

    def _staged(self, key: str, make: bool = False):
        self._stage(key)
        return self._opened((STAGE, key), make=make)

    def _parts(self, path: str) -> tuple[str, ...]:
        return self._inside(self._place(path))

    def _inside(self, local: Path) -> tuple[str, ...]:
        """Where `local` really is below the workspace. Links that stay inside it are fine."""
        try:
            return local.resolve().relative_to(self.root.resolve()).parts
        except (ValueError, OSError, RuntimeError) as error:
            raise GuestRefused("place") from error

    def _stage(self, key: str) -> Path:
        if not key or "/" in key or key in (".", ".."):
            raise GuestRefused("place")
        return self.stage_root / key

    def _place(self, path: str) -> Path:
        raw = Path(path)
        if ".." in raw.parts:
            raise GuestRefused("place")
        # Carrier names paths under the home folder, such as <home>/Downloads.
        text = str(raw)
        home = self.home.rstrip("/")
        if text == home or text.startswith(home + "/"):
            local = self.root / "home" / text[len(home):].lstrip("/")
        elif text.startswith("/"):
            local = self.root / text.lstrip("/")
        else:
            local = self.root / text
        resolved_root = self.root.resolve()
        resolved = local.resolve()
        if resolved != resolved_root and resolved_root not in resolved.parents:
            raise GuestRefused("place")
        return local


def _ordinary(info: os.stat_result) -> bool:
    return stat.S_ISREG(info.st_mode) and info.st_nlink == 1


def _there(folder: int, name: str) -> bool:
    try:
        os.stat(name, dir_fd=folder, follow_symlinks=False)
    except FileNotFoundError:
        return False
    return True


def _part(folder: int, name: str):
    """A part of a file for writing: made new, or gone on with when it is an ordinary file with
    this one name. Nothing is cut or written before that is known of what was opened."""
    flags = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    try:
        fd = os.open(name, flags, 0o666, dir_fd=folder)
    except OSError as error:
        if error.errno in (errno.ELOOP, errno.EISDIR, errno.ENXIO):
            raise GuestRefused("place") from error
        raise
    try:
        if not _ordinary(os.fstat(fd)):
            raise GuestRefused("place")
        return open(fd, "r+b")
    except BaseException:
        os.close(fd)
        raise
