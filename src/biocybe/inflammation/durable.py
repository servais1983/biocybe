"""Lot JSONL rejouable. Un seul processus rédacteur par journal administré."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import tempfile
from collections import deque
from pathlib import Path
from typing import BinaryIO

LIMIT = 8 * 1024 * 1024
ANCHOR = 4096


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _open(path: Path, *, create: bool = False, write: bool = False) -> BinaryIO:
    flags = os.O_RDWR | os.O_APPEND if create or write else os.O_RDONLY
    flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    if path.is_symlink():
        raise ValueError("Journal indirect")
    if create:
        flags |= os.O_CREAT
    fd = os.open(path, flags | getattr(os, "O_NONBLOCK", 0), 0o600)
    try:
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_nlink != 1
            or not os.path.samestat(info, path.lstat())
        ):
            raise ValueError("Journal lié ou spécial")
        return os.fdopen(fd, "a+b" if create or write else "rb")
    except BaseException:
        os.close(fd)
        raise


def _anchor(stream: BinaryIO, offset: int) -> str:
    size = min(offset, ANCHOR)
    stream.seek(offset - size)
    data = stream.read(size)
    if len(data) != size or (data and not data.endswith(b"\n")):
        raise ValueError("Fin de journal incomplète")
    return _digest(data)


def _sync_directory(path: Path) -> None:
    if os.name == "posix":
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


class DurableLog:
    """Appeler sous le verrou du magasin. Aucun fichier créé sur un cycle vide."""

    def __init__(self, path: Path):
        self.path = path
        self.pending = path.with_name(path.name + ".pending")
        self.queue: deque[bytes] = deque()
        self.buffered = 0
        self.failures = self.discarded = self.recovered = self.commits = 0
        self.degraded = False

    def _stage(self, data: bytes) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with _open(self.path, create=True) as stream:
            info = os.fstat(stream.fileno())
            header = [info.st_dev, info.st_ino, info.st_size, _anchor(stream, info.st_size)]
        meta = json.dumps(header).encode("ascii")
        prefix = _digest(meta + b"\n" + data).encode("ascii")
        fd, name = tempfile.mkstemp(dir=self.path.parent, prefix=".nano-")
        try:
            with os.fdopen(fd, "wb") as tmp:
                tmp.write(prefix + b"\n" + meta + b"\n" + data)
                tmp.flush()
                os.fsync(tmp.fileno())
            os.replace(name, self.pending)
        finally:
            Path(name).unlink(missing_ok=True)

    def _apply(self) -> None:
        with _open(self.pending) as source:
            checksum = source.readline(66)
            meta = source.readline(512)
            data = source.read(LIMIT + 1)
        if (
            not 0 < len(data) <= LIMIT
            or not data.endswith(b"\n")
            or checksum != _digest(meta + data).encode("ascii") + b"\n"
        ):
            raise ValueError("Lot en attente invalide")
        dev, ino, offset, anchor = json.loads(meta)
        with _open(self.path, write=True) as stream:
            info = os.fstat(stream.fileno())
            if (
                (dev, ino) != (info.st_dev, info.st_ino)
                or type(offset) is not int
                or not 0 <= offset <= info.st_size <= offset + len(data)
                or _anchor(stream, offset) != anchor
            ):
                raise ValueError("Le journal ne correspond plus au lot")
            stream.seek(offset)
            written = stream.read(len(data) + 1)
            if not data.startswith(written):
                raise ValueError("Écriture partielle divergente")
            if len(written) < len(data):
                stream.seek(0, os.SEEK_END)
                stream.write(data[len(written) :])
                stream.flush()
            os.fsync(stream.fileno())
        self.pending.unlink()
        self.commits += 1
        _sync_directory(self.path.parent)

    def commit(self, data: bytes = b"") -> None:
        if data:
            if len(data) + self.buffered > LIMIT:
                self.discarded += 1
            else:
                self.queue.append(data)
                self.buffered += len(data)
        try:
            try:
                self.pending.lstat()
            except FileNotFoundError:
                pass
            else:
                self._apply()
                self.recovered += 1
            while self.queue:
                self._stage(self.queue[0])
                self.buffered -= len(self.queue.popleft())
                _sync_directory(self.path.parent)
                self._apply()
            self.degraded = False
        except (OSError, ValueError, TypeError, RecursionError):
            self.failures += 1
            self.degraded = True
            raise
