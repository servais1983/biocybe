"""Attente Linux dans le producteur Nano. Aucun fil supplémentaire par dossier."""

from __future__ import annotations

import ctypes
import errno
import math
import os
import select
import struct
import threading
import time
from pathlib import Path

# ABI Linux, <sys/inotify.h>. Les lectures du capteur ne doivent pas le réveiller.
_MODIFY, _ATTRIB, _CLOSE_WRITE = 0x02, 0x04, 0x08
_FROM, _TO, _CREATE, _DELETE = 0x40, 0x80, 0x100, 0x200
_SELF_DELETE, _SELF_MOVE = 0x400, 0x800
_UNMOUNT, _OVERFLOW, _IGNORED = 0x2000, 0x4000, 0x8000
_ONLYDIR, _NOFOLLOW = 0x01000000, 0x02000000
_FILES = _MODIFY | _ATTRIB | _CLOSE_WRITE | _FROM | _TO | _CREATE | _DELETE
_SELF = _SELF_DELETE | _SELF_MOVE
_EVENT = struct.Struct("=iIII")
_CHUNK = 64 * 1024


def _check(result: int) -> int:
    if result < 0:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))
    return result


def _matches(data: bytes, watches: dict[int, set[bytes]]) -> bool:
    """Lire le lot entier, même si une référence précède une perte dans la file."""
    found = False
    pos = 0
    while pos < len(data):
        if len(data) - pos < _EVENT.size:
            raise OSError(errno.EIO, "En-tête de notification tronqué")
        wd, mask, _, size = _EVENT.unpack_from(data, pos)
        pos += _EVENT.size
        end = pos + size
        if end > len(data):
            raise OSError(errno.EIO, "Notification tronquée")
        if mask & _OVERFLOW:
            raise OSError(errno.ENOBUFS, "File de notifications saturée")
        if mask & (_SELF | _UNMOUNT | _IGNORED) or wd not in watches:
            raise OSError(errno.ESTALE, "Abonnement de dossier perdu")
        if mask & _FILES and size and data[pos:end].split(b"\0", 1)[0] in watches[wd]:
            found = True
        pos = end
    return found


class LinuxChanges:
    """Un descripteur non bloquant pour toutes les références d'un service."""

    def __init__(self, paths: frozenset[str], wake: threading.Event):
        self._wake = wake
        self._fd = -1
        self._poll = select.poll()
        self._watches: dict[int, set[bytes]] = {}
        self._directories: dict[Path, set[bytes]] = {}
        for name in paths:
            path = Path(name)
            self._directories.setdefault(path.parent, set()).add(os.fsencode(path.name))

    def start(self) -> None:
        if self._fd >= 0 or not self._directories:
            raise ValueError("État invalide de la surveillance Linux")
        libc = ctypes.CDLL(None, use_errno=True)
        create = libc.inotify_init1
        create.argtypes = [ctypes.c_int]
        create.restype = ctypes.c_int
        add = libc.inotify_add_watch
        add.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32]
        add.restype = ctypes.c_int
        self._fd = _check(create(os.O_NONBLOCK | os.O_CLOEXEC))
        try:
            self._poll.register(self._fd, select.POLLIN)
            for parent, names in self._directories.items():
                if parent.resolve(strict=True) != parent.absolute():
                    raise ValueError("Dossier de surveillance indirect")
                wd = _check(
                    add(self._fd, os.fsencode(parent), _FILES | _SELF | _ONLYDIR | _NOFOLLOW)
                )
                self._watches.setdefault(wd, set()).update(names)
        except BaseException:
            self.stop()
            raise

    def wait(self, timeout: float) -> bool:
        deadline = time.monotonic() + timeout
        while not self._wake.is_set():
            left = deadline - time.monotonic()
            if left <= 0:
                return False
            # Réévaluer l'arrêt même sans activité. Aucun autre fil ne ferme le fd.
            ready = self._poll.poll(min(250, math.ceil(left * 1000)))
            if not ready:
                continue
            if ready[0][1] != select.POLLIN:
                raise OSError(errno.EIO, "Lecture des notifications interrompue")
            try:
                data = os.read(self._fd, _CHUNK)
            except BlockingIOError:
                continue
            if not data:
                raise OSError(errno.EIO, "Fin de la file de notifications")
            if _matches(data, self._watches):
                return True
        return False

    def healthy(self) -> bool:
        return self._fd >= 0 and bool(self._watches)

    def stop(self) -> None:
        fd, self._fd = self._fd, -1
        self._watches.clear()
        if fd >= 0:
            try:
                self._poll.unregister(fd)
            except KeyError:
                pass
            finally:
                os.close(fd)
