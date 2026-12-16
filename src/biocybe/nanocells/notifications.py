"""Réveiller le producteur Nano sur modification d'une référence du profil signé."""

from __future__ import annotations

import os
import sys
import threading
from pathlib import Path

from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

from .inotify import LinuxChanges


class Changes(FileSystemEventHandler):
    """Un bit de réveil partagé. Le fil de notification ne lit aucun contenu."""

    def __init__(self, paths: list[str], wake: threading.Event):
        self.paths = frozenset(os.path.normcase(p) for p in paths)
        self.wake = wake
        self.directories = {str(Path(p).parent) for p in paths}
        self._linux = LinuxChanges(self.paths, wake) if sys.platform == "linux" else None
        self.observer = None if self._linux else Observer()

    def on_any_event(self, event: FileSystemEvent) -> None:
        # Les lectures de Nano génèrent elles-mêmes des événements d'ouverture.
        if event.is_directory or event.event_type not in {
            "created",
            "modified",
            "moved",
            "deleted",
            "closed",
        }:
            return
        for path in (event.src_path, getattr(event, "dest_path", "")):
            if path and os.path.normcase(os.fsdecode(path)) in self.paths:
                self.wake.set()
                break

    def start(self) -> None:
        if self._linux:
            self._linux.start()
            return
        assert self.observer is not None
        for parent in sorted(self.directories):
            self.observer.schedule(self, parent, recursive=False)
        self.observer.start()

    def wait(self, timeout: float) -> bool:
        if self._linux:
            return self._linux.wait(timeout)
        return self.wake.wait(timeout)

    def healthy(self) -> bool:
        if self._linux:
            return self._linux.healthy()
        assert self.observer is not None
        emitters = tuple(self.observer.emitters)
        return (
            self.observer.is_alive()
            and len(emitters) == len(self.directories)
            and all(e.is_alive() for e in emitters)
        )

    def stop(self) -> None:
        if self._linux:
            self._linux.stop()
            return
        assert self.observer is not None
        self.observer.stop()
        if self.observer.is_alive():
            self.observer.join(timeout=3)
