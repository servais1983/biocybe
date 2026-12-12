"""Sonde Linux facultative. Tracepoint d'exécution uniquement, aucune action noyau."""

from __future__ import annotations

import logging
import sys
import threading
import time
from pathlib import Path
from typing import Any

from ..process_monitor import ProcessEvent
from ..process_sources import EventCallback, SourceUnavailable, _read_proc, _username

LOG = logging.getLogger(__name__)
PROGRAM = r"""
#include <uapi/linux/ptrace.h>
struct notice {
    u32 pid;
    u32 uid;
    char comm[16];
};
BPF_PERF_OUTPUT(events);
TRACEPOINT_PROBE(sched, sched_process_exec) {
    struct notice e = {};
    e.pid = bpf_get_current_pid_tgid() >> 32;
    e.uid = (u32)bpf_get_current_uid_gid();
    bpf_get_current_comm(e.comm, sizeof(e.comm));
    events.perf_submit(args, &e, sizeof(e));
    return 0;
}
"""


class ExecSource:
    """Intègre les exécutions au même moteur de règles que Sysmon et le polling."""

    name = "ebpf"

    def __init__(self, on_event: EventCallback, *, proc_root: Path = Path("/proc")):
        self.on_event = on_event
        self.proc_root = proc_root
        self.stats = {"events": 0, "lost": 0, "partial_events": 0, "errors": 0}
        self._bpf: Any = None
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if not sys.platform.startswith("linux"):
            raise SourceUnavailable("eBPF nécessite Linux")
        if self._thread is not None:
            return
        try:
            from bcc import BPF

            self._bpf = BPF(text=PROGRAM)
            self._bpf["events"].open_perf_buffer(self._receive, lost_cb=self._lost)
        except Exception as exc:
            self.stop()
            raise SourceUnavailable(f"Tracepoint eBPF indisponible : {exc}") from exc
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="bio-ebpf", daemon=True)
        self._thread.start()

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                self._bpf.perf_buffer_poll(timeout=250)
            except Exception:
                self.stats["errors"] += 1
                LOG.exception("Lecture du tampon eBPF interrompue")
                self._stop.wait(1)

    def _lost(self, count: int) -> None:
        self.stats["lost"] += count
        LOG.warning("%d observations eBPF perdues", count)

    def _receive(self, cpu: int, data: Any, size: int) -> None:
        try:
            notice = self._bpf["events"].event(data)
            self.emit(
                int(notice.pid), int(notice.uid), bytes(notice.comm).decode("utf-8", "replace")
            )
        except Exception:
            self.stats["errors"] += 1
            LOG.exception("Observation eBPF non traitée")

    def emit(self, pid: int, uid: int, name: str) -> None:
        info = _read_proc(pid, self.proc_root)
        if not info or info.get("name") != name or info.get("uid") != str(uid):
            self.stats["partial_events"] += 1
            info = {}
        ppid = info.get("ppid")
        parent = (_read_proc(ppid, self.proc_root) or {}) if ppid else {}
        self.stats["events"] += 1
        self.on_event(
            ProcessEvent(
                pid=pid,
                ppid=ppid,
                name=name,
                exe=info.get("exe", ""),
                cmdline=" ".join(info.get("cmdline", [])),
                username=_username(str(uid)),
                create_time=time.time(),
                parent_name=parent.get("name", ""),
                parent_exe=parent.get("exe", ""),
                parent_cmdline=" ".join(parent.get("cmdline", [])),
            )
        )

    def stop(self, timeout: float = 3.0) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout)
            if self._thread.is_alive():
                LOG.warning("Arrêt différé de la sonde eBPF")
                return
            self._thread = None
        if self._bpf is not None:
            self._bpf.cleanup()
            self._bpf = None
