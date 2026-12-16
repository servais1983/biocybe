"""Orchestration des deux capteurs temporaires du banc de mesure Nano."""

from __future__ import annotations

import logging
import multiprocessing
import time
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from pathlib import Path
from typing import Any

import psutil

from ..inflammation import IncidentStore, InflammationEngine
from ..pilot.trust import save_new
from .service import NanoService

MODES = ("periodic", "events")


@contextmanager
def _sensor(root: Path, mode: str, config: dict) -> Iterator[NanoService]:
    journal = root / mode
    save_new(journal, b"")
    engine = InflammationEngine(host="lab", store=IncidentStore(journal))
    sensor = NanoService(
        {
            **config,
            "interval": 1,
            "file_events": mode == "events",
            "cycle_log": str(root / (mode + ".cycles")),
        },
        engine,
    )
    sensor.start()
    try:
        until = time.monotonic() + 10
        while not sensor.snapshot()["scans"]:
            if time.monotonic() >= until:
                raise ValueError("Collecte non démarrée dans le délai")
            time.sleep(0.01)
        if mode == "events" and not sensor.snapshot()["events_active"]:
            raise ValueError("Notifications système indisponibles pour cet essai")
        yield sensor
    finally:
        sensor.stop()


def _receive(pipe: Any, timeout: int = 30) -> Any:
    if not pipe.poll(timeout):
        raise TimeoutError("Délai dépassé pendant la mesure des ressources")
    try:
        return pipe.recv()
    except EOFError as exc:
        raise ValueError("Processus de mesure interrompu") from exc


def _worker(pipe: Any, root: Path, mode: str, config: dict) -> None:
    logging.getLogger("biocybe.inflammation").setLevel(logging.ERROR)
    process = psutil.Process()
    with pipe:
        with _sensor(root, mode, config) as sensor:
            pipe.send("ready")
            if _receive(pipe, 60) != "start":
                return
            began, cpu_start = time.monotonic(), time.process_time()
            if _receive(pipe, 140) != "finish":
                return
            cpu, elapsed = time.process_time() - cpu_start, time.monotonic() - began
            resources = {
                "seconds": round(elapsed, 3),
                "cpu_ms": round(cpu * 1000, 2),
                "percent_of_core": round(100 * cpu / elapsed, 3),
                "rss_end_bytes": process.memory_info().rss,
                "threads_end": process.num_threads(),
            }
        pipe.send({**sensor.snapshot(), "resources": resources})


@contextmanager
def _workers(root: Path, config: dict, stats: dict) -> Iterator[None]:
    # Deux processus indépendants. Le coût des écritures reste chez le parent.
    ctx = multiprocessing.get_context("spawn")
    processes, ends = {}, {}
    try:
        for mode in MODES:
            parent, child = ctx.Pipe()
            ends[mode] = parent
            with child:
                process = ctx.Process(target=_worker, args=(child, root, mode, config))
                process.start()
                processes[mode] = process
        for pipe in ends.values():
            if _receive(pipe) != "ready":
                raise ValueError("Collecte indisponible")
        for pipe in ends.values():
            pipe.send("start")
        yield
        for pipe in ends.values():
            pipe.send("finish")
        for mode, pipe in ends.items():
            stats[mode] = _receive(pipe)
    finally:
        for pipe in ends.values():
            pipe.close()
        for proc in processes.values():
            proc.join(7)
            if proc.is_alive():
                proc.terminate()
                proc.join(5)
    if any(p.exitcode != 0 for p in processes.values()):
        raise ValueError("Arrêt incorrect du processus de mesure")


@contextmanager
def collectors(root: Path, config: dict, resources: bool) -> Iterator[dict[str, dict[str, Any]]]:
    stats: dict[str, dict[str, Any]] = {}
    if resources:
        with _workers(root, config, stats):
            yield stats
    else:
        with ExitStack() as stack:
            sensors = {mode: stack.enter_context(_sensor(root, mode, config)) for mode in MODES}
            yield stats
        for mode, sensor in sensors.items():
            stats[mode] = dict(sensor.snapshot())
