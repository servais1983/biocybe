"""Comparer les capteurs avec le profil Linux et les trois extensions activées."""

from __future__ import annotations

import argparse
import json
import logging
import multiprocessing
import platform
import sys
import tempfile
import time
from pathlib import Path

import psutil

ROUNDS = 32


def worker(conn, root, mode, options, wheel):
    sys.path.insert(0, str(wheel))
    from biocybe import __version__
    from biocybe.inflammation import IncidentStore, InflammationEngine
    from biocybe.nanocells.service import NanoService
    from biocybe.pilot.trust import save_new

    if mode == "active":
        options["defense"] = options.pop("pilot")
    else:
        options.pop("pilot")
    logging.getLogger("biocybe.inflammation").setLevel(logging.ERROR)
    journal = root / mode
    save_new(journal, b"")
    engine = InflammationEngine(host="lab", store=IncidentStore(journal))
    process = psutil.Process()
    service = NanoService(
        {
            **options,
            "interval": 1,
            "file_events": True,
            "cycle_log": str(root / (mode + ".cycles")),
        },
        engine,
    )
    service.start()
    try:
        until = time.monotonic() + 10
        while not service.snapshot()["scans"]:
            if time.monotonic() >= until:
                raise RuntimeError("Premier cycle absent")
            time.sleep(0.01)
        if not service.snapshot()["events_active"]:
            raise RuntimeError("Observateur inactif")
        conn.send("ready")
        if not conn.poll(20) or conn.recv() != "start":
            return
        began = time.monotonic()
        cpu_start = time.process_time()
        peak = process.memory_info().rss
        end = began + 140
        while not conn.poll(0.5) and time.monotonic() < end:
            peak = max(peak, process.memory_info().rss)
        if not conn.poll(0) or conn.recv() != "finish":
            return
        cpu = time.process_time() - cpu_start
        elapsed = time.monotonic() - began
        stats = service.snapshot()
        conn.send(
            {
                "version": __version__,
                "scans": stats["scans"],
                "event_scans": stats["event_scans"],
                "seconds": round(elapsed, 3),
                "cpu_ms": round(cpu * 1000, 2),
                "percent_of_core": round(100 * cpu / elapsed, 3),
                "rss_end_bytes": process.memory_info().rss,
                "threads_end": process.num_threads(),
                "errors": stats["errors"]
                + stats.get("defense_errors", 0)
                + stats.get("defense_lost", 0)
                + stats.get("defense_stale", 0),
                "defense_processed": stats.get("defense_processed", 0),
                "peak_rss_bytes": peak,
                "limited": stats["limited"],
            }
        )
    finally:
        service.stop()
        conn.close()


def receive(conn):
    if not conn.poll(30):
        raise TimeoutError("Délai dépassé")
    return conn.recv()


def run(root, wheels):
    from defense_lab import GOOD, Lab

    from biocybe import __version__
    from biocybe.nanocells import benchmark, profile
    from biocybe.nanocells.evaluation import evaluate
    from biocybe.pilot.trust import encode, generate, save_new
    from biocybe.pilot.vaccination import publish, scope

    paths = [root / str(i) / "witness.txt" for i in range(ROUNDS)]
    for target in paths:
        target.parent.mkdir()
    key = generate(root / "issuer")
    profile.prepare([], paths, None, root / "draft")
    config = profile.approve(root / "draft", root / "issuer/private.key", root / "profile")
    config["publisher"] = key["public"]
    issuer = generate(root / "publisher")
    origin_key = generate(root / "origin")
    cfg = dict(
        catalog=str(root / "catalog"),
        bulletin=str(root / "bulletin"),
        publisher=issuer["public"],
        origins={"source": origin_key["public"]},
        minimum=1,
        withdrawal_min=1,
        analyst="anna",
        lead="louis",
    )
    lab = Lab(
        root / "pilot",
        profile=config["sha256"],
        rules=[{**GOOD, "id": f"test{i}"} for i in range(100)],
        damage={"thresholds": {}},
        vaccination=cfg,
    )
    header = dict(scope=scope(lab.policy), seq=1, issued=lab.now)
    save_new(
        root / "catalog",
        encode(
            publish(lab.policy, {**header, "packets": []}, root / "publisher/private.key", lab.now)
        ),
    )
    save_new(
        root / "bulletin",
        encode(
            lab.sign("withdrawal", "withdraw", {**header, "rules": [], "origins": [], "keys": []})
        ),
    )
    config["pilot"] = lab.config
    ctx = multiprocessing.get_context("spawn")
    processes, ends = {}, {}
    try:
        for mode in wheels:
            parent, child = ctx.Pipe()
            p = ctx.Process(target=worker, args=(child, root, mode, config, wheels[mode]))
            p.start()
            child.close()
            processes[mode] = p
            ends[mode] = parent
        for parent in ends.values():
            if receive(parent) != "ready":
                raise RuntimeError("Service indisponible")
        origin = time.monotonic()
        epoch = time.time_ns() // 1_000_000
        rows = benchmark._schedule(epoch + 500, ROUNDS)
        save_new(root / "truth", encode(rows))
        for parent in ends.values():
            parent.send("start")
        expected, jitter = benchmark._write(root, rows, paths, epoch, origin)
        for parent in ends.values():
            parent.send("finish")
        metrics = {m: receive(c) for m, c in ends.items()}
    finally:
        for parent in ends.values():
            parent.close()
        for p in processes.values():
            p.join(7)
            if p.is_alive():
                p.terminate()
                p.join()
    valid = jitter < 100
    for mode, measure in metrics.items():
        score = evaluate(
            root / mode,
            root / "truth",
            kind="decoy_tamper",
            cycles=root / (mode + ".cycles"),
            max_gap_ms=benchmark.GAP_MS,
        )
        measure["evaluation"] = score
        if mode == "active":
            valid = valid and measure["defense_processed"] >= ROUNDS
        measure["matched"] = benchmark._matched(root / mode, rows, expected)
        valid = valid and bool(
            score["validated"]
            and measure["matched"]
            and not measure["errors"]
            and not measure["limited"]
            and processes[mode].exitcode == 0
        )
    return {
        "version": __version__,
        "platform": platform.system(),
        "python": platform.python_version(),
        "rounds": ROUNDS,
        "valid_trial": valid,
        "max_write_offset_ms": jitter,
        "modes": metrics,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--base", type=Path, required=True, help="Répertoire src du témoin RC7")
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--repeat", type=int, choices=range(1, 6), default=5)
    args = parser.parse_args()
    args.out.mkdir(exist_ok=False)
    current = Path(__file__).resolve().parents[1] / "src"
    for i in range(args.repeat):
        variants = dict(rc7=args.base.resolve(strict=True), inactive=current, active=current)
        with tempfile.TemporaryDirectory() as work:
            result = run(
                Path(work).resolve(), dict(reversed(variants.items())) if i % 2 else variants
            )
        (args.out / f"pair-{i}.json").write_text(json.dumps(result, indent=2))
        print(i, result["valid_trial"], flush=True)
