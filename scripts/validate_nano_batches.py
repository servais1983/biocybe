"""Contrôle du journal Nano pour un lot de mises à jour bénignes sur le poste."""

import argparse
import hashlib
import json
import logging
import platform
import tempfile
import time
from pathlib import Path

import yaml

from biocybe import __version__
from biocybe.inflammation import IncidentStore, InflammationConfig, InflammationEngine
from biocybe.nanocells import profile, service
from biocybe.pilot import dfir, trust


def wait_ready(sensor):
    limit = time.monotonic() + 5
    while time.monotonic() < limit:
        snap = sensor.snapshot()
        if snap["scans"] and snap["events_active"]:
            return
        time.sleep(0.005)
    raise RuntimeError("Les notifications ne sont pas prêtes")


def collect(root, trial, folders, updates, busy):
    paths = [root / f"d{i % folders:02}" / f"temoin-{i:02}.txt" for i in range(32)]
    for p in paths:
        p.parent.mkdir(exist_ok=True)
    issuer = root / "issuer"
    key = trust.generate(issuer)
    profile.prepare([], paths, None, root / "draft")
    profile.approve(root / "draft", issuer / "private.key", root / "signed")
    (root / "public").write_text(key["public"], encoding="ascii")
    profile.configure(
        root / "signed",
        root / "public",
        root / "settings",
        file_events=True,
        cycle_log=root / "cycles",
        interval=1,
    )
    cfg = yaml.safe_load((root / "settings").read_text())
    opts = cfg["inflammation"]
    if updates is not None:
        opts["focus_max_updates"] = updates
    journal = Path(opts["store_path"])
    engine = InflammationEngine(
        InflammationConfig.from_dict(opts), host="lab", store=IncidentStore(journal)
    )
    sensor = service.configured(cfg, engine)
    if sensor is None:
        raise RuntimeError("Capteur désactivé")
    expected = {}
    batch = []
    for i, p in enumerate(paths):
        payload = f"Document de test {trial} / {i}".encode()
        if busy:
            payload = payload.ljust(128 * 1024, b".")
        expected[str(p)] = hashlib.sha256(payload).hexdigest()
        stage = root / f"fiche-{i}"
        stage.write_bytes(payload)
        batch.append((stage, p))
    sensor.start()
    try:
        wait_ready(sensor)
        time.sleep(0.15)

        # Le générateur ne modifie que le répertoire temporaire.
        def ordinary(first):
            for i in range(first, first + 500):
                neighbor = paths[i % len(paths)].parent / f"document-{i}.txt"
                neighbor.write_bytes(b"test" * 256)

        if busy:
            ordinary(0)
        start = time.monotonic()
        for stage, p in batch:
            stage.replace(p)
        duration = (time.monotonic() - start) * 1000
        if busy:
            ordinary(500)
        # Laisser passer un cycle de secours avant de relire le journal.
        time.sleep(1.40)
        snap = sensor.snapshot()
    finally:
        sensor.stop()
    if sensor._thread.is_alive():
        raise RuntimeError("Collecte encore active")

    def matches(s):
        details = s["details"]
        path = details.get("path")
        return (
            s["kind"] == "decoy_tamper"
            and s["observe_only"] is True
            and path in expected
            and details.get("observed_sha256") == expected[path]
        )

    incidents = engine.open_incidents()
    memory = [s.to_dict() for inc in incidents for s in inc.signals]
    recorded = {}
    records = journal.read_bytes().splitlines() if journal.exists() else []
    for row in records:
        for s in json.loads(row)["incident"]["signals"]:
            recorded[s["signal_id"]] = s

    def paths_seen(signals):
        return {s["details"]["path"] for s in signals if matches(s)}

    observed = paths_seen(memory)
    saved = paths_seen(recorded.values())
    cycles = [json.loads(line) for line in (root / "cycles").read_bytes().splitlines()[1:]]
    views = dfir.Journal(journal) if journal.exists() else None
    timelines = [views.reconstruct(i.incident_id) for i in incidents] if views else []
    good = (
        observed == saved == set(expected)
        and len(recorded) == len(paths) == snap["emitted"]
        and not any(
            snap[k]
            for k in ("errors", "journal_failures", "journal_dropped", "limited", "event_failures")
        )
        and snap["event_scans"] > 0
        and snap["journal_batches"] > 0
        and bool(cycles)
        and all(c[3] for c in cycles)
        and sum(v["signals"] for v in timelines) == len(paths)
        and not any(v["graph"]["summary"]["has_gaps"] for v in timelines)
    )
    return {
        "ok": good,
        "ordinary_writes": 1000 if busy else 0,
        "payload_kib": 128 if busy else None,
        "journal_batches": snap["journal_batches"],
        "trial": trial,
        "folders": folders,
        "files": len(paths),
        "focus_seconds": opts["focus_seconds"],
        "focus_max_updates": opts["focus_max_updates"],
        "batch_ms": round(duration, 3),
        "scans": snap["scans"],
        "event_scans": snap["event_scans"],
        "errors": snap["errors"],
        "limited": snap["limited"],
        "event_failures": snap["event_failures"],
        "healthy": bool(cycles) and all(c[3] for c in cycles),
        "emitted": snap["emitted"],
        "incidents": len(incidents),
        "verified_in_memory": len(observed),
        "verified_in_journal": len(saved),
        "other_signals": sum(not matches(s) for s in memory),
        "snapshots": len(records),
        "journal_bytes": journal.stat().st_size if records else 0,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rounds", type=int, choices=range(1, 11), default=5)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    if args.out.exists() or args.out.is_symlink() or not args.out.parent.is_dir():
        parser.error("Choisir un nouveau fichier de résultats")
    logging.getLogger("biocybe.inflammation").setLevel(logging.ERROR)
    results = []
    cases = [(32, None, False), (1, None, False), (1, 32, False), (1, None, True)]
    for trial in range(1, args.rounds + 1):
        for folders, limit, busy in cases:
            with tempfile.TemporaryDirectory() as work:
                row = collect(Path(work).resolve(), trial, folders, limit, busy)
            results.append(row)
        cases = cases[1:] + cases[:1]
    result = {
        "ok": all(row["ok"] for row in results),
        "biocybe": __version__,
        "python": platform.python_version(),
        "platform": platform.system(),
        "arch": platform.machine(),
        "trials": results,
    }
    trust.save_new(args.out, trust.encode(result))
    print(
        json.dumps(
            {
                "ok": result["ok"],
                "batches": len(results),
                "files": sum(row["verified_in_journal"] for row in results),
            }
        )
    )
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
