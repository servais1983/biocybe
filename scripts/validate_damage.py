"""Fichiers jetables et séquences de test déterministes, aucun chiffrement."""

import json
import math
import statistics
import tempfile
import threading
import time
from pathlib import Path

from watchdog.observers import Observer

from biocybe.inflammation.damage_sources import SAMPLE, sample
from biocybe.pilot.defense import Defense
from biocybe.watcher import _ScanHandler

if __package__:
    from .defense_lab import Lab
else:
    from defense_lab import Lab


def trial(root):
    folder = root / "demo"
    folder.mkdir(parents=True)
    names = [folder / f"exemple{i}.txt" for i in range(5)]
    for p in names:
        p.write_bytes(b"A" * SAMPLE)
    cfg = dict(files={str(p): sample(p) for p in names})
    lab = Lab(root, rules=[], damage=cfg)
    service = Defense(lab.config, lab.policy.profile)
    done = threading.Event()
    marks = {}

    class Sink:
        def notify(self, event):
            marks["received"] = time.monotonic()
            marks["score"] = event.payload["score"]
            done.set()

    service.notify = Sink()
    handler = _ScanHandler([], threading.Lock(), frozenset(), frozenset())
    handler.damage_callback = service.moved
    observer = Observer()
    observer.schedule(handler, str(folder))
    service.start()
    observer.start()
    try:
        # Motif fixe à 256 symboles. N'intervient que sur nos cinq témoins.
        pattern = bytes(range(256)) * 64
        start = time.monotonic()
        for p in names:
            p.write_bytes(pattern)
            p.rename(p.with_suffix(".demo"))
        done.wait(3)
    finally:
        observer.stop()
        observer.join()
        service.stop()
    receipts = service.log.export()
    rows = [r["body"] for r in receipts if r["body"]["kind"] == "damage.alert"]
    if (
        len(rows) != 1
        or marks.get("score") != 65
        or service.stats["defense_lost"]
        or service.stats["defense_errors"]
    ):
        return {"ok": False}
    cross = rows[0]["data"]["measured_at"]
    return dict(
        ok=True,
        first_ms=round(1000 * (marks["received"] - start), 3),
        alert_ms=round(1000 * (marks["received"] - cross), 3),
    )


def run(root, rounds=30):
    trials = [trial(root / str(i)) for i in range(rounds)]
    summary = {}
    for k in ("first_ms", "alert_ms"):
        samples = sorted(t[k] for t in trials if t["ok"])
        if samples:
            summary[k] = dict(
                p95=samples[math.ceil(0.95 * len(samples)) - 1],
                median=statistics.median(samples),
                maximum=max(samples),
            )
    ok = (
        all(t["ok"] for t in trials)
        and summary["first_ms"]["p95"] <= 2000
        and summary["alert_ms"]["p95"] <= 500
    )
    return dict(ok=ok, summary=summary, trials=trials)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as root:
        result = run(Path(root).resolve())
        print(json.dumps(result, indent=2))
        raise SystemExit(0 if result["ok"] else 1)
