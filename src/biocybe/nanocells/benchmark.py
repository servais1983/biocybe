"""Essai apparié local. Deux services observent les mêmes écritures temporaires."""

from __future__ import annotations

import json
import platform
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path
from typing import Any

from .. import __version__
from ..inflammation import IncidentStore, InflammationEngine
from ..pilot.trust import digest, encode, generate, save_new
from .evaluation import evaluate
from .profile import approve, prepare
from .service import NanoService

MODES = ("periodic", "events")
GAP_MS = 1500


def _schedule(start: int, rounds: int) -> list[dict]:
    # L'alternance de durées décale les écritures par rapport au cycle d'une seconde.
    rows = []
    for i in range(rounds):
        for name, positive, span in (
            ("control", False, 1330),
            ("short" if i % 4 != 3 else "long", True, 1807),
        ):
            rows.append(
                {
                    "id": f"{name}-{i:02}",
                    "positive": positive,
                    "start_ms": start,
                    "end_ms": start + span,
                }
            )
            start += span
    return rows


def _write(
    root: Path, rows: list[dict], files: list[Path], epoch: int, origin: float
) -> tuple[dict, int]:
    def wait(stamp: int) -> None:
        time.sleep(max(0, origin + (stamp - epoch) / 1000 - time.monotonic()))

    def replace(target: Path, content: bytes, stamp: int) -> int:
        draft = root / "stage"
        draft.write_bytes(content)
        wait(stamp)
        draft.replace(target)
        return abs(time.time_ns() // 1_000_000 - stamp)

    expected = {}
    jitter = 0
    for i, row in enumerate(rows):
        target = files[i // 2]
        stamp = row["start_ms"]
        value = row["id"].encode()
        if not row["positive"]:
            jitter = max(jitter, replace(target.parent / "ordinary.txt", value, stamp))
            continue
        baseline = target.read_bytes()
        expected[row["id"]] = (str(target), digest(value))
        jitter = max(jitter, replace(target, value, stamp))
        hold = 250 if row["id"].startswith("short") else 1250
        jitter = max(jitter, replace(target, baseline, stamp + hold))
    wait(rows[-1]["end_ms"] + GAP_MS)
    return expected, jitter


def _matched(journal: Path, rows: list[dict], expected: dict) -> bool:
    # Un autre leurre ou une autre version dans le bon créneau ne vaut pas une détection.
    seen = set()
    used = set()
    for line in journal.read_bytes().splitlines():
        for signal in json.loads(line)["incident"]["signals"]:
            sid = signal["signal_id"]
            if sid in seen:
                continue
            seen.add(sid)
            stamp = int(signal["timestamp"] * 1000)
            key = next((r["id"] for r in rows if r["start_ms"] <= stamp < r["end_ms"]), None)
            facts = signal["details"]
            if (
                key not in expected
                or key in used
                or signal["kind"] != "decoy_tamper"
                or signal["source"] != "nano.decoy"
                or signal["observe_only"] is not True
                or expected[key] != (facts.get("path"), facts.get("observed_sha256"))
            ):
                return False
            used.add(key)
    return True


def _measure(root: Path, rounds: int) -> dict[str, Any]:
    files = [root / str(i) / "witness.txt" for i in range(rounds)]
    for target in files:
        target.parent.mkdir()
    key = generate(root / "issuer")
    prepare([], files, None, root / "draft")
    config = approve(root / "draft", root / "issuer/private.key", root / "profile")
    sensors = {}
    truth = root / "truth"
    with ExitStack() as stack:
        for mode in MODES:
            journal = root / mode
            save_new(journal, b"")
            engine = InflammationEngine(host="lab", store=IncidentStore(journal))
            sensor = NanoService(
                {
                    **config,
                    "publisher": key["public"],
                    "interval": 1,
                    "file_events": mode == "events",
                    "cycle_log": str(root / (mode + ".cycles")),
                },
                engine,
            )
            sensor.start()
            stack.callback(sensor.stop)
            sensors[mode] = sensor
        deadline = time.monotonic() + 10
        while not all(s.snapshot()["scans"] for s in sensors.values()):
            if time.monotonic() > deadline:
                raise ValueError("Collecte non démarrée dans le délai")
            time.sleep(0.02)
        if not sensors["events"].snapshot()["events_active"]:
            raise ValueError("Notifications système indisponibles pour cet essai")
        origin = time.monotonic()
        epoch = time.time_ns() // 1_000_000
        rows = _schedule(epoch + 500, rounds)
        save_new(truth, encode(rows))
        expected, jitter = _write(root, rows, files, epoch, origin)
    results: dict[str, Any] = {}
    valid = jitter < 100
    for mode, sensor in sensors.items():
        stats = sensor.snapshot()
        journal = root / mode
        score = evaluate(
            journal, truth, kind="decoy_tamper", cycles=root / (mode + ".cycles"), max_gap_ms=GAP_MS
        )
        matched = _matched(journal, rows, expected)
        valid = (
            valid
            and score["validated"]
            and not stats["errors"]
            and not stats["limited"]
            and matched
            and (mode != "events" or stats["event_scans"] > 0)
        )
        results[mode] = {
            "scans": stats["scans"],
            "errors": stats["errors"],
            "event_scans": stats["event_scans"],
            "matched": matched,
            "score": score,
        }
    fast = results["events"]["score"]
    return {
        "ok": bool(
            valid and fast["tp"] == rounds and not fast["fp"] and fast["delay_p95_ms"] <= 250
        ),
        "valid_trial": bool(valid),
        "version": __version__,
        "platform": platform.system(),
        "arch": platform.machine(),
        "python": platform.python_version(),
        "rounds": rounds,
        "max_write_offset_ms": jitter,
        "interval_ms": 1000,
        "short_ms": 250,
        "long_ms": 1250,
        "modes": results,
    }


def run(out: Path, rounds: int = 12) -> dict[str, Any]:
    if type(rounds) is not int or not 4 <= rounds <= 32:
        raise ValueError("Prévoir entre 4 et 32 paires de fenêtres")
    if out.exists() or out.is_symlink() or not out.parent.is_dir():
        raise ValueError("Choisir un nouveau fichier de résultats")
    with tempfile.TemporaryDirectory() as work:
        result = _measure(Path(work).resolve(), rounds)
    save_new(out, encode(result))
    return {
        "ok": result["ok"],
        "valid_trial": result["valid_trial"],
        "rounds": rounds,
        "report": str(out),
        "max_write_offset_ms": result["max_write_offset_ms"],
        **{
            name: {k: mode["score"][k] for k in ("tp", "tn", "fp", "fn", "delay_p95_ms")}
            for name, mode in result["modes"].items()
        },
    }
