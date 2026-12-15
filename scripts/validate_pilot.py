"""Rejouer les contrôles du pilote depuis une copie revue du dépôt.

    python scripts/validate_pilot.py --output validation_pilote_local.json

Le résultat décrit uniquement des essais locaux. Un test omis invalide le bilan.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import sys
from datetime import datetime, timezone
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))


class Results:
    def __init__(self):
        self.cases: dict[str, str] = {}

    def pytest_runtest_logreport(self, report: Any) -> None:
        if report.when == "call" or report.skipped or report.failed:
            self.cases[report.nodeid] = report.outcome


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--agents", type=int, default=5000)
    parser.add_argument("--workers", type=int, default=8)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    packages = {}
    for name in ("pytest", "mcp", "flask", "waitress", "cryptography", "requests"):
        try:
            packages[name] = version(name)
        except PackageNotFoundError:
            parser.error(f"Installer les extras dev,pilot,mcp avant le contrôle ({name} absent)")
    sources = [
        *sorted((ROOT / "src/biocybe").rglob("*.py")),
        ROOT / "native/windows/agent.c",
        *sorted((ROOT / "src/biocybe/pilot/views").glob("*.html")),
        ROOT / "pyproject.toml",
        ROOT / "config/biocybe.yaml",
        Path(__file__).resolve(),
    ]
    tests = sorted((ROOT / "tests").glob("test_pilot*.py"))
    if not tests:
        parser.error("Tests du pilote absents")
    hashes = {
        p.relative_to(ROOT).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sources + tests
    }
    from biocybe.pilot.benchmark import benchmark
    from biocybe.regeneration.selftest import run_self_test

    capture = Results()
    flags = ["-q", "--tb=short"]
    if os.getenv("PYTEST_DISABLE_PLUGIN_AUTOLOAD") == "1":
        flags.extend(["-p", "pytest_asyncio.plugin"])
    with args.output.open("x", encoding="utf-8") as file:
        code = pytest.main([*flags, *map(str, tests)], plugins=[capture])
        regen = run_self_test()
        load = benchmark(args.agents, args.workers)
        passed = (
            code == 0 and set(capture.cases.values()) == {"passed"} and regen["ok"] and load["ok"]
        )
        record = {
            "scope": "Essais locaux et télémétrie synthétique",
            "utc": datetime.now(timezone.utc).isoformat(),
            "system": platform.system(),
            "arch": platform.machine(),
            "python": platform.python_version(),
            "versions": packages,
            "sha256": hashes,
            "tests": capture.cases,
            "pytest_exit": int(code),
            "regeneration": regen,
            "load": load,
            "ok": passed,
            "external_checks_pending": [
                "Windows SCM",
                "Linux BCC",
                "Splunk et SOAR réels",
                "deux collecteurs sur des machines distinctes",
                "revue indépendante",
                "pilote entreprise",
            ],
        }
        json.dump(record, file, ensure_ascii=False, indent=2)
        file.write("\n")
    print(json.dumps({"ok": passed, "tests": len(capture.cases), "load": load}, ensure_ascii=False))
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
