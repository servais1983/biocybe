"""Exercice de restauration local, indépendant du coffre de l'opérateur."""

from __future__ import annotations

import hashlib
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

from .healer import DriftStatus, HealAction, SelfHealer


def run_self_test() -> dict[str, Any]:
    """Mesure le cycle de régénération sur un fichier témoin jetable."""
    original = b"[service]\nport = 8443\n"
    changed = b"[service]\nport = 8080\n"
    checks: dict[str, bool] = {}
    audit_events: list[str] = []

    def record(action: str, **_kwargs: Any) -> None:
        # Garde les événements de l'exercice hors du journal d'exploitation.
        audit_events.append(action)

    with TemporaryDirectory(prefix="biocybe-regen-") as directory:
        root = Path(directory)
        vault, manifest = root / "vault", root / "baseline.json"
        target = root / "service.conf"
        target.write_bytes(original)
        before = hashlib.sha256(target.read_bytes()).hexdigest()
        capture = SelfHealer(vault, manifest, audit_fn=record).baseline([target])
        checks["capture"] = capture.captured == 1 and not capture.errors

        # Relire depuis le disque, comme dans deux invocations CLI successives.
        healer = SelfHealer(vault, manifest, audit_fn=record)
        checks["vault"] = bool(healer.verify()["ok"])
        target.write_bytes(changed)
        modified = hashlib.sha256(target.read_bytes()).hexdigest()
        drift = healer.detect_drift()
        checks["drift"] = len(drift) == 1 and drift[0].status == DriftStatus.MODIFIED
        plan = healer.heal()
        checks["dry_run"] = (
            len(plan) == 1
            and plan[0].action == HealAction.WOULD_RESTORE
            and target.read_bytes() == changed
        )
        result = healer.heal(dry_run=False)
        checks["restore"] = len(result) == 1 and result[0].action == HealAction.RESTORED
        after = hashlib.sha256(target.read_bytes()).hexdigest()
        checks["integrity"] = after == before != modified and not healer.detect_drift()
        checks["audit"] = audit_events == ["regen_baseline", "regen_heal", "regen_heal"]

    return {
        "ok": all(checks.values()),
        "checks": checks,
        "sha256": {"original": before, "modified": modified, "restored": after},
    }
