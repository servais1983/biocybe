"""Tests auto-régénération (self-healing) — scénario anti-ransomware.

Couvre les 3 phases (baseline → drift → heal) + les garde-fous
(dry-run par défaut, vérification d'intégrité, atomicité, caps),
et le scénario ransomware end-to-end (chiffrement → restauration).
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))


def _healer(tmp_path):
    from biocybe.regeneration import SelfHealer

    return SelfHealer(
        vault_dir=tmp_path / "vault",
        manifest_path=tmp_path / "baseline.json",
    )


# ----------------------------------------------------------------------
# Baseline
# ----------------------------------------------------------------------


def test_baseline_captures_files(tmp_path):
    protected = tmp_path / "protected"
    protected.mkdir()
    (protected / "a.txt").write_text("contenu A sain", encoding="utf-8")
    (protected / "b.conf").write_text("config = ok", encoding="utf-8")

    h = _healer(tmp_path)
    stats = h.baseline([protected])
    assert stats.captured == 2
    assert stats.total_bytes > 0
    # Le coffre contient le contenu
    assert h.stats()["baseline_total"] == 2


def test_baseline_skips_too_big(tmp_path):
    from biocybe.regeneration import SelfHealer

    big = tmp_path / "big.bin"
    big.write_bytes(b"x" * 2048)
    h = SelfHealer(
        vault_dir=tmp_path / "v",
        manifest_path=tmp_path / "b.json",
        max_file_bytes=1024,
    )
    stats = h.baseline([big])
    assert stats.captured == 0
    assert str(big) in stats.skipped_too_big or len(stats.skipped_too_big) == 1


def test_baseline_persists_across_instances(tmp_path):
    f = tmp_path / "x.txt"
    f.write_text("data", encoding="utf-8")
    h1 = _healer(tmp_path)
    h1.baseline([f])
    # Nouvelle instance lit le manifeste sur disque
    h2 = _healer(tmp_path)
    assert h2.stats()["baseline_total"] == 1


# ----------------------------------------------------------------------
# Drift
# ----------------------------------------------------------------------


def test_detect_drift_intact(tmp_path):
    f = tmp_path / "x.txt"
    f.write_text("inchangé", encoding="utf-8")
    h = _healer(tmp_path)
    h.baseline([f])
    assert h.detect_drift() == []


def test_detect_drift_modified(tmp_path):
    from biocybe.regeneration import DriftStatus

    f = tmp_path / "x.txt"
    f.write_text("original", encoding="utf-8")
    h = _healer(tmp_path)
    h.baseline([f])
    f.write_text("ALTERE PAR ATTAQUANT", encoding="utf-8")
    drift = h.detect_drift()
    assert len(drift) == 1
    assert drift[0].status == DriftStatus.MODIFIED


def test_detect_drift_deleted(tmp_path):
    from biocybe.regeneration import DriftStatus

    f = tmp_path / "x.txt"
    f.write_text("original", encoding="utf-8")
    h = _healer(tmp_path)
    h.baseline([f])
    f.unlink()
    drift = h.detect_drift()
    assert len(drift) == 1
    assert drift[0].status == DriftStatus.DELETED


# ----------------------------------------------------------------------
# Heal — garde-fous + restauration
# ----------------------------------------------------------------------


def test_heal_dry_run_does_not_touch_files(tmp_path):
    from biocybe.regeneration import HealAction

    f = tmp_path / "x.txt"
    f.write_text("original", encoding="utf-8")
    h = _healer(tmp_path)
    h.baseline([f])
    f.write_text("altere", encoding="utf-8")

    results = h.heal(dry_run=True)
    assert len(results) == 1
    assert results[0].action == HealAction.WOULD_RESTORE
    # Le fichier n'a PAS été touché en dry-run
    assert f.read_text(encoding="utf-8") == "altere"


def test_heal_restores_modified_file(tmp_path):
    from biocybe.regeneration import HealAction

    f = tmp_path / "x.txt"
    f.write_text("CONTENU SAIN", encoding="utf-8")
    h = _healer(tmp_path)
    h.baseline([f])
    f.write_text("corrompu", encoding="utf-8")

    results = h.heal(dry_run=False)
    assert results[0].action == HealAction.RESTORED
    # Le contenu sain est restauré
    assert f.read_text(encoding="utf-8") == "CONTENU SAIN"


def test_heal_restores_deleted_file(tmp_path):
    from biocybe.regeneration import HealAction

    f = tmp_path / "x.txt"
    f.write_text("a recreer", encoding="utf-8")
    h = _healer(tmp_path)
    h.baseline([f])
    f.unlink()
    assert not f.exists()

    results = h.heal(dry_run=False)
    assert results[0].action == HealAction.RESTORED
    assert f.exists()
    assert f.read_text(encoding="utf-8") == "a recreer"


def test_heal_only_paths_filter(tmp_path):
    f1 = tmp_path / "a.txt"
    f2 = tmp_path / "b.txt"
    f1.write_text("A", encoding="utf-8")
    f2.write_text("B", encoding="utf-8")
    h = _healer(tmp_path)
    h.baseline([f1, f2])
    f1.write_text("A-altere", encoding="utf-8")
    f2.write_text("B-altere", encoding="utf-8")

    results = h.heal(dry_run=False, only_paths=[str(f1)])
    assert len(results) == 1
    assert f1.read_text(encoding="utf-8") == "A"
    assert f2.read_text(encoding="utf-8") == "B-altere"  # non touché


def test_heal_max_per_run_cap(tmp_path):
    from biocybe.regeneration import SelfHealer

    files = []
    for i in range(5):
        f = tmp_path / f"f{i}.txt"
        f.write_text(f"orig{i}", encoding="utf-8")
        files.append(f)
    h = SelfHealer(
        vault_dir=tmp_path / "v",
        manifest_path=tmp_path / "b.json",
        max_heal_per_run=2,
    )
    h.baseline(files)
    for f in files:
        f.write_text("altere", encoding="utf-8")

    results = h.heal(dry_run=False)
    # Cap à 2 restaurations par run
    assert len(results) == 2


def test_heal_integrity_check_blocks_corrupt_vault(tmp_path):
    """Si le coffre est corrompu, la restauration échoue (intégrité KO)."""
    from biocybe.regeneration import HealAction

    f = tmp_path / "x.txt"
    f.write_text("SAIN", encoding="utf-8")
    h = _healer(tmp_path)
    h.baseline([f])

    # Corrompt le contenu dans le coffre
    entry = next(iter(h._entries.values()))
    vault_file = h._vault_path(entry.sha256)
    vault_file.write_bytes(b"VAULT CORROMPU")

    f.write_text("altere", encoding="utf-8")
    results = h.heal(dry_run=False)
    assert results[0].action == HealAction.FAILED
    assert "corrompu" in (results[0].error or "").lower()
    # Le fichier altéré n'a PAS été remplacé par du contenu corrompu
    assert f.read_text(encoding="utf-8") == "altere"


# ----------------------------------------------------------------------
# Scénario ransomware end-to-end
# ----------------------------------------------------------------------


def test_ransomware_scenario_end_to_end(tmp_path):
    """Simule un ransomware chiffrant des fichiers → régénération complète."""
    from biocybe.regeneration import HealAction

    docs = tmp_path / "documents"
    docs.mkdir()
    originals = {}
    for name in ("rapport.docx", "contrat.pdf", "photo.jpg"):
        content = f"contenu original de {name}" * 10
        (docs / name).write_text(content, encoding="utf-8")
        originals[name] = content

    h = _healer(tmp_path)
    h.baseline([docs])

    # "Ransomware" : chiffre tous les fichiers (remplace par du bruit)
    for name in originals:
        (docs / name).write_text("ENCRYPTED_BY_RANSOMWARE_" + "Z" * 50, encoding="utf-8")

    # Détection : tout est en drift "modified"
    summary = h.drift_summary()
    assert summary["modified"] == 3

    # Régénération
    results = h.heal(dry_run=False)
    assert all(r.action == HealAction.RESTORED for r in results)
    # Tous les fichiers sont restaurés à l'identique
    for name, content in originals.items():
        assert (docs / name).read_text(encoding="utf-8") == content
    # Plus aucun drift après heal
    assert h.detect_drift() == []


# ----------------------------------------------------------------------
# CLI
# ----------------------------------------------------------------------


def test_cli_regen_full_cycle(tmp_path, monkeypatch, capsys):
    from biocybe.cli import main

    f = tmp_path / "critical.conf"
    f.write_text("safe config", encoding="utf-8")
    vault = str(tmp_path / "vault")
    manifest = str(tmp_path / "baseline.json")

    # baseline
    rc = main(["regen", "baseline", str(f), "--vault", vault, "--manifest", manifest])
    assert rc == 0
    capsys.readouterr()

    # drift : rien encore
    rc = main(["regen", "drift", "--vault", vault, "--manifest", manifest])
    assert rc == 0  # pas de drift

    # altération
    f.write_text("tampered", encoding="utf-8")
    rc = main(["regen", "drift", "--vault", vault, "--manifest", manifest])
    assert rc == 1  # drift détecté
    capsys.readouterr()

    # heal dry-run (défaut) : ne touche pas
    rc = main(["regen", "heal", "--vault", vault, "--manifest", manifest])
    assert rc == 0
    assert f.read_text(encoding="utf-8") == "tampered"
    assert "DRY-RUN" in capsys.readouterr().out

    # heal --execute : restaure
    rc = main(["regen", "heal", "--execute", "--vault", vault, "--manifest", manifest])
    assert rc == 0
    assert f.read_text(encoding="utf-8") == "safe config"


def test_cli_regen_status_empty(tmp_path, capsys):
    from biocybe.cli import main

    rc = main(
        [
            "regen",
            "status",
            "--vault",
            str(tmp_path / "v"),
            "--manifest",
            str(tmp_path / "b.json"),
        ]
    )
    assert rc == 0
    assert "Aucune baseline" in capsys.readouterr().out


def test_verify_shared_backup_once_and_report_all_paths(tmp_path, monkeypatch):
    """Deux fichiers identiques ont la même copie de secours."""
    from biocybe.regeneration import healer

    a, b = tmp_path / "a", tmp_path / "b"
    for f in (a, b):
        f.write_bytes(b"same")
    h = _healer(tmp_path)
    assert h.baseline([a, b]).captured == 2
    blob = next(h.vault_dir.glob("*/*"))
    a.unlink()
    b.write_bytes(b"live")
    calls = []
    original = healer._sha256_file

    def counted(path):
        calls.append(path)
        return original(path)

    monkeypatch.setattr(healer, "_sha256_file", counted)
    check = h.verify()
    assert check["ok"] and check["objects_checked"] == 1
    assert check["baseline_total"] == 2
    assert calls == [blob]
    blob.write_bytes(b"oops")
    check = h.verify()
    assert not check["ok"]
    assert check["failed_objects"] == 1
    assert check["affected_files"] == 2
    assert set(check["issues"][0]["paths"]) == {str(a.resolve()), str(b.resolve())}
    assert not a.exists() and b.read_bytes() == b"live"


def test_verify_missing_backup_and_dry_run_cli(tmp_path, capsys):
    """Une sauvegarde absente ne donne jamais une promesse de restauration."""
    import json

    from biocybe.cli import main

    f = tmp_path / "a.conf"
    f.write_bytes(b"safe")
    h = _healer(tmp_path)
    h.baseline([f])
    f.write_bytes(b"changed")
    flags = ["--manifest", str(h.manifest_path), "--vault", str(h.vault_dir)]
    assert main(["regen", "verify", *flags, "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["ok"]
    next(h.vault_dir.glob("*/*")).unlink()
    assert main(["regen", "verify", *flags, "--json"]) == 1
    report = json.loads(capsys.readouterr().out)
    assert not report["ok"] and report["issues"][0]["reason"] == "missing"
    assert main(["regen", "heal", *flags]) == 1
    report_text = capsys.readouterr().out
    assert "[ECHEC]" in report_text and "--execute" not in report_text
    assert main(["regen", "heal", *flags, "--json"]) == 1
    (result,) = json.loads(capsys.readouterr().out)
    assert result["action"] == "failed" and result["dry_run"]
    assert f.read_bytes() == b"changed"


def test_verify_empty_and_absent_manifest_no_directory_creation(tmp_path, capsys):
    """Pas de faux vert sans copie et pas de création du coffre."""
    import json

    from biocybe.cli import main

    vault, manifest = tmp_path / "never" / "vault", tmp_path / "never" / "m.json"
    args = ["regen", "verify", "--vault", str(vault), "--manifest", str(manifest), "--json"]
    assert main(args) == 2
    assert not json.loads(capsys.readouterr().out)["ok"]
    assert not vault.parent.exists()
    manifest.parent.mkdir()
    manifest.write_text('{"version":1,"entries":[]}', encoding="utf-8")
    assert main(args) == 2
    assert not json.loads(capsys.readouterr().out)["ok"]
    assert not vault.exists()


def test_invalid_manifest_is_not_replaced(tmp_path, capsys):
    """Erreur explicite et conservation des données pour diagnostic."""
    import json

    from biocybe.cli import main

    f = tmp_path / "file"
    f.write_bytes(b"ok")
    h = _healer(tmp_path)
    h.baseline([f])
    entry = next(iter(h._entries.values())).to_dict()
    flags = ["--manifest", str(h.manifest_path), "--vault", str(h.vault_dir), "--json"]
    for raw in [
        b"{",
        b"[]",
        b"\xff",
        b'{"entries":null}',
        b'{"version":2,"entries":[]}',
        json.dumps({"version": 1, "entries": [entry, entry]}).encode(),
        json.dumps({"version": 1, "entries": [dict(entry, sha256="invalid")]}).encode(),
        json.dumps({"version": 1, "entries": [dict(entry, path="relative")]}).encode(),
    ]:
        h.manifest_path.write_bytes(raw)
        for command in [["verify"], ["baseline", str(f)], ["drift"], ["heal", "--execute"]]:
            assert main(["regen", *command, *flags]) == 2
            assert not json.loads(capsys.readouterr().out)["ok"]
        assert h.manifest_path.read_bytes() == raw
        assert f.read_bytes() == b"ok"


def test_corrupt_backup_dry_run_and_recapture(tmp_path):
    """Un objet dédupliqué est contrôlé même si son nom est correct."""
    from biocybe.regeneration import HealAction

    a, b = tmp_path / "a", tmp_path / "b"
    a.write_bytes(b"good")
    b.write_bytes(b"good")
    h = _healer(tmp_path)
    h.baseline([a])
    blob = next(h.vault_dir.glob("*/*"))
    blob.write_bytes(b"oops")
    a.write_bytes(b"edit")
    assert h.heal()[0].action == HealAction.FAILED
    assert h.verify()["issues"][0]["reason"] == "corrupt"
    stats = h.baseline([b])
    assert stats.errors and stats.captured == 0
    assert h.stats()["baseline_total"] == 1
    assert blob.read_bytes() == b"oops" and a.read_bytes() == b"edit"


def test_source_changed_during_copy(tmp_path, monkeypatch):
    """Une copie incohérente ne remplace jamais la référence précédente."""
    import shutil

    f = tmp_path / "x"
    f.write_bytes(b"safe")
    h = _healer(tmp_path)
    h.baseline([f])
    f.write_bytes(b"next")
    original = shutil.copyfile

    def changed(src, dst):
        f.write_bytes(b"race")
        return original(src, dst)

    monkeypatch.setattr(shutil, "copyfile", changed)
    stats = h.baseline([f])
    assert stats.captured == 0 and stats.errors
    assert h.verify()["ok"]
    assert len(list(h.vault_dir.glob("*/*"))) == 1
    assert h.detect_drift()[0].baseline_sha256 == next(h.vault_dir.glob("*/*")).name


def test_restore_failure_cleans_tempfile(tmp_path, monkeypatch):
    """Une erreur d'écriture préserve la cible sans laisser de copie partielle."""
    import shutil

    from biocybe.regeneration import HealAction

    f = tmp_path / "x"
    f.write_bytes(b"safe")
    h = _healer(tmp_path)
    h.baseline([f])
    f.write_bytes(b"edited")

    def fail(src, dst):
        Path(dst).write_bytes(b"partial")
        raise OSError("copy failed")

    monkeypatch.setattr(shutil, "copyfile", fail)
    assert h.heal(dry_run=False)[0].action == HealAction.FAILED
    assert not list(tmp_path.glob(".heal-*"))
    assert f.read_bytes() == b"edited"


def test_self_test_is_isolated_and_repeatable(tmp_path, monkeypatch, capsys):
    """Le test fonctionne même avec un coffre local inutilisable, sans y écrire."""
    import hashlib
    import json

    from biocybe.cli import main

    monkeypatch.chdir(tmp_path)
    local = Path("db/regeneration/baseline.json")
    local.parent.mkdir(parents=True)
    local.write_bytes(b"untouched")
    Path("service.conf").write_bytes(b"local")
    for _ in range(2):
        assert main(["regen", "self-test", "--json"]) == 0
        result = json.loads(capsys.readouterr().out)
        assert result["ok"] and len(result["checks"]) == 7
        hashes = result["sha256"]
        assert hashes["original"] == hashlib.sha256(b"[service]\nport = 8443\n").hexdigest()
        assert hashes["original"] == hashes["restored"] != hashes["modified"]
    assert local.read_bytes() == b"untouched"
    assert Path("service.conf").read_bytes() == b"local"
    assert not Path("db/regeneration/vault").exists()


def test_self_test_reports_failed_restore(monkeypatch, capsys):
    """Le code de sortie signale aussi une restauration qui n'a rien écrit."""
    import json

    from biocybe.cli import main
    from biocybe.regeneration import SelfHealer

    monkeypatch.setattr(SelfHealer, "heal", lambda *args, **kwargs: [])
    assert main(["regen", "self-test", "--json"]) == 1
    result = json.loads(capsys.readouterr().out)
    assert not result["ok"] and not result["checks"]["integrity"]


def test_partial_baseline_reports_failure(tmp_path, capsys):
    """Une capture partielle est conservée et signalée par un code non nul."""
    import json

    from biocybe.cli import main

    f = tmp_path / "present.conf"
    f.write_bytes(b"original")
    h = _healer(tmp_path)
    args = ["--manifest", str(h.manifest_path), "--vault", str(h.vault_dir), "--json"]
    assert main(["regen", "baseline", str(f), str(tmp_path / "absent"), *args]) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["captured"] == 1 and len(report["errors"]) == 1
    assert _healer(tmp_path).verify()["ok"]


def test_verify_rejects_non_file_and_unreadable(tmp_path, monkeypatch):
    """Un objet indisponible ne doit pas être présenté comme restaurable."""
    from biocybe.regeneration import healer

    f = tmp_path / "a"
    f.write_bytes(b"original")
    h = _healer(tmp_path)
    h.baseline([f])
    blob = next(h.vault_dir.glob("*/*"))
    monkeypatch.setattr(healer, "_sha256_file", lambda path: None)
    assert h.verify()["issues"][0]["reason"] == "unreadable"
    blob.unlink()
    blob.mkdir()
    assert h.verify()["issues"][0]["reason"] == "invalid_type"
