from copy import deepcopy

import pytest
from scripts.validate_vaccination import RULE, run, source

from biocybe.inflammation.thymus import match_key
from biocybe.nanocells.vaccines import Vaccines
from biocybe.pilot import vaccination
from biocybe.pilot.decisions import DAY, DOMAIN
from biocybe.pilot.trust import signed


@pytest.fixture
def ready(tmp_path):
    pytest.importorskip("biocybe_nanocells")
    return source(tmp_path)


def test_endpoints(tmp_path):
    pytest.importorskip("biocybe_nanocells")
    assert run(tmp_path, 2)["matches"] == {"B": 2, "C": 2, "control": 0}


def test_replay_expiration_and_revocation(ready):
    lab, catalog, w = ready
    vaccines = Vaccines(lab.ledger)
    assert vaccines.install(catalog, w, lab.now) == 1
    key = match_key(RULE)
    assert vaccines.observe(key, "id1", None, lab.now)["kind"] == "vaccine_match"
    assert vaccines.observe(key, "id1", None, lab.now) is None
    assert vaccines.observe((key[0], "decoy", "modified"), "id3", None, lab.now) is None
    assert vaccines.observe(key, "id2", "confirmed_benign", lab.now)["kind"] == "vaccine.conflict"
    assert vaccines.observe(key, "old", None, lab.now + 900) is None
    w2 = lab.sign(
        "withdrawal",
        "withdraw",
        {**w["body"], "seq": 2, "rules": [{"id": RULE["id"], "revision": 1}]},
    )
    assert vaccines.install(catalog, w2, lab.now) == 0
    restarted = Vaccines(lab.ledger)
    with pytest.raises(ValueError):
        restarted.install(catalog, w, lab.now)
    w3 = lab.sign("withdrawal", "withdraw", {**w["body"], "seq": 3})
    assert restarted.install(catalog, w3, lab.now) == 0
    with pytest.raises(ValueError):
        restarted.install(catalog, w3, lab.now + 901)


@pytest.mark.parametrize(
    "attack", ["single", "same", "tamper", "scope", "quality", "unknown", "conflict"]
)
def test_invalid_even_if_catalog_resigned(ready, attack):
    lab, catalog, w = ready
    changes = deepcopy(catalog["body"])
    packet = changes["packets"][0]
    v = Vaccines(lab.ledger)
    if attack == "single":
        del packet["lead"]
    if attack == "same":
        packet["lead"] = packet["analyst"]
    if attack == "tamper":
        packet["body"]["rule"]["revision"] = 2
    if attack == "scope":
        changes["scope"]["tenant"] = "other"
    if attack == "quality":
        packet["body"]["quality"]["body"]["windows"][0]["hosts"]["test0"] = "F" * 1000
    if attack == "unknown":
        packet["body"]["rule"]["program"] = "not-allowed"
    if attack == "conflict":
        v.install(catalog, w, lab.now)
        changes["packets"] = []
    changed = signed(lab.root.parent / "publisher/private.key", DOMAIN + "catalog", changes)
    with pytest.raises(ValueError):
        v.install(changed, w, lab.now)
    assert v.index == {}


def test_cannot_replay_expired_packet(ready):
    lab, catalog, _ = ready
    with pytest.raises(ValueError):
        vaccination.validate_package(lab.policy, catalog["body"]["packets"][0], lab.now + DAY)
