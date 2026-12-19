import pytest
from scripts.validate_vaccination import source

from biocybe.nanocells.vaccines import Vaccines
from biocybe.pilot.decisions import Policy
from biocybe.pilot.tenants import Directory
from biocybe.pilot.vaccination import publish, registry


def test_other_tenant_reused_key_and_revoked_source(tmp_path):
    pytest.importorskip("biocybe_nanocells")
    lab, catalog, w = source(tmp_path)
    for problem in ("tenant", "keys", "principal"):
        body = {**lab.body, "vaccination": dict(lab.body["vaccination"])}
        if problem == "tenant":
            body["tenant"] = "another"
        elif problem == "keys":
            body["vaccination"]["publisher"] = lab.keys["lead"]
        else:
            body["vaccination"]["analyst"] = body["vaccination"]["lead"]
        policy = Policy(lab.keys["issuer"], lab.sign("issuer", "policy", body))
        if problem == "tenant":
            from biocybe.pilot.vaccination import inspect_catalog

            with pytest.raises(ValueError):
                inspect_catalog(policy, catalog, lab.now)
        else:
            with pytest.raises(ValueError):
                registry(policy)
    path = tmp_path / "tenants.json"
    path.write_text('{"demo":{"admin_env":"DEMO_ADMIN"}}')
    directory = Directory(path)
    directory.initialize("demo")
    fleet = directory.open("demo")
    fleet.enroll("A")
    fleet.revoke("A")
    with pytest.raises(ValueError, match="révoquée"):
        publish(lab.policy, catalog["body"], tmp_path / "publisher/private.key", lab.now, fleet)
    for i, reason in enumerate(("keys", "origins")):
        denied = lab.keys["lead"] if reason == "keys" else "A"
        bulletin = lab.sign("withdrawal", "withdraw", {**w["body"], "seq": i + 2, reason: [denied]})
        assert Vaccines(lab.ledger).install(catalog, bulletin, lab.now) == 0
