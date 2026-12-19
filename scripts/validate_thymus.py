"""Recette entièrement locale de sélection négative."""

import json
import tempfile
from pathlib import Path

from biocybe.inflammation.thymus import Thymus, match_key, rule_id
from biocybe.pilot.decisions import DAY
from biocybe.pilot.defense import Defense

if __package__:
    from .defense_lab import GOOD, NOISY, Lab
else:
    from defense_lab import GOOD, NOISY, Lab


def exercise(root):
    lab = Lab(root)
    t = Thymus(lab.ledger)
    service = Defense(lab.config, lab.policy.profile)
    scores = {}
    for day in (lab.now - DAY, lab.now):
        for r in (GOOD, NOISY):
            req = lab.request(t, r, "validate", lab.window(r, day, r == NOISY))
            scores[r["id"]] = t.apply(req, lab.now)["history"][-1]
    service.handle("file", (match_key(GOOD), "a" * 12, None))
    before = service.stats["defense_alerts"]
    t.apply(lab.request(t, GOOD, "activate"), lab.now)
    service.handle("file", (match_key(GOOD), "b" * 12, None))
    records = lab.ledger.export()
    active = [
        r["body"]["subject"]
        for r in records
        if r["body"]["kind"] == "thymus.match" and r["body"]["data"]["mode"] == "active"
    ]
    ok = (
        before == 0
        and service.stats["defense_alerts"] == 1
        and active == [rule_id(GOOD)]
        and scores["bruyant"]["fp"] == 120
        and scores["precis"]["tp"] == 20
    )
    return dict(
        ok=ok, scores=scores, silent_notifications=before, active=active, ledger=lab.ledger.verify()
    )


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as root:
        result = exercise(Path(root))
        print(json.dumps(result, indent=2))
        raise SystemExit(0 if result["ok"] else 1)
