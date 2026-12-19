"""Générateurs de laboratoire. N'utiliser que dans un répertoire temporaire."""

from __future__ import annotations

import time

from biocybe.inflammation.thymus import rule_id
from biocybe.pilot.decisions import DAY, DOMAIN, Ledger, Policy
from biocybe.pilot.trust import digest, encode, generate, save_new, signed

GOOD = dict(id="precis", revision=1, sha256=digest(b"fixture"), role="integrity", state="modified")
NOISY = {**GOOD, "id": "bruyant"}


class Lab:
    def __init__(
        self,
        root,
        *,
        rules=None,
        profile="1" * 64,
        damage=None,
        vaccination=None,
        node="A",
        keys=None,
        signer=None,
    ):
        root.mkdir(parents=True, exist_ok=True)
        self.root = root
        self.keys = keys or {
            r: generate(root / r)["public"]
            for r in ("issuer", "service", "analyst", "lead", "lab", "withdrawal", "audit")
        }
        self.now = int(time.time())
        self.body = dict(
            tenant="demo",
            cohort="linux",
            node=node,
            profile=profile,
            keys={r: k for r, k in self.keys.items() if r != "issuer"},
            thymus=dict(rules=[GOOD, NOISY] if rules is None else rules),
            damage=damage or {},
            vaccination=vaccination or {},
        )
        envelope = signed((signer or root) / "issuer/private.key", DOMAIN + "policy", self.body)
        self.policy = Policy(self.keys["issuer"], envelope)
        self.config = dict(
            enabled=True,
            issuer=self.keys["issuer"],
            policy=str(root / "policy.json"),
            state=str(root / "ledger.db"),
            private=str(root / "service/private.key"),
        )
        save_new(root / "policy.json", encode(envelope))
        self.ledger = Ledger(self.policy, self.config["state"], self.config["private"])

    def sign(self, role, domain, body):
        return signed(self.root / role / "private.key", DOMAIN + domain, body)

    def request(self, thymus, rule, action, evidence=None, now=None):
        rid = rule_id(rule)
        body = self.policy.bound(
            action=action,
            issued=now or self.now,
            detector=rid,
            revision=thymus.states[rid].get("revision", 0),
            reason="recette",
            evidence=digest(encode(evidence)),
        )
        return {"review": self.sign("analyst", "review", body), "evidence": evidence}

    def window(self, rule, end, noisy=False, baseline="2" * 64):
        window = results(end, noisy)
        body = self.policy.bound(
            profile=self.policy.profile,
            detector=rule_id(rule),
            baseline=baseline,
            training=[f"train{i}" for i in range(5)],
            window=window,
        )
        return self.sign("lab", "window", body)


def results(end, noisy=False):
    # Quatre familles de 50 opérations témoins, puis deux écarts par hôte.
    trials = ("F" * 3 + "N" * 47 if noisy else "N" * 50) * 4 + "TT"
    return dict(
        start=end - DAY,
        end=end,
        corpus=digest(encode(["rejeu-v1", end, 10, 202])),
        hosts={f"test{i}": trials for i in range(10)},
    )
