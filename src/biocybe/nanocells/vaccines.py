"""Installation transactionnelle depuis un support administré en lecture seule."""

from __future__ import annotations

import time

from ..inflammation.thymus import match_key
from ..pilot.decisions import read, require
from ..pilot.trust import digest, encode
from ..pilot.vaccination import inspect_catalog, registry, withdrawals


def advance(state, body):
    version = state.get("seq", 0)
    identity = digest(encode(body))
    require(
        body["seq"] > version or (body["seq"] == version and state["digest"] == identity),
        "Rejeu ou conflit de révision",
    )
    require(body["issued"] >= state.get("issued", 0), "Horodatage antérieur")
    return dict(seq=body["seq"], digest=identity, issued=body["issued"])


class Vaccines:
    def __init__(self, ledger):
        self.log = ledger
        self.policy = ledger.policy
        self.cfg = registry(self.policy)
        self.index = {}
        self.next_check = 0.0
        self.until = 0
        self.last = 0
        self.error = None

    def _withdraw(self, envelope, now):
        w = withdrawals(self.policy, envelope, now)
        with self.log.transaction() as db:
            prior = self.log.state(db, "withdrawals")
            state = advance(prior, w)
            state.update(
                rules=dict(prior.get("rules", {})),
                keys=sorted(set(prior.get("keys", [])) | set(w["keys"])),
                origins=sorted(set(prior.get("origins", [])) | set(w["origins"])),
            )
            for row in w["rules"]:
                name = row["id"]
                state["rules"][name] = max(row["revision"], state["rules"].get(name, 0))
            if state != prior:
                self.log.append(
                    db, "vaccine.withdraw", "withdrawals", dict(bulletin=envelope), state
                )
        return state

    def install(self, envelope, withdraw, now):
        self.index = {}
        self.until = 0
        require(now >= self.last, "Retour d'horloge")
        self.last = now
        w = self._withdraw(withdraw, now)
        body = inspect_catalog(self.policy, envelope, now)
        index = {}
        until = min(w["issued"] + 900, body["issued"] + 7 * 86400)
        with self.log.transaction() as db:
            require(self.log.state(db, "withdrawals") == w, "Retraits modifiés")
            prior = self.log.state(db, "catalog")
            state = advance(prior, body)
            state["rules"] = dict(prior.get("rules", {}))
            blocked = []
            for packet in body["packets"]:
                item = packet["body"]
                rule = item["rule"]
                name, rev = rule["id"], rule["revision"]
                old = state["rules"].get(name)
                sha = digest(encode(item))
                require(
                    not old or rev > old[0] or [rev, sha] == old, "Révision de règle déjà utilisée"
                )
                state["rules"][name] = [rev, sha]
                require(w["seq"] >= item["withdrawal"])
                relevant = {
                    self.cfg["publisher"],
                    self.cfg["origins"][item["origin"]],
                    *(self.policy.keys[k] for k in ("analyst", "lead", "audit", "lab")),
                }
                if (
                    item["origin"] in w["origins"]
                    or relevant.intersection(w["keys"])
                    or rev <= w["rules"].get(name, 0)
                ):
                    blocked.append(name)
                    continue
                require(match_key(rule) not in index, "Deux règles concurrentes")
                until = min(until, item["expires"])
                index[match_key(rule)] = dict(
                    rule=name, revision=rev, package=sha, origin=item["origin"]
                )
            state.update(withdrawals=w["seq"], blocked=blocked)
            if state != prior:
                self.log.append(
                    db,
                    "vaccine.install",
                    "catalog",
                    dict(
                        seq=body["seq"], digest=state["digest"], active=len(index), blocked=blocked
                    ),
                    state,
                )
        self.index = index
        self.until = until
        self.error = None
        return len(index)

    def refresh(self, force=False):
        now = int(time.time())
        if (
            not force
            and time.monotonic() < self.next_check
            and (self.error or self.last <= now < self.until)
        ):
            return
        self.next_check = time.monotonic() + 300
        try:
            w = read(self.cfg["bulletin"], 1024 * 1024)
            self._withdraw(w, now)
            self.install(read(self.cfg["catalog"]), w, now)
        except (ValueError, TypeError, KeyError, OSError, RuntimeError, OverflowError) as exc:
            self.index = {}
            self.until = 0
            reason = type(exc).__name__
            if self.error != reason:
                self.log.record("vaccine.refused", "catalog", dict(reason=reason))
            self.error = reason
            self.next_check = time.monotonic() + 5

    def observe(self, key, sid, memory, now=None):
        now = int(time.time()) if now is None else now
        if not self.last <= now < self.until:
            self.index = {}
            return None
        found = self.index.get(key)
        if found is None:
            return None
        conflict = memory == "confirmed_benign"
        kind = "vaccine.conflict" if conflict else "vaccine_match"
        data = dict(**found, signal=sid, kind=kind)
        with self.log.transaction() as db:
            state = self.log.state(db, "catalog")
            w = self.log.state(db, "withdrawals")
            require(
                state["withdrawals"] == w["seq"]
                and found["rule"] not in state["blocked"]
                and state["rules"][found["rule"]] == [found["revision"], found["package"]],
                "Index obsolète",
            )
            dedup = digest(encode([sid, found["package"]]))
            db.execute("CREATE TABLE IF NOT EXISTS vaccine_seen(id TEXT PRIMARY KEY)")
            if not db.execute("INSERT OR IGNORE INTO vaccine_seen VALUES(?)", (dedup,)).rowcount:
                return None
            self.log.append(db, kind, found["package"], data)
        return data
