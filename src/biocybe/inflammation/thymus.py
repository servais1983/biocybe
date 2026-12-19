"""Sélection de règles déclaratives. Aucune entrée de production n'est apprise."""

from __future__ import annotations

import time

from ..pilot.decisions import DAY, fields, fingerprint, integer, options, require, token
from ..pilot.trust import digest, encode

DEFAULTS = dict(
    coverage=95,
    min_hosts=5,
    negatives=1000,
    positives=20,
    promote=85,
    demote=65,
    fp_max_bp=50,
    fp_high_bp=200,
    min_recall=95,
    fp_count=20,
    fp_hosts=3,
    reference_days=30,
    hold_days=7,
    protection_days=30,
)


def thresholds(config):
    cfg = options(DEFAULTS, config)
    require(
        0 < cfg["demote"] < cfg["promote"] <= 100
        and cfg["coverage"] <= 100
        and cfg["min_recall"] <= 100
    )
    require(cfg["fp_max_bp"] < cfg["fp_high_bp"] <= 10000 and cfg["reference_days"] <= 30)
    return cfg


def rule_id(rule):
    fields(rule, "id revision sha256 role state")
    token(rule["id"])
    integer(rule["revision"], 1)
    fingerprint(rule["sha256"])
    require(rule["role"] in ("decoy", "integrity") and rule["state"] == "modified")
    return digest(encode(rule))


def match_key(rule):
    return rule["sha256"], rule["role"], rule["state"]


def evaluate(window, cfg, now):
    """Lot indépendant signé. Un caractère par essai, dans l'ordre du manifeste."""
    fields(window, "start end corpus hosts")
    end = integer(window["end"], DAY, now)
    require(integer(window["start"]) == end - DAY, "Fenêtre de 24 h requise")
    fingerprint(window["corpus"])
    hosts = window["hosts"]
    require(isinstance(hosts, dict) and 1 <= len(hosts) <= 256)
    counts = dict.fromkeys("TFNM?", 0)
    fp_hosts = covered = 0
    for host, outcomes in hosts.items():
        token(host)
        require(
            isinstance(outcomes, str)
            and 0 < len(outcomes) <= 10000
            and set(outcomes) <= counts.keys()
        )
        fp_hosts += int("F" in outcomes)
        covered += int(bool(set(outcomes) - {"?"}))
        for symbol in counts:
            counts[symbol] += outcomes.count(symbol)
    tp, fp, tn, fn, unknown = counts.values()
    total = tp + fp + tn + fn
    coverage = total / (total + unknown)
    fpr = fp / (fp + tn) if fp + tn else None
    precision = tp / (tp + fp) if tp + fp else None
    recall = tp / (tp + fn) if tp + fn else None
    age = now - end
    valid = (
        covered >= cfg["min_hosts"]
        and fp + tn >= cfg["negatives"]
        and tp + fn >= cfg["positives"]
        and precision is not None
        and coverage >= cfg["coverage"] / 100
        and age < cfg["reference_days"] * DAY
    )
    score = None
    grade = "unknown"
    if valid:
        score = (
            50 * max(0, 1 - fpr / 0.05)
            + 30 * precision
            + 10 * max(0, 1 - age / (30 * DAY))
            + 10 * coverage
        )
        grade = "neutral"
        if (
            score >= cfg["promote"]
            and fpr <= cfg["fp_max_bp"] / 10000
            and recall >= cfg["min_recall"] / 100
        ):
            grade = "good"
        elif (
            (score < cfg["demote"] or fpr >= cfg["fp_high_bp"] / 10000)
            and fp >= cfg["fp_count"]
            and fp_hosts >= cfg["fp_hosts"]
        ):
            grade = "noisy"
    return dict(
        end=end,
        corpus=window["corpus"],
        tp=tp,
        fp=fp,
        tn=tn,
        fn=fn,
        unknown=unknown,
        coverage=coverage,
        fpr=fpr,
        recall=recall,
        precision=precision,
        grade=grade,
        score=score,
        hosts=covered,
        fp_hosts=fp_hosts,
    )


def valid_pair(history, grade, now, cfg):
    return (
        len(history) == 2
        and history[0]["end"] + DAY == history[1]["end"]
        and history[0]["corpus"] != history[1]["corpus"]
        and all(
            r["grade"] == grade and 0 <= now - r["end"] < cfg["reference_days"] * DAY
            for r in history
        )
    )


class Thymus:
    def __init__(self, ledger):
        self.log = ledger
        self.policy = ledger.policy
        self.cfg = thresholds(self.policy.body["thymus"].get("thresholds", {}))
        rules = self.policy.body["thymus"].get("rules", [])
        require(isinstance(rules, list) and len(rules) <= 500)
        self.rules = {rule_id(r): r for r in rules}
        require(len(self.rules) == len({r["id"] for r in rules}) == len(rules))
        self.index = {}
        for rid, rule in self.rules.items():
            self.index.setdefault(match_key(rule), []).append(rid)
        self.states = {}
        self.refresh()

    def refresh(self):
        with self.log.transaction() as db:
            self.states = {rid: self.log.state(db, rid) for rid in self.rules}

    def apply(self, request, now=None):
        now = int(time.time()) if now is None else now
        auth = self.policy.check("analyst", "review", request["review"])
        fields(auth, "scope policy detector revision action issued reason evidence")
        self.policy.bind(auth)
        rid = fingerprint(auth["detector"])
        require(
            rid in self.rules and 0 <= now - integer(auth["issued"]) <= 900,
            "Avis périmé ou règle absente",
        )
        token(auth["reason"])
        action = auth["action"]
        evidence = request.get("evidence")
        require(auth["evidence"] == digest(encode(evidence)), "Pièce non approuvée")
        with self.log.transaction() as db:
            state = self.log.state(db, rid) or dict(
                mode="observe", revision=0, history=[], since=now, last=0, confirmed=0, frozen=False
            )
            require(
                integer(auth["revision"]) == state["revision"] and now >= state["last"],
                "Révision obsolète",
            )
            old = state["mode"]
            history = state["history"]
            result = None
            if action == "validate":
                require(old != "suspended")
                proof = self.policy.check("lab", "window", evidence)
                fields(proof, "scope policy detector profile baseline training window")
                self.policy.bind(proof)
                require(proof["detector"] == rid and proof["profile"] == self.policy.profile)
                training = proof["training"]
                require(
                    isinstance(training, list)
                    and training
                    and not set(map(token, training)).intersection(proof["window"]["hosts"]),
                    "Contamination entre réglage et validation",
                )
                baseline = fingerprint(proof["baseline"])
                result = evaluate(proof["window"], self.cfg, now)
                require(result["end"] - DAY >= state.get("through", 0), "Fenêtre déjà évaluée")
                if state["frozen"] or state.get("baseline") != baseline:
                    require(
                        not state["frozen"] or state.get("baseline") != baseline, "Référence gelée"
                    )
                    history.clear()
                state.update(frozen=False, baseline=baseline, through=result["end"])
                history.append(result)
                del history[:-2]
                if old == "active" and valid_pair(history, "noisy", now, self.cfg):
                    if (
                        state["confirmed"]
                        and now - state["confirmed"] < self.cfg["protection_days"] * DAY
                    ):
                        result["review_required"] = True
                    else:
                        state.update(mode="observe", since=now)
                        history.clear()
            elif action == "freeze":
                state["frozen"] = True
                history.clear()
            elif action == "confirm":
                fields(evidence, "incident signal")
                token(evidence["incident"])
                token(evidence["signal"])
                state["confirmed"] = now
            elif action == "activate":
                require(
                    old == "observe"
                    and not state["frozen"]
                    and valid_pair(history, "good", now, self.cfg),
                    "Deux validations nécessaires",
                )
                state.update(mode="active", since=now)
                history.clear()
            elif action == "suspend":
                require(
                    old == "observe"
                    and now - state["since"] >= self.cfg["hold_days"] * DAY
                    and valid_pair(history, "noisy", now, self.cfg)
                    and history[0]["end"] - DAY >= state["since"]
                )
                state.update(mode="suspended", since=now)
                history.clear()
            elif action == "resume":
                require(old == "suspended")
                state.update(mode="observe", since=now, frozen=True)
            else:
                raise ValueError("Décision inconnue")
            state.update(last=now, revision=state["revision"] + 1)
            data = dict(review=request["review"], old=old, new=state["mode"], result=result)
            self.log.append(db, "thymus." + action, rid, data, state)
        self.states[rid] = state
        return state

    def observe(self, key, sid):
        active = []
        if key not in self.index:
            return active
        with self.log.transaction() as db:
            for rid in self.index[key]:
                mode = self.log.state(db, rid).get("mode", "observe")
                if mode == "suspended":
                    continue
                self.log.append(db, "thymus.match", rid, dict(signal=sid, mode=mode))
                if mode == "active":
                    active.append(self.rules[rid]["id"])
        return active


def prepare_window(policy, spec):
    """Rejouer les fenêtres labellisées RC7 avant la signature du laboratoire."""
    from pathlib import Path

    from ..nanocells.evaluation import evaluate as replay

    fields(spec, "end baseline training rule sessions")
    rid = rule_id(spec["rule"])
    end = integer(spec["end"], DAY)
    baseline = fingerprint(spec["baseline"])
    training = list(map(token, spec["training"]))
    require(training and 1 <= len(spec["sessions"]) <= 256)
    hosts = {}
    manifests = {}
    observed = set()
    for node, paths in spec["sessions"].items():
        fields(paths, "cycles truth journal profile")
        require(token(node) not in training)
        result = replay(
            Path(paths["journal"]),
            Path(paths["truth"]),
            cycles=Path(paths["cycles"]),
            max_gap_ms=1500,
            detector=spec["rule"],
            period=((end - DAY) * 1000, end * 1000),
        )
        coverage = result["coverage"]
        require(coverage["profile_sha256"] == fingerprint(paths["profile"]))
        require(coverage["sha256"] not in observed, "Trace déjà utilisée")
        observed.add(coverage["sha256"])
        manifests[node] = [coverage["sha256"], result["truth_sha256"], result["journal_sha256"]]
        codes = {"tp": "T", "fp": "F", "tn": "N", "fn": "M", "unknown": "?"}
        hosts[node] = "".join(codes[w["result"]] for w in result["windows"])
    return policy.bound(
        detector=rid,
        profile=policy.profile,
        baseline=baseline,
        training=training,
        window=dict(start=end - DAY, end=end, corpus=digest(encode(manifests)), hosts=hosts),
    )
