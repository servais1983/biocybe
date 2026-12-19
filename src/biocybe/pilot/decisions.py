"""Politique épinglée, reçus signés et état atomique des protections facultatives."""

from __future__ import annotations

import json
import re
import sqlite3
import time
from contextlib import closing, contextmanager
from pathlib import Path

from ..nanocells.profile import read_regular
from .trust import NODE, checked, digest, encode, save_new, signed

DOMAIN = "biocybe.defense."
SHA = re.compile("[0-9a-f]{64}")
DAY = 86400
ZERO = "0" * 64


def require(test, message="Entrée de défense invalide"):
    if not test:
        raise ValueError(message)


def fields(obj, names):
    require(isinstance(obj, dict) and set(obj) == set(names.split()), f"Champs requis — {names}")
    return obj


def integer(value, low=0, high=2**53):
    require(type(value) is int and low <= value <= high, "Entier hors limites")
    return value


def token(value):
    require(isinstance(value, str) and NODE.fullmatch(value), "Identifiant incorrect")
    return value


def fingerprint(value):
    require(isinstance(value, str) and SHA.fullmatch(value), "Empreinte invalide")
    return value


def unique(items):
    result = {}
    for key, value in items:
        require(key not in result, "Clé JSON dupliquée")
        result[key] = value
    return result


def read(path, limit=4 * 1024 * 1024):
    return json.loads(read_regular(Path(path).absolute(), limit), object_pairs_hook=unique)


def verify(key, domain, envelope):
    require(
        isinstance(envelope, dict)
        and type(envelope.get("version")) is int
        and isinstance(envelope.get("signature"), str)
    )
    return checked(key, DOMAIN + domain, envelope)


def options(defaults, overrides):
    require(
        isinstance(overrides, dict) and overrides.keys() <= defaults.keys(), "Paramètre inconnu"
    )
    return {k: integer(v, 1, 1_000_000) for k, v in {**defaults, **overrides}.items()}


class Policy:
    """Racine hors poste. Les clés des intervenants sont toutes différentes."""

    def __init__(self, issuer, envelope):
        body = verify(fingerprint(issuer), "policy", envelope)
        fields(body, "tenant cohort node profile keys thymus damage vaccination")
        self.scope = {k: token(body[k]) for k in ("tenant", "cohort", "node")}
        self.issuer = issuer
        self.profile = fingerprint(body["profile"])
        self.hash = digest(encode(body))
        self.keys = fields(body["keys"], "service analyst lead lab withdrawal audit")
        require(
            len({fingerprint(k) for k in self.keys.values()} | {issuer}) == 7,
            "Séparer les clés par rôle",
        )
        self.body = body
        for name in ("thymus", "damage", "vaccination"):
            require(isinstance(body[name], dict))

    def check(self, role, domain, envelope):
        return verify(self.keys[role], domain, envelope)

    def bind(self, body):
        require(
            body.get("scope") == self.scope and body.get("policy") == self.hash,
            "Mauvaise politique ou mauvais poste",
        )

    def bound(self, **kwargs):
        return {**kwargs, "scope": self.scope, "policy": self.hash}

    def receipt(self, envelope):
        body = self.check("service", "decision", envelope)
        self.bind(body)
        fields(body, "scope policy seq previous utc kind subject data state_hash")
        integer(body["seq"], 1)
        fingerprint(body["previous"])
        return body


class Ledger:
    """Un rédacteur à la fois. Aucun état de contrôle hors de la chaîne vérifiée."""

    def __init__(self, policy, path, private, anchor=None):
        self.policy = policy
        self.path = Path(path).absolute()
        self.private = Path(private)
        self.anchor = anchor
        self.path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        if not self.path.exists():
            save_new(self.path, b"")
        require(
            self.path.resolve() == self.path
            and self.path.stat().st_nlink == 1
            and self.path.is_file()
        )
        self.policy.check("service", "keycheck", signed(self.private, DOMAIN + "keycheck", {}))
        with closing(self.connect()) as db, db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS receipts(seq INTEGER PRIMARY KEY, envelope BLOB NOT NULL)"
            )
            db.execute(
                "CREATE TABLE IF NOT EXISTS states(subject TEXT PRIMARY KEY, body BLOB NOT NULL, seq INTEGER NOT NULL)"
            )
        self.seq = 0
        self.head = ZERO
        self.verify()

    def connect(self):
        return sqlite3.connect(self.path, timeout=3)

    def _anchor(self, db):
        if self.anchor is not None:
            envelope = read(self.anchor)
            body = self.policy.receipt(envelope)
            row = db.execute("SELECT envelope FROM receipts WHERE seq=?", (body["seq"],)).fetchone()
            require(
                row and row[0] == encode(envelope),
                "Retour arrière par rapport au point de contrôle",
            )

    def verify(self):
        expected = {}
        head = ZERO
        seq = 0
        with closing(self.connect()) as db, db:
            db.execute("BEGIN")
            for n, raw in db.execute("SELECT seq,envelope FROM receipts ORDER BY seq"):
                body = self.policy.receipt(json.loads(raw))
                require(
                    n == seq + 1 == body["seq"] and body["previous"] == head, "Chaîne discontinue"
                )
                head = digest(raw)
                seq = n
                if body["state_hash"] is not None:
                    expected[body["subject"]] = (n, body["state_hash"])
            actual = {
                subject: (n, digest(raw))
                for subject, raw, n in db.execute("SELECT subject,body,seq FROM states")
            }
            require(actual == expected, "État dissocié du journal")
            self._anchor(db)
        self.expected = expected
        self.seq, self.head = seq, head
        return {"seq": seq, "head": head}

    @contextmanager
    def transaction(self):
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT seq,envelope FROM receipts ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            seq, head = (row[0], digest(row[1])) if row else (0, ZERO)
            require(seq >= self.seq, "Journal tronqué")
            if seq != self.seq or head != self.head:
                require(seq > self.seq, "Conflit de journal")
                if self.seq:
                    last = db.execute(
                        "SELECT envelope FROM receipts WHERE seq=?", (self.seq,)
                    ).fetchone()
                    require(last and digest(last[0]) == self.head, "Historique divergent")
                self.verify()
            self._anchor(db)
            yield db
            updates = {
                k: (n, digest(raw))
                for k, raw, n in db.execute(
                    "SELECT subject,body,seq FROM states WHERE seq>?", (self.seq,)
                )
            }
            row = db.execute(
                "SELECT seq,envelope FROM receipts ORDER BY seq DESC LIMIT 1"
            ).fetchone()
        self.expected.update(updates)
        if row:
            self.seq, self.head = row[0], digest(row[1])

    def state(self, db, subject):
        row = db.execute(
            "SELECT s.body,r.envelope,s.seq FROM states s JOIN receipts r USING(seq) WHERE s.subject=?",
            (subject,),
        ).fetchone()
        if row is None:
            require(subject not in self.expected, "État manquant")
            return {}
        require((row[2], digest(row[0])) == self.expected.get(subject), "État obsolète")
        receipt = self.policy.receipt(json.loads(row[1]))
        require(
            receipt["subject"] == subject
            and receipt["seq"] == row[2]
            and receipt["state_hash"] == digest(row[0]),
            "État altéré",
        )
        return json.loads(row[0])

    def append(self, db, kind, subject, data, state=None):
        require(db.in_transaction)
        row = db.execute("SELECT seq,envelope FROM receipts ORDER BY seq DESC LIMIT 1").fetchone()
        n, previous = (row[0] + 1, digest(row[1])) if row else (1, ZERO)
        body = self.policy.bound(
            seq=n,
            previous=previous,
            utc=int(time.time()),
            kind=kind,
            subject=subject,
            data=data,
            state_hash=digest(encode(state)) if state is not None else None,
        )
        envelope = signed(self.private, DOMAIN + "decision", body)
        self.policy.receipt(envelope)
        db.execute("INSERT INTO receipts VALUES(?,?)", (n, encode(envelope)))
        if state is not None:
            db.execute("INSERT OR REPLACE INTO states VALUES(?,?,?)", (subject, encode(state), n))
        return envelope

    def record(self, *args):
        with self.transaction() as db:
            return self.append(db, *args)

    def export(self, after=0, limit=500):
        self.verify()
        with closing(self.connect()) as db:
            return [
                json.loads(row[0])
                for row in db.execute(
                    "SELECT envelope FROM receipts WHERE seq>? AND seq<=? ORDER BY seq LIMIT ?",
                    (integer(after), self.seq, integer(limit, 1, 10000)),
                )
            ]


def open_ledger(config):
    policy = Policy(config["issuer"], read(config["policy"]))
    return Ledger(policy, config["state"], config["private"], config.get("anchor"))
