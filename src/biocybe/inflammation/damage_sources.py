"""Faits locaux bornés et constats d'un collecteur d'audit autorisé."""

from __future__ import annotations

import os
import re
import stat
import subprocess
import time
from pathlib import Path

from ..detection.entropy import shannon
from ..pilot.decisions import fields, integer, read, require, token
from ..pilot.trust import digest, encode
from .damage import Damage, instance

SAMPLE = 16384


def sample(path):
    path = Path(path).absolute()
    before = path.lstat()
    require(
        stat.S_ISREG(before.st_mode)
        and before.st_nlink == 1
        and path.resolve() == path
        and before.st_size >= SAMPLE
    )
    with os.fdopen(
        os.open(
            path,
            os.O_RDONLY
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_BINARY", 0)
            | getattr(os, "O_NONBLOCK", 0),
        ),
        "rb",
    ) as stream:
        opened = os.fstat(stream.fileno())
        require(os.path.samestat(before, opened))
        data = stream.read(SAMPLE)
        end = os.fstat(stream.fileno())
        require(
            len(data) == SAMPLE
            and os.path.samestat(end, path.lstat())
            and before.st_mtime_ns == end.st_mtime_ns
            and before.st_size == end.st_size
        )
    return round(1000 * shannon(data))


def status(services):
    units = sorted(services)
    result = subprocess.run(  # noqa: S603 - binaire fixe, unités validées, sans shell
        ["/usr/bin/systemctl", "show", "--property=Id,ActiveState", "--", *units],
        capture_output=True,
        timeout=1,
        check=True,
        text=True,
    )
    for block in result.stdout.strip().split("\n\n"):
        values = dict(line.split("=", 1) for line in block.splitlines() if "=" in line)
        if values.get("Id") in units:
            yield values["Id"], values["ActiveState"]


class Sources:
    def __init__(self, ledger, alert, config):
        require(
            config.keys()
            <= {
                "thresholds",
                "files",
                "ignored",
                "services",
                "systemd",
                "logs",
                "feed",
                "maintenance",
            }
        )
        self.model = Damage(ledger, alert, config)
        self.policy = ledger.policy
        self.files = config.get("files", {})
        require(isinstance(self.files, dict) and len(self.files) <= 10000)
        for path, initial in self.files.items():
            require(Path(path).is_absolute())
            integer(initial, 0, 8000)
        self.ignore = set(config.get("ignored", []))
        self.services = {token(k) for k in config.get("services", [])}
        self.logs = {token(k) for k in config.get("logs", [])}
        require(len(self.logs) <= 32 and len(self.services) <= 32)
        self.systemd = config.get("systemd", False)
        require(type(self.systemd) is bool)
        self.stops = {}
        self.last_active = set()
        self.beats = {}
        self.feed = config.get("feed")
        self.last_feed = None
        self.next_check = 0.0
        self.maintenance = config.get("maintenance", [])
        for start, end in self.maintenance:
            require(integer(start) < integer(end) <= start + 86400)
        self.model.coverage.update(
            files="ready" if self.files else "absent",
            audit="unknown" if self.feed else "absent",
            services="unknown" if self.services else "absent",
            logs="unknown" if self.logs else "absent",
        )

    def change(self, src, dst, sid, now):
        if src not in self.files:
            return
        old, new = Path(src), Path(dst)
        if old.parent != new.parent:
            return
        obj = digest(src.encode())[:32]
        ext = new.suffix.casefold()
        if ext and ext != old.suffix.casefold() and ext not in self.ignore:
            self.model.add(now, "extension", obj, digest(ext.encode())[:16], sid)
        try:
            after = sample(new)
        except (ValueError, OSError, RuntimeError):
            self.model.coverage["files"] = "partial"
        else:
            self.model.add(now, "entropy", obj, [self.files[src], after], sid)
        return self.model.assess(now)

    def maintenance_at(self, utc):
        return any(start <= utc < end for start, end in self.maintenance)

    def service(self, name, state, now, utc, sid, actor=None):
        require(name in self.services)
        if state == "active":
            self.stops.pop(name, None)
            self.last_active.add(name)
            self.model.facts.pop(("service", name), None)
        elif (
            state in ("inactive", "failed")
            and name in self.last_active
            and not self.maintenance_at(utc)
        ):
            start = self.stops.setdefault(name, now)
            if 5 <= now - start <= 60:
                self.model.add(now, "service", name, state, sid, actor)
                self.last_active.discard(name)
        else:
            self.last_active.discard(name)
            self.stops.pop(name, None)

    def ingest(self, envelope, utc, now):
        body = self.policy.check("audit", "observations", envelope)
        self.policy.bind(body)
        fields(body, "scope policy issued seq events")
        require(0 <= utc - integer(body["issued"]) <= 15)
        seq = integer(body["seq"], 1)
        events = body["events"]
        require(isinstance(events, list) and len(events) <= 256)
        seen = set()
        for row in events:
            fields(row, "id kind object value actor")
            sid = token(row["id"])
            require(sid not in seen)
            seen.add(sid)
            obj = token(row["object"])
            kind = row["kind"]
            value = row["value"]
            instance(row["actor"])
            if kind == "service":
                require(
                    not self.systemd
                    and obj in self.services
                    and value in ("active", "inactive", "failed")
                )
            elif kind == "heartbeat":
                require(obj in self.logs and value is True and row["actor"] is None)
            elif kind == "entropy":
                require(isinstance(value, list) and len(value) == 2)
                for x in value:
                    integer(x, 0, 8000)
            elif kind == "extension":
                require(isinstance(value, str) and re.fullmatch(r"[a-z0-9_-]{1,20}", value))
            else:
                require(kind == "snapshot" and type(value) is bool)
        ledger = self.model.log
        with ledger.transaction() as db:
            prior = ledger.state(db, "feed")
            require(
                seq > prior.get("seq", 0) and body["issued"] >= prior.get("issued", 0),
                "Ancien relevé",
            )
            ledger.append(
                db,
                "damage.audit",
                "feed",
                dict(proof=digest(encode(envelope))),
                dict(seq=seq, issued=body["issued"]),
            )
        self.model.coverage["audit"] = "verified"
        when = now - (utc - body["issued"])
        for row in events:
            sid, kind, obj, value, actor = (
                row[k] for k in ("id", "kind", "object", "value", "actor")
            )
            if kind == "heartbeat":
                self.beats[obj] = when
                self.model.facts.pop(("silence", obj), None)
            elif kind == "service":
                self.service(obj, value, when, body["issued"], sid, actor)
                self.model.coverage["services"] = "audit"
            elif kind == "snapshot" and (not value or self.maintenance_at(body["issued"])):
                continue
            elif kind == "extension" and "." + value in self.ignore:
                continue
            else:
                self.model.add(when, kind, obj, value, sid, actor)
        return self.model.assess(now)

    def tick(self, now):
        utc = int(time.time())
        if self.feed:
            try:
                payload = read(self.feed, 262144)
                identity = digest(encode(payload))
                if identity != self.last_feed:
                    self.ingest(payload, utc, now)
                    self.last_feed = identity
                elif utc - payload["body"]["issued"] > 15:
                    self.model.coverage["audit"] = "stale"
            except (OSError, ValueError, TypeError, KeyError, RuntimeError):
                self.model.coverage["audit"] = "unverified"
        if self.logs:
            live = any(now - last < 15 for last in self.beats.values())
            self.model.coverage["logs"] = (
                "partial" if not live or self.logs != self.beats.keys() else "ready"
            )
            for name, last in self.beats.items():
                if live and now - last >= 30:
                    self.model.coverage["logs"] = "partial"
                    if ("silence", name) not in self.model.facts or now - self.model.facts[
                        "silence", name
                    ]["at"] >= 50:
                        self.model.add(now, "silence", name, 30, digest(encode([name, last]))[:12])
                elif not live:
                    self.model.facts.pop(("silence", name), None)
        if self.systemd and self.services and now >= self.next_check:
            self.next_check = now + 5
            try:
                observed = dict(status(self.services))
                require(observed.keys() == self.services)
                for name, state in observed.items():
                    self.service(name, state, now, utc, digest(encode([name, utc]))[:12])
                self.model.coverage["services"] = "ready"
            except (OSError, subprocess.SubprocessError, ValueError):
                self.model.coverage["services"] = "unknown"
                self.stops.clear()
        return self.model.assess(now)
