"""Une application, un registre SQLite et des secrets distincts par client."""

from __future__ import annotations

import json
import os
import re
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any

from . import forward, soc
from .fleet import Fleet, create_app
from .trust import save_new

SLUG = re.compile("[a-z][a-z0-9-]{0,30}")
ENV = re.compile("[A-Z][A-Z0-9_]{2,95}")


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Clé répétée dans le registre des clients")
        result[key] = value
    return result


class Directory:
    """Le fichier administrateur détermine tous les montages, jamais la requête HTTP."""

    def __init__(self, path: Path):
        self.root = path.resolve(strict=True).parent
        with path.open("rb") as stream:
            raw = stream.read(65537)
        if len(raw) > 65536:
            raise ValueError("Registre trop grand")
        data = json.loads(raw, object_pairs_hook=_unique)
        if not isinstance(data, dict) or not 1 <= len(data) <= 64:
            raise ValueError("Registre de 1 à 64 clients attendu")
        self.clients: dict[str, dict] = data
        names: set[str] = set()
        for tenant, spec in data.items():
            if (
                not SLUG.fullmatch(tenant)
                or not isinstance(spec, dict)
                or set(spec) - {"admin_env", "splunk", "soar", "users", "replica_env"}
            ):
                raise ValueError("Définition de client incorrecte")
            variables = [spec.get("admin_env")]
            users = spec.get("users", {})
            if not isinstance(users, dict) or len(users) > 64:
                raise ValueError("Liste de comptes incorrecte")
            for name, user in users.items():
                if (
                    not soc.ACTOR.fullmatch(name)
                    or name == "admin"
                    or not isinstance(user, dict)
                    or set(user) != {"role", "token_env"}
                    or user["role"] not in soc.ROLES
                ):
                    raise ValueError("Compte SOC incorrect")
                variables.append(user["token_env"])
            if "replica_env" in spec:
                variables.append(spec["replica_env"])
            for target in ("splunk", "soar"):
                if target not in spec:
                    continue
                route = spec[target]
                if (
                    not isinstance(route, dict)
                    or set(route) != {"url", "secret_env"}
                    or not isinstance(route["url"], str)
                ):
                    raise ValueError("Destination SOC invalide")
                forward.endpoint(route["url"])
                variables.append(route["secret_env"])
            for name in variables:
                if not isinstance(name, str) or not ENV.fullmatch(name) or name in names:
                    raise ValueError("Variable distincte requise pour chaque secret")
                names.add(name)

    def path(self, tenant: str) -> Path:
        if tenant not in self.clients:
            raise ValueError("Client absent du registre")
        # Préfixe fixe pour éviter les noms de périphériques réservés sous Windows.
        path = self.root / ("client-" + tenant) / "fleet.sqlite"
        if path.resolve() != path:
            raise ValueError("Chemin de registre indirect")
        return path

    def initialize(self, tenant: str) -> dict[str, Any]:
        path = self.path(tenant)
        path.parent.mkdir(mode=0o700, exist_ok=False)
        save_new(path, b"")
        with closing(sqlite3.connect(path)) as db, db:
            db.execute(
                "CREATE TABLE fleet_scope (id INTEGER PRIMARY KEY CHECK(id=1),tenant TEXT NOT NULL)"
            )
            db.execute("INSERT INTO fleet_scope VALUES(1,?)", (tenant,))
        self.open(tenant)
        return {"tenant": tenant, "initialized": True}

    def open(self, tenant: str, *, readonly: bool = False) -> Fleet:
        path = self.path(tenant)
        if not path.is_file() or path.stat().st_nlink != 1:
            raise ValueError("Registre du client absent ou lié")
        return Fleet(path, tenant=tenant, readonly=readonly)

    def app(self) -> Any:
        from werkzeug.exceptions import NotFound
        from werkzeug.middleware.dispatcher import DispatcherMiddleware

        mounts = {}
        secrets = set()

        def credential(name: str) -> str:
            token = os.getenv(name, "")
            if (
                len(token) < 40
                or not token.isascii()
                or not token.isprintable()
                or token.strip() != token
                or token in secrets
            ):
                raise ValueError("Jeton absent, invalide ou partagé entre comptes ou clients")
            secrets.add(token)
            return token

        for tenant, spec in self.clients.items():
            users = {
                name: (user["role"], credential(user["token_env"]))
                for name, user in spec.get("users", {}).items()
            }
            replica = credential(spec["replica_env"]) if "replica_env" in spec else None
            mounts["/t/" + tenant] = create_app(
                self.open(tenant),
                credential(spec["admin_env"]),
                users=users,
                replica_secret=replica,
            )
        return DispatcherMiddleware(NotFound(), mounts)

    def deliver(self, tenant: str, target: str, limit: int, ca: str | None) -> dict[str, Any]:
        registry = self.open(tenant)
        route = self.clients[tenant].get(target)
        if not route:
            raise ValueError("Destination SOC non configurée pour ce client")
        return forward.forward(
            registry, target, route["url"], os.getenv(route["secret_env"], ""), limit, ca
        )
