"""Dialect-neutral SQL store: session registry, audit log, events, dashboard data.

`SQLiteStore` (single host) and `PostgresStore` (shared, multi-replica) subclass
this and only supply connection handling, a transaction primitive, a session
lock and a few SQL fragments. All queries are written once, with `?` / `:name`
placeholders, and translated per dialect.

**Tenants.** Every row belongs to a tenant, and every query here filters on
``self.tenant_id``. A store opens on the ``default`` tenant; ``store.scoped(t)``
returns a view on the same connection that can only see tenant *t*. Callers
never write tenant filters themselves, so a route cannot forget one. Inserts
have no default tenant: a write that omitted it would fail, not land in
``default``. Only the tenant registry, API-key lookup and ``meta`` are global.

No plaintext PII is written: entity payloads are Fernet-encrypted with the
session key; fingerprints and audit value hashes are keyed HMACs.

Connections run in autocommit mode; every multi-statement write is wrapped in
`self._tx()`. That makes "forgot to commit" — an idle transaction holding a
lock that blocks every other connection — impossible by construction.
"""

from __future__ import annotations

import copy
import json
import re
import time
from collections.abc import Iterable, Sequence
from contextlib import AbstractContextManager
from typing import Any

from piisafe.exceptions import PolicyConflictError, TenantError

SCHEMA_VERSION = 5
DEFAULT_TENANT = "default"
TENANT_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")

# {blob} {real} {serial} are filled in per dialect.
SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS tenants (
    tenant_id   TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    created_at  {real} NOT NULL,
    disabled    INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS sessions (
    tenant_id   TEXT NOT NULL REFERENCES tenants(tenant_id),
    session_id  TEXT NOT NULL,
    key_check   TEXT NOT NULL,
    turn        INTEGER NOT NULL DEFAULT 0,
    version     INTEGER NOT NULL DEFAULT 0,
    created_at  {real} NOT NULL,
    updated_at  {real} NOT NULL,
    PRIMARY KEY (tenant_id, session_id)
);

CREATE TABLE IF NOT EXISTS entities (
    tenant_id    TEXT NOT NULL,
    session_id   TEXT NOT NULL,
    alias        TEXT NOT NULL,
    entity_type  TEXT NOT NULL,
    fingerprint  TEXT NOT NULL,
    payload      {blob} NOT NULL,
    mentions     INTEGER NOT NULL DEFAULT 0,
    merged_into  TEXT,
    updated_at   {real} NOT NULL,
    PRIMARY KEY (tenant_id, session_id, alias),
    FOREIGN KEY (tenant_id, session_id) REFERENCES sessions(tenant_id, session_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS fingerprints (
    tenant_id    TEXT NOT NULL,
    session_id   TEXT NOT NULL,
    entity_type  TEXT NOT NULL,
    fingerprint  TEXT NOT NULL,
    alias        TEXT NOT NULL,
    PRIMARY KEY (tenant_id, session_id, entity_type, fingerprint),
    FOREIGN KEY (tenant_id, session_id) REFERENCES sessions(tenant_id, session_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS counters (
    tenant_id   TEXT NOT NULL,
    session_id  TEXT NOT NULL,
    prefix      TEXT NOT NULL,
    value       INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, session_id, prefix),
    FOREIGN KEY (tenant_id, session_id) REFERENCES sessions(tenant_id, session_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS audit (
    id                {serial},
    tenant_id         TEXT NOT NULL,
    audit_id          TEXT NOT NULL,
    ts                {real} NOT NULL,
    session_id        TEXT NOT NULL,
    hook_type         TEXT NOT NULL,
    policy            TEXT,
    source            TEXT,
    line              INTEGER,
    entity_type       TEXT NOT NULL,
    value_hash        TEXT NOT NULL,
    alias             TEXT,
    action            TEXT NOT NULL,
    decision          TEXT,
    confidence        {real},
    resolution_score  {real},
    candidate_alias   TEXT,
    tier              INTEGER,
    detector          TEXT
);
CREATE INDEX IF NOT EXISTS audit_t_session ON audit(tenant_id, session_id, decision);
CREATE INDEX IF NOT EXISTS audit_t_ts ON audit(tenant_id, ts);

CREATE TABLE IF NOT EXISTS runs (
    id           TEXT PRIMARY KEY,
    tenant_id    TEXT NOT NULL,
    ts           {real} NOT NULL,
    session_id   TEXT NOT NULL,
    source       TEXT NOT NULL,
    origin       TEXT NOT NULL,
    actor        TEXT,
    hook_type    TEXT NOT NULL,
    format       TEXT,
    status       TEXT NOT NULL,
    records      INTEGER NOT NULL DEFAULT 0,
    findings     INTEGER NOT NULL DEFAULT 0,
    max_risk     {real} NOT NULL DEFAULT 0,
    duration_s   {real} NOT NULL DEFAULT 0,
    output_path  TEXT,
    report       TEXT
);
CREATE INDEX IF NOT EXISTS runs_t_ts ON runs(tenant_id, ts);

CREATE TABLE IF NOT EXISTS usage_daily (
    tenant_id TEXT NOT NULL,
    day       TEXT NOT NULL,
    origin    TEXT NOT NULL,
    requests  INTEGER NOT NULL DEFAULT 0,
    records   INTEGER NOT NULL DEFAULT 0,
    findings  INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, day, origin)
);

CREATE TABLE IF NOT EXISTS reviews (
    tenant_id   TEXT NOT NULL,
    session_id  TEXT NOT NULL,
    alias       TEXT NOT NULL,
    candidate   TEXT NOT NULL,
    decision    TEXT NOT NULL,
    actor       TEXT,
    ts          {real} NOT NULL,
    PRIMARY KEY (tenant_id, session_id, alias, candidate)
);

CREATE TABLE IF NOT EXISTS api_keys (
    id          TEXT PRIMARY KEY,
    tenant_id   TEXT NOT NULL REFERENCES tenants(tenant_id),
    name        TEXT NOT NULL,
    role        TEXT NOT NULL,
    key_hash    TEXT NOT NULL UNIQUE,
    prefix      TEXT NOT NULL,
    created_at  {real} NOT NULL,
    last_used   {real},
    revoked     INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS events (
    id          {serial},
    tenant_id   TEXT NOT NULL,
    ts          {real} NOT NULL,
    session_id  TEXT,
    kind        TEXT NOT NULL,
    detail      TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS events_t_session ON events(tenant_id, session_id);

CREATE TABLE IF NOT EXISTS policy_versions (
    tenant_id       TEXT NOT NULL REFERENCES tenants(tenant_id),
    version         INTEGER NOT NULL,
    yaml            TEXT NOT NULL,
    created_at      {real} NOT NULL,
    author          TEXT,
    comment         TEXT,
    kind            TEXT NOT NULL,
    source_version  INTEGER,
    PRIMARY KEY (tenant_id, version)
);
"""

# Upgrades for databases created by older versions: {target_version: [statements]}.
MIGRATIONS: dict[int, list[str]] = {
    3: ["ALTER TABLE sessions ADD COLUMN version INTEGER NOT NULL DEFAULT 0"],
}

# v4 (tenants) changes primary keys, which neither dialect can ALTER in place, so
# these tables are rebuilt: renamed to <t>_v3, recreated, copied into the
# 'default' tenant, then dropped. Parents first; dropped in reverse order.
V3_COLUMNS: dict[str, tuple[str, ...]] = {
    "sessions": ("session_id", "key_check", "turn", "version", "created_at", "updated_at"),
    "entities": ("session_id", "alias", "entity_type", "fingerprint", "payload", "mentions", "merged_into",
                 "updated_at"),
    "fingerprints": ("session_id", "entity_type", "fingerprint", "alias"),
    "counters": ("session_id", "prefix", "value"),
    "audit": ("id", "audit_id", "ts", "session_id", "hook_type", "policy", "source", "line", "entity_type",
              "value_hash", "alias", "action", "decision", "confidence", "resolution_score", "candidate_alias",
              "tier", "detector"),
    "runs": ("id", "ts", "session_id", "source", "origin", "actor", "hook_type", "format", "status", "records",
             "findings", "max_risk", "duration_s", "output_path", "report"),
    "usage_daily": ("day", "origin", "requests", "records", "findings"),
    "reviews": ("session_id", "alias", "candidate", "decision", "actor", "ts"),
    "api_keys": ("id", "name", "role", "key_hash", "prefix", "created_at", "last_used", "revoked"),
    "events": ("id", "ts", "session_id", "kind", "detail"),
}
SERIAL_TABLES = ("audit", "events")


def check_tenant_id(tenant_id: str) -> str:
    if not isinstance(tenant_id, str) or not TENANT_RE.match(tenant_id):
        raise TenantError(f"invalid tenant id {tenant_id!r}: 1-32 chars of a-z, 0-9 and '-'")
    return tenant_id


AUDIT_COLS = (
    "audit_id", "ts", "session_id", "hook_type", "policy", "source", "line", "entity_type",
    "value_hash", "alias", "action", "decision", "confidence", "resolution_score",
    "candidate_alias", "tier", "detector",
)
RUN_COLS = (
    "id", "ts", "session_id", "source", "origin", "actor", "hook_type", "format", "status",
    "records", "findings", "max_risk", "duration_s", "output_path", "report",
)


class SQLStore:
    """Shared implementation. Subclasses provide the primitives marked below."""

    dialect = "sql"
    # SQL expression turning the epoch-seconds column `ts` into 'YYYY-MM-DD' (local time).
    day_expr = ""
    tenant_id: str = DEFAULT_TENANT
    _view = False

    # ------------------------------------------------------------ primitives

    def _rows(self, sql: str, params: Sequence[Any] | dict[str, Any] = ()) -> list[dict[str, Any]]:
        raise NotImplementedError

    def _exec(self, sql: str, params: Sequence[Any] | dict[str, Any] = ()) -> int:
        raise NotImplementedError

    def _exec_many(self, sql: str, seq: Sequence[Sequence[Any] | dict[str, Any]]) -> None:
        raise NotImplementedError

    def _tx(self) -> AbstractContextManager[None]:
        raise NotImplementedError

    def session_lock(self, session_id: str) -> AbstractContextManager[None]:
        """Exclusive lock on one session across threads, processes and (Postgres) hosts."""
        raise NotImplementedError

    def _close(self) -> None:
        raise NotImplementedError

    def _has_table(self, table: str) -> bool:
        raise NotImplementedError

    def _reset_serial(self, table: str) -> None:
        """After copying rows with explicit ids (migration): move the id sequence past them."""

    def close(self) -> None:
        if not self._view:  # a scoped view shares its parent's connection
            self._close()

    def _one(self, sql: str, params: Sequence[Any] | dict[str, Any] = ()) -> dict[str, Any] | None:
        rows = self._rows(sql, params)
        return rows[0] if rows else None

    def _scalar(self, sql: str, params: Sequence[Any] | dict[str, Any] = ()) -> Any:
        row = self._one(sql, params)
        return next(iter(row.values())) if row else None

    def _schema_sql(self) -> str:
        raise NotImplementedError

    def _schema_version(self) -> int:
        raise NotImplementedError

    def _apply_schema(self) -> None:
        current = self._schema_version()
        if current >= SCHEMA_VERSION:
            return
        with self._tx():
            rebuild: list[str] = []
            if current:
                for version in sorted(MIGRATIONS):
                    if current < version:
                        for stmt in MIGRATIONS[version]:
                            self._exec(stmt)
                if current < 4:  # very old databases may lack some tables: CREATE makes them
                    rebuild = [t for t in V3_COLUMNS if self._has_table(t)]
                    for t in rebuild:
                        self._exec(f"ALTER TABLE {t} RENAME TO {t}_v3")
            for stmt in self._schema_sql().split(";"):
                if stmt.strip():
                    self._exec(stmt)
            self._exec(
                "INSERT INTO tenants(tenant_id, name, created_at) VALUES (?, 'Default', ?) "
                "ON CONFLICT(tenant_id) DO NOTHING",
                (DEFAULT_TENANT, time.time()),
            )
            for t in rebuild:  # existing data becomes the 'default' tenant
                cols = ", ".join(V3_COLUMNS[t])
                # The tenant is a constant literal: an untyped parameter in a SELECT list can't be typed by Postgres.
                self._exec(f"INSERT INTO {t}(tenant_id, {cols}) SELECT '{DEFAULT_TENANT}', {cols} FROM {t}_v3")
            for t in reversed(rebuild):
                self._exec(f"DROP TABLE {t}_v3")
            for t in SERIAL_TABLES if rebuild else ():
                self._reset_serial(t)
            if current and current < 5:
                self._import_meta_policies()
            self._exec(
                "INSERT INTO meta(key, value) VALUES ('schema_version', ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (str(SCHEMA_VERSION),),
            )

    def _import_meta_policies(self) -> None:
        """v5: dashboard policies kept in `meta` (one per tenant) become version 1 of their history."""
        rows = self._rows("SELECT key, value FROM meta WHERE key = 'policy.yaml' OR key LIKE 'tenant:%:policy.yaml'")
        for r in rows:
            tenant = DEFAULT_TENANT if r["key"] == "policy.yaml" else r["key"].split(":")[1]
            if self.get_tenant(tenant) is not None:
                self._exec(
                    "INSERT INTO policy_versions(tenant_id, version, yaml, created_at, author, comment, kind) "
                    "VALUES (?, 1, ?, ?, 'upgrade', 'imported from the pre-versioning policy', 'import')",
                    (tenant, r["value"], time.time()),
                )
        self._exec("DELETE FROM meta WHERE key IN ('policy.yaml', 'policy.version') "
                   "OR key LIKE 'tenant:%:policy.yaml' OR key LIKE 'tenant:%:policy.version'")

    # ------------------------------------------------------------ tenants

    def scoped(self, tenant_id: str, *, owning: bool = False) -> SQLStore:
        """A view of this store limited to *tenant_id*, on the same connection.

        Closing a view is a no-op, unless ``owning=True``: then the caller hands over
        the parent and closing the view closes the connection.
        """
        check_tenant_id(tenant_id)
        view = copy.copy(self)
        view.tenant_id = tenant_id
        view._view = not owning
        return view

    def _lock_key(self, session_id: str) -> str:
        # 'default' keeps the pre-tenant key, so old and new processes lock alike during an upgrade.
        return session_id if self.tenant_id == DEFAULT_TENANT else f"{self.tenant_id}\x1f{session_id}"

    def create_tenant(self, tenant_id: str, name: str | None = None) -> bool:
        check_tenant_id(tenant_id)
        return bool(self._exec(
            "INSERT INTO tenants(tenant_id, name, created_at) VALUES (?, ?, ?) ON CONFLICT(tenant_id) DO NOTHING",
            (tenant_id, (name or tenant_id).strip() or tenant_id, time.time()),
        ))

    def get_tenant(self, tenant_id: str) -> dict[str, Any] | None:
        return self._one("SELECT * FROM tenants WHERE tenant_id = ?", (tenant_id,))

    def list_tenants(self) -> list[dict[str, Any]]:
        return self._rows(
            """
            SELECT t.tenant_id, t.name, t.created_at, t.disabled,
                   (SELECT COUNT(*) FROM sessions s WHERE s.tenant_id = t.tenant_id) AS sessions,
                   (SELECT COUNT(*) FROM api_keys k WHERE k.tenant_id = t.tenant_id AND k.revoked = 0) AS api_keys
            FROM tenants t ORDER BY t.created_at
            """
        )

    def set_tenant_disabled(self, tenant_id: str, disabled: bool) -> int:
        if tenant_id == DEFAULT_TENANT and disabled:
            raise TenantError("the default tenant cannot be disabled")
        return self._exec("UPDATE tenants SET disabled = ? WHERE tenant_id = ?", (int(disabled), tenant_id))

    def require_tenant(self) -> None:
        """Raise TenantError unless this store's tenant exists and is enabled."""
        row = self.get_tenant(self.tenant_id)
        if row is None:
            raise TenantError(f"tenant '{self.tenant_id}' does not exist (create it: piisafe tenants create)")
        if row["disabled"]:
            raise TenantError(f"tenant '{self.tenant_id}' is disabled")

    # ------------------------------------------------------------ policy versions

    integrity_errors: tuple[type[Exception], ...] = ()  # the dialect's duplicate-key error(s)

    def policy_version(self) -> int:
        """Number of this tenant's current policy version (0 = none saved)."""
        return int(self._scalar("SELECT MAX(version) AS v FROM policy_versions WHERE tenant_id = ?",
                                (self.tenant_id,)) or 0)

    def current_policy(self) -> dict[str, Any] | None:
        return self._one("SELECT * FROM policy_versions WHERE tenant_id = ? ORDER BY version DESC LIMIT 1",
                         (self.tenant_id,))

    def get_policy_version(self, version: int) -> dict[str, Any] | None:
        return self._one("SELECT * FROM policy_versions WHERE tenant_id = ? AND version = ?",
                         (self.tenant_id, version))

    def policy_history(self, limit: int = 100) -> list[dict[str, Any]]:
        return self._rows(
            "SELECT version, created_at, author, comment, kind, source_version, LENGTH(yaml) AS size "
            "FROM policy_versions WHERE tenant_id = ? ORDER BY version DESC LIMIT ?",
            (self.tenant_id, limit),
        )

    def save_policy(
        self, yaml_text: str, *, author: str | None, comment: str | None = None, base_version: int | None = None,
        kind: str = "save", source_version: int | None = None,
    ) -> int:
        """Append a new version and return its number. Never overwrites history.

        base_version: the version the caller edited. If another save happened since,
        PolicyConflictError is raised instead of silently overwriting that change.
        """
        try:
            with self._tx():
                current = self.policy_version()
                if base_version is not None and base_version != current:
                    raise PolicyConflictError(current, base_version)
                self._exec(
                    "INSERT INTO policy_versions(tenant_id, version, yaml, created_at, author, comment, kind, "
                    "source_version) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (self.tenant_id, current + 1, yaml_text, time.time(), author, comment, kind, source_version),
                )
        except self.integrity_errors as exc:  # two saves raced for the same number
            raise PolicyConflictError(self.policy_version(), base_version) from exc
        return current + 1

    # ------------------------------------------------------------ meta (global)

    def get_meta(self, key: str) -> str | None:
        return self._scalar("SELECT value FROM meta WHERE key = ?", (key,))

    def set_meta_if_absent(self, key: str, value: str) -> bool:
        return bool(self._exec("INSERT INTO meta(key, value) VALUES (?, ?) ON CONFLICT(key) DO NOTHING", (key, value)))

    def set_meta(self, key: str, value: str) -> None:
        self._exec("INSERT INTO meta(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                   (key, value))

    # ------------------------------------------------------------ sessions

    def get_session(self, session_id: str) -> dict[str, Any] | None:
        return self._one("SELECT * FROM sessions WHERE tenant_id = ? AND session_id = ?", (self.tenant_id, session_id))

    def create_session(self, session_id: str, key_check: str) -> None:
        now = time.time()
        self._exec(
            "INSERT INTO sessions(tenant_id, session_id, key_check, turn, version, created_at, updated_at) "
            "VALUES (?, ?, ?, 0, 0, ?, ?) ON CONFLICT(tenant_id, session_id) DO NOTHING",
            (self.tenant_id, session_id, key_check, now, now),
        )

    def session_version(self, session_id: str) -> int:
        return int(self._scalar("SELECT version FROM sessions WHERE tenant_id = ? AND session_id = ?",
                                (self.tenant_id, session_id)) or 0)

    def set_session_turn(self, session_id: str, turn: int) -> None:
        self._exec(
            "UPDATE sessions SET turn = ?, updated_at = ? WHERE tenant_id = ? AND session_id = ?",
            (turn, time.time(), self.tenant_id, session_id),
        )

    def list_sessions(self) -> list[dict[str, Any]]:
        return self._rows(
            """
            SELECT s.session_id, s.turn, s.created_at, s.updated_at,
                   (SELECT COUNT(*) FROM entities e WHERE e.tenant_id = s.tenant_id
                     AND e.session_id = s.session_id AND e.merged_into IS NULL) AS entities,
                   (SELECT COUNT(*) FROM audit a WHERE a.tenant_id = s.tenant_id
                     AND a.session_id = s.session_id) AS audit_rows,
                   (SELECT COUNT(*) FROM audit a WHERE a.tenant_id = s.tenant_id
                     AND a.session_id = s.session_id AND a.decision = 'DEFERRED') AS deferred
            FROM sessions s WHERE s.tenant_id = ? ORDER BY s.updated_at DESC
            """,
            (self.tenant_id,),
        )

    def delete_session(self, session_id: str) -> int:
        t = self.tenant_id
        with self._tx():
            n = self._exec("DELETE FROM sessions WHERE tenant_id = ? AND session_id = ?", (t, session_id))
            for table in ("audit", "reviews", "runs"):
                self._exec(f"DELETE FROM {table} WHERE tenant_id = ? AND session_id = ?", (t, session_id))
        return n

    def entity_summary(self, session_id: str) -> list[dict[str, Any]]:
        return self._rows(
            "SELECT alias, entity_type, mentions, merged_into FROM entities "
            "WHERE tenant_id = ? AND session_id = ? ORDER BY entity_type, alias",
            (self.tenant_id, session_id),
        )

    # ------------------------------------------------------------ registry

    def load_entities(self, session_id: str) -> list[dict[str, Any]]:
        rows = self._rows(
            "SELECT alias, entity_type, fingerprint, payload, mentions, merged_into "
            "FROM entities WHERE tenant_id = ? AND session_id = ?",
            (self.tenant_id, session_id),
        )
        for r in rows:
            r["payload"] = bytes(r["payload"])
        return rows

    def load_fingerprints(self, session_id: str) -> list[tuple[str, str, str]]:
        rows = self._rows(
            "SELECT entity_type, fingerprint, alias FROM fingerprints WHERE tenant_id = ? AND session_id = ?",
            (self.tenant_id, session_id),
        )
        return [(r["entity_type"], r["fingerprint"], r["alias"]) for r in rows]

    def load_counters(self, session_id: str) -> dict[str, int]:
        rows = self._rows("SELECT prefix, value FROM counters WHERE tenant_id = ? AND session_id = ?",
                          (self.tenant_id, session_id))
        return {r["prefix"]: r["value"] for r in rows}

    def save_registry(
        self,
        session_id: str,
        entities: Iterable[dict[str, Any]],
        fingerprints: Iterable[tuple[str, str, str]],
        counters: dict[str, int],
        turn: int,
        version: int | None = None,
    ) -> None:
        now = time.time()
        t = self.tenant_id
        ents = [{**e, "tenant_id": t, "session_id": session_id, "updated_at": now} for e in entities]
        fps = [(t, session_id, et, f, a) for et, f, a in fingerprints]
        with self._tx():
            if ents:
                self._exec_many(
                    """
                    INSERT INTO entities(tenant_id, session_id, alias, entity_type, fingerprint, payload,
                                         mentions, merged_into, updated_at)
                    VALUES (:tenant_id, :session_id, :alias, :entity_type, :fingerprint, :payload,
                            :mentions, :merged_into, :updated_at)
                    ON CONFLICT(tenant_id, session_id, alias) DO UPDATE SET
                        payload = excluded.payload, mentions = excluded.mentions,
                        merged_into = excluded.merged_into, updated_at = excluded.updated_at
                    """,
                    ents,
                )
            if fps:
                self._exec_many(
                    "INSERT INTO fingerprints(tenant_id, session_id, entity_type, fingerprint, alias) "
                    "VALUES (?, ?, ?, ?, ?) ON CONFLICT(tenant_id, session_id, entity_type, fingerprint) "
                    "DO UPDATE SET alias = excluded.alias",
                    fps,
                )
            if counters:
                self._exec_many(
                    "INSERT INTO counters(tenant_id, session_id, prefix, value) VALUES (?, ?, ?, ?) "
                    "ON CONFLICT(tenant_id, session_id, prefix) DO UPDATE SET value = excluded.value",
                    [(t, session_id, p, v) for p, v in counters.items()],
                )
            if version is None:
                self._exec("UPDATE sessions SET turn = ?, updated_at = ? WHERE tenant_id = ? AND session_id = ?",
                           (turn, now, t, session_id))
            else:
                self._exec("UPDATE sessions SET turn = ?, version = ?, updated_at = ? "
                           "WHERE tenant_id = ? AND session_id = ?",
                           (turn, version, now, t, session_id))

    # ------------------------------------------------------------ audit + events

    def insert_audit(self, rows: Sequence[dict[str, Any]]) -> None:
        if not rows:
            return
        cols = ("tenant_id", *AUDIT_COLS)
        with self._tx():
            self._exec_many(
                f"INSERT INTO audit({', '.join(cols)}) VALUES ({', '.join(':' + c for c in cols)})",
                [{**{c: r.get(c) for c in AUDIT_COLS}, "tenant_id": self.tenant_id} for r in rows],
            )

    def query_audit(
        self,
        session_id: str | None = None,
        decision: str | None = None,
        entity_type: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        where, args = ["tenant_id = ?"], [self.tenant_id]
        for col, val in (("session_id", session_id), ("decision", decision), ("entity_type", entity_type)):
            if val is not None:
                where.append(f"{col} = ?")
                args.append(val)
        sql = "SELECT * FROM audit WHERE " + " AND ".join(where)
        return self._rows(sql + " ORDER BY id DESC LIMIT ? OFFSET ?", [*args, limit, offset])

    def log_event(self, session_id: str, kind: str, detail: dict[str, Any]) -> None:
        self._exec(
            "INSERT INTO events(tenant_id, ts, session_id, kind, detail) VALUES (?, ?, ?, ?, ?)",
            (self.tenant_id, time.time(), session_id, kind, json.dumps(detail, sort_keys=True)),
        )

    def query_events(self, session_id: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        if session_id is None:
            rows = self._rows("SELECT * FROM events WHERE tenant_id = ? ORDER BY id DESC LIMIT ?",
                              (self.tenant_id, limit))
        else:
            rows = self._rows("SELECT * FROM events WHERE tenant_id = ? AND session_id = ? ORDER BY id DESC LIMIT ?",
                              (self.tenant_id, session_id, limit))
        return [{**r, "detail": json.loads(r["detail"])} for r in rows]

    # ------------------------------------------------------------ runs + usage

    def insert_run(self, run: dict[str, Any]) -> None:
        row = {c: run.get(c) for c in RUN_COLS}
        if isinstance(row["report"], dict):
            row["report"] = json.dumps(row["report"])
        row["tenant_id"] = self.tenant_id
        cols = ("tenant_id", *RUN_COLS)
        self._exec(f"INSERT INTO runs({', '.join(cols)}) VALUES ({', '.join(':' + c for c in cols)})", row)

    @staticmethod
    def _run(row: dict[str, Any]) -> dict[str, Any]:
        row["report"] = json.loads(row["report"]) if row.get("report") else None
        return row

    def query_runs(self, limit: int = 50, session_id: str | None = None) -> list[dict[str, Any]]:
        if session_id:
            rows = self._rows("SELECT * FROM runs WHERE tenant_id = ? AND session_id = ? ORDER BY ts DESC LIMIT ?",
                              (self.tenant_id, session_id, limit))
        else:
            rows = self._rows("SELECT * FROM runs WHERE tenant_id = ? ORDER BY ts DESC LIMIT ?",
                              (self.tenant_id, limit))
        return [self._run(r) for r in rows]

    def get_run(self, run_id: str) -> dict[str, Any] | None:
        row = self._one("SELECT * FROM runs WHERE tenant_id = ? AND id = ?", (self.tenant_id, run_id))
        return self._run(row) if row else None

    def add_usage(self, origin: str, records: int, findings: int, requests: int = 1) -> None:
        self._exec(
            "INSERT INTO usage_daily(tenant_id, day, origin, requests, records, findings) VALUES (?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(tenant_id, day, origin) DO UPDATE SET requests = usage_daily.requests + excluded.requests, "
            "records = usage_daily.records + excluded.records, findings = usage_daily.findings + excluded.findings",
            (self.tenant_id, time.strftime("%Y-%m-%d"), origin, requests, records, findings),
        )

    # ------------------------------------------------------------ dashboard

    def stats(self, days: int = 30) -> dict[str, Any]:
        t = self.tenant_id
        since = time.time() - days * 86400
        since_day = time.strftime("%Y-%m-%d", time.localtime(since))

        def grouped(col: str, extra: str = "") -> list[dict[str, Any]]:
            return self._rows(
                f"SELECT {col} AS k, COUNT(*) AS n FROM audit WHERE tenant_id = ? AND ts >= ? {extra} "
                f"GROUP BY {col} ORDER BY n DESC",
                (t, since),
            )

        by_type = grouped("entity_type")
        by_day = self._rows(
            f"SELECT {self.day_expr} AS d, COUNT(*) AS n FROM audit WHERE tenant_id = ? AND ts >= ? "
            "GROUP BY d ORDER BY d",
            (t, since),
        )
        usage = self._rows(
            "SELECT day, SUM(requests) AS requests, SUM(records) AS records FROM usage_daily "
            "WHERE tenant_id = ? AND day >= ? GROUP BY day ORDER BY day",
            (t, since_day),
        )
        by_origin = self._rows(
            "SELECT origin, SUM(requests) AS requests, SUM(records) AS records FROM usage_daily "
            "WHERE tenant_id = ? AND day >= ? GROUP BY origin ORDER BY records DESC",
            (t, since_day),
        )
        risk = self._one(
            "SELECT MAX(max_risk) AS mx, AVG(max_risk) AS mean FROM runs "
            "WHERE tenant_id = ? AND ts >= ? AND status = 'ok'",
            (t, since),
        ) or {}
        return {
            "days": days,
            "findings": sum(r["n"] for r in by_type),
            "records": sum(int(r["records"] or 0) for r in usage),
            "requests": sum(int(r["requests"] or 0) for r in usage),
            "sessions": int(self._scalar("SELECT COUNT(*) AS n FROM sessions WHERE tenant_id = ?", (t,)) or 0),
            "entities": int(self._scalar(
                "SELECT COUNT(*) AS n FROM entities WHERE tenant_id = ? AND merged_into IS NULL", (t,)) or 0),
            "blocked_runs": int(self._scalar(
                "SELECT COUNT(*) AS n FROM runs WHERE tenant_id = ? AND ts >= ? AND status = 'blocked'",
                (t, since)) or 0),
            "max_risk": round(float(risk.get("mx") or 0), 1),
            "mean_run_risk": round(float(risk.get("mean") or 0), 1),
            "by_type": [{"key": r["k"], "count": r["n"]} for r in by_type],
            "by_action": [{"key": r["k"], "count": r["n"]} for r in grouped("action")],
            "by_decision": [{"key": r["k"], "count": r["n"]} for r in grouped("decision", "AND decision IS NOT NULL")],
            "by_tier": [{"key": f"tier{r['k']}", "count": r["n"]} for r in grouped("tier")],
            "by_origin": [{"key": r["origin"], "requests": int(r["requests"] or 0), "records": int(r["records"] or 0)}
                          for r in by_origin],
            "by_day": [{"day": r["d"], "findings": r["n"]} for r in by_day],
            "records_by_day": [{"day": r["day"], "records": int(r["records"] or 0)} for r in usage],
        }

    def risk_analytics(self, days: int = 30) -> dict[str, Any]:
        """Exposure trends for the risk page: per day, per source, per hook, blocked runs."""
        t = self.tenant_id
        since = time.time() - days * 86400
        per_day = self._rows(
            f"SELECT {self.day_expr} AS d, MAX(max_risk) AS peak, AVG(max_risk) AS mean, COUNT(*) AS runs "
            "FROM runs WHERE tenant_id = ? AND ts >= ? AND status = 'ok' GROUP BY d ORDER BY d",
            (t, since),
        )
        sources = self._rows(
            "SELECT source, origin, COUNT(*) AS runs, SUM(records) AS records, SUM(findings) AS findings, "
            "MAX(max_risk) AS peak, AVG(max_risk) AS mean, MAX(ts) AS last_ts "
            "FROM runs WHERE tenant_id = ? AND ts >= ? AND status = 'ok' GROUP BY source, origin "
            "ORDER BY peak DESC, findings DESC LIMIT 20",
            (t, since),
        )
        hooks = self._rows(
            "SELECT hook_type AS k, COUNT(*) AS n FROM audit WHERE tenant_id = ? AND ts >= ? "
            "GROUP BY hook_type ORDER BY n DESC",
            (t, since),
        )
        blocked = self._rows(
            "SELECT id, ts, session_id, source, origin, hook_type, report FROM runs "
            "WHERE tenant_id = ? AND ts >= ? AND status = 'blocked' ORDER BY ts DESC LIMIT 20",
            (t, since),
        )
        residual = self._scalar(
            "SELECT COUNT(*) AS n FROM audit WHERE tenant_id = ? AND ts >= ? AND action = 'allow'", (t, since)
        )
        return {
            "days": days,
            "per_day": [
                {"day": r["d"], "peak": round(float(r["peak"] or 0), 1), "mean": round(float(r["mean"] or 0), 1),
                 "runs": r["runs"]}
                for r in per_day
            ],
            "sources": [{**r, "peak": round(float(r["peak"] or 0), 1), "mean": round(float(r["mean"] or 0), 1),
                         "records": int(r["records"] or 0), "findings": int(r["findings"] or 0)} for r in sources],
            "by_hook": [{"key": r["k"], "count": r["n"]} for r in hooks],
            "blocked": [self._run(r) for r in blocked],
            "allowed_in_clear": int(residual or 0),
        }

    # ------------------------------------------------------------ reviews

    def pending_reviews(self, limit: int = 200) -> list[dict[str, Any]]:
        return self._rows(
            """
            SELECT a.session_id, a.alias, a.candidate_alias AS candidate, MIN(a.entity_type) AS entity_type,
                   MAX(a.resolution_score) AS score, COUNT(*) AS occurrences, MAX(a.ts) AS last_seen,
                   MIN(a.source) AS source, MIN(a.line) AS line
            FROM audit a
            JOIN entities e ON e.tenant_id = a.tenant_id AND e.session_id = a.session_id AND e.alias = a.alias
            LEFT JOIN reviews r ON r.tenant_id = a.tenant_id AND r.session_id = a.session_id
                               AND r.alias = a.alias AND r.candidate = a.candidate_alias
            WHERE a.tenant_id = ? AND a.decision = 'DEFERRED' AND a.candidate_alias IS NOT NULL
              AND r.decision IS NULL AND e.merged_into IS NULL
            GROUP BY a.session_id, a.alias, a.candidate_alias
            ORDER BY last_seen DESC LIMIT ?
            """,
            (self.tenant_id, limit),
        )

    def record_review(self, session_id: str, alias: str, candidate: str, decision: str, actor: str | None) -> None:
        self._exec(
            "INSERT INTO reviews(tenant_id, session_id, alias, candidate, decision, actor, ts) "
            "VALUES (?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(tenant_id, session_id, alias, candidate) DO UPDATE SET decision = excluded.decision, "
            "actor = excluded.actor, ts = excluded.ts",
            (self.tenant_id, session_id, alias, candidate, decision, actor, time.time()),
        )

    # ------------------------------------------------------------ api keys

    def create_api_key(self, key_id: str, name: str, role: str, key_hash: str, prefix: str) -> None:
        self._exec(
            "INSERT INTO api_keys(id, tenant_id, name, role, key_hash, prefix, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (key_id, self.tenant_id, name, role, key_hash, prefix, time.time()),
        )

    def find_api_key(self, key_hash: str) -> dict[str, Any] | None:
        """Global lookup (a key decides its tenant). Includes whether that tenant is disabled."""
        row = self._one(
            "SELECT k.*, t.disabled AS tenant_disabled FROM api_keys k JOIN tenants t ON t.tenant_id = k.tenant_id "
            "WHERE k.key_hash = ? AND k.revoked = 0",
            (key_hash,),
        )
        if row is None:
            return None
        now = time.time()
        if not row["last_used"] or now - row["last_used"] > 60:  # avoid a write on every request
            self._exec("UPDATE api_keys SET last_used = ? WHERE id = ?", (now, row["id"]))
        return row

    def list_api_keys(self) -> list[dict[str, Any]]:
        return self._rows(
            "SELECT id, name, role, prefix, created_at, last_used, revoked FROM api_keys "
            "WHERE tenant_id = ? ORDER BY created_at",
            (self.tenant_id,),
        )

    def revoke_api_key(self, key_id: str) -> int:
        return self._exec("UPDATE api_keys SET revoked = 1 WHERE tenant_id = ? AND id = ? AND revoked = 0",
                          (self.tenant_id, key_id))

    def count_admin_keys(self) -> int:
        return int(self._scalar(
            "SELECT COUNT(*) AS n FROM api_keys WHERE tenant_id = ? AND role = 'admin' AND revoked = 0",
            (self.tenant_id,)) or 0)

    # ------------------------------------------------------------ context manager

    def __enter__(self) -> SQLStore:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()
