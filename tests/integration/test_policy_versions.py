"""Versioned policies: append-only history per tenant, conflict detection, rollback,
upgrade from the pre-versioning meta keys, REST API and CLI."""

from __future__ import annotations

import sqlite3

import pytest

from piisafe import PolicyConflictError
from piisafe.cli import main
from piisafe.policy import Policy
from piisafe.storage import open_store

REDACT_ALL = "version: '1.0'\ndefault_action: redact\n"
MASK_ALL = "version: '1.0'\ndefault_action: mask\n"


@pytest.fixture
def state(tmp_path, monkeypatch):
    for var in ("PIISAFE_MASTER_KEY", "PIISAFE_DATABASE_URL", "PIISAFE_TENANT"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("PIISAFE_HOME", str(tmp_path / "state"))
    monkeypatch.chdir(tmp_path)  # no ./piisafe.yaml shadowing the stored policy
    s = tmp_path / "state"
    store = open_store(None, s)
    store.create_tenant("acme")
    store.close()
    return s


# ================================================================ store


def test_versions_are_append_only_and_per_tenant(state):
    root = open_store(None, state)
    acme = root.scoped("acme")
    assert root.policy_version() == 0 and root.current_policy() is None
    assert root.save_policy(REDACT_ALL, author="ann") == 1
    assert root.save_policy(MASK_ALL, author="bob", comment="mask instead", base_version=1) == 2
    assert root.current_policy()["yaml"] == MASK_ALL
    assert [v["version"] for v in root.policy_history()] == [2, 1]
    assert root.get_policy_version(1)["author"] == "ann"
    assert acme.policy_version() == 0 and acme.policy_history() == []  # other tenant untouched
    assert acme.save_policy(REDACT_ALL, author="x") == 1
    assert Policy.from_store(acme).source == "<database v1>"
    root.close()


def test_stale_save_is_refused(state):
    root = open_store(None, state)
    root.save_policy(REDACT_ALL, author="ann")
    root.save_policy(MASK_ALL, author="bob", base_version=1)
    with pytest.raises(PolicyConflictError) as e:
        root.save_policy(REDACT_ALL, author="ann", base_version=1)  # ann edited v1, bob saved v2 since
    assert e.value.current_version == 2
    assert root.policy_version() == 2  # nothing written
    root.close()


def test_upgrade_imports_meta_policies_as_version_1(state):
    root = open_store(None, state)
    root.set_meta("policy.yaml", REDACT_ALL)
    root.set_meta("policy.version", "123")
    root.set_meta("tenant:acme:policy.yaml", MASK_ALL)
    root.set_meta("tenant:acme:policy.version", "456")
    root.set_meta("tenant:gone:policy.yaml", MASK_ALL)  # tenant no longer exists: skipped
    root.close()
    c = sqlite3.connect(state / "piisafe.db")  # pretend this database is still v4
    c.execute("DROP TABLE policy_versions")
    c.execute("UPDATE meta SET value = '4' WHERE key = 'schema_version'")
    c.commit()
    c.close()

    root = open_store(None, state)
    assert root.get_meta("schema_version") == "5"
    assert root.current_policy()["yaml"] == REDACT_ALL and root.current_policy()["kind"] == "import"
    assert root.scoped("acme").current_policy()["yaml"] == MASK_ALL
    assert root.get_meta("policy.yaml") is None and root.get_meta("tenant:acme:policy.version") is None
    root.close()


# ================================================================ REST API


@pytest.fixture
def api(state):
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    from piisafe.server import create_app
    from piisafe.server.auth import create_api_key

    root = open_store(None, state)
    keys = {}
    for tenant, store in (("default", root), ("acme", root.scoped("acme"))):
        for role in ("admin", "analyst"):
            _, k = create_api_key(store, f"{tenant}-{role}", role)
            keys[f"{tenant}-{role}"] = {"Authorization": f"Bearer {k}"}
    root.close()
    with TestClient(create_app(state)) as client:
        yield client, keys


def _redacts(c, headers) -> bool:
    r = c.post("/api/sanitize", json={"text": "bob@corp.com", "hook": "custom"}, headers=headers)
    return r.json()["sanitised_text"] == "[EMAIL_ADDRESS]"


def test_api_save_history_and_rollback(api):
    c, k = api
    A = k["default-admin"]
    p = c.get("/api/policy", headers=A).json()
    assert p["versioned"] is True and p["version"] == 0

    r = c.put("/api/policy", json={"yaml": REDACT_ALL, "comment": "lock down", "base_version": 0}, headers=A)
    assert r.status_code == 200 and r.json()["version"] == 1
    assert _redacts(c, A)
    r = c.put("/api/policy", json={"yaml": MASK_ALL, "base_version": 1}, headers=A)
    assert r.json()["version"] == 2 and not _redacts(c, A)

    # a stale editor gets 409 and the current version, not a silent overwrite
    r = c.put("/api/policy", json={"yaml": REDACT_ALL, "base_version": 1}, headers=A)
    assert r.status_code == 409 and r.json()["current_version"] == 2

    hist = c.get("/api/policy/history", headers=k["default-analyst"]).json()
    assert hist["current"] == 2
    assert [(v["version"], v["author"], v["comment"]) for v in hist["versions"]] == \
        [(2, "default-admin", None), (1, "default-admin", "lock down")]
    assert c.get("/api/policy/versions/1", headers=A).json()["yaml"] == REDACT_ALL
    assert c.get("/api/policy/versions/9", headers=A).status_code == 404

    # rollback = a new version with the old text
    assert c.post("/api/policy/rollback", json={"version": 1}, headers=k["default-analyst"]).status_code == 403
    r = c.post("/api/policy/rollback", json={"version": 1, "base_version": 2}, headers=A)
    assert r.status_code == 200 and r.json()["version"] == 3
    assert _redacts(c, A)
    top = c.get("/api/policy/history", headers=A).json()["versions"][0]
    assert (top["kind"], top["source_version"], top["comment"]) == ("rollback", 1, "rollback to v1")
    assert c.post("/api/policy/rollback", json={"version": 42}, headers=A).status_code == 404
    kinds = [e["detail"].get("version") for e in c.get("/api/events", headers=A).json()
             if e["kind"] == "policy_update"]
    assert kinds == [3, 2, 1]


def test_api_history_is_per_tenant(api):
    c, k = api
    c.put("/api/policy", json={"yaml": REDACT_ALL}, headers=k["default-admin"])
    assert c.get("/api/policy/history", headers=k["acme-admin"]).json()["versions"] == []
    assert c.get("/api/policy/versions/1", headers=k["acme-admin"]).status_code == 404
    assert c.post("/api/policy/rollback", json={"version": 1}, headers=k["acme-admin"]).status_code == 404
    assert not _redacts(c, k["acme-admin"])


def test_api_file_managed_policy_is_not_versioned(state, tmp_path):
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    from piisafe.server import create_app, ensure_admin_key

    f = tmp_path / "policy.yaml"
    f.write_text(MASK_ALL)
    with TestClient(create_app(state, policy_path=f)) as c:
        A = {"Authorization": f"Bearer {ensure_admin_key(state)}"}
        assert c.get("/api/policy", headers=A).json()["versioned"] is False
        assert c.get("/api/policy/history", headers=A).json()["versions"] == []
        assert c.put("/api/policy", json={"yaml": REDACT_ALL}, headers=A).json()["version"] is None
        assert f.read_text() == REDACT_ALL  # written back to the file, as before
        assert c.post("/api/policy/rollback", json={"version": 1}, headers=A).status_code == 422


def test_legacy_policy_file_is_imported_once(state):
    pytest.importorskip("fastapi")
    from piisafe.server import create_app

    (state / "policy.yaml").write_text(REDACT_ALL)
    create_app(state)
    create_app(state)
    root = open_store(None, state)
    assert [(v["version"], v["kind"]) for v in root.policy_history()] == [(1, "import")]
    root.close()


# ================================================================ CLI


def test_cli_push_history_get_rollback(state, tmp_path, capsys):
    f = tmp_path / "p.yaml"
    f.write_text(REDACT_ALL)
    assert main(["policy", "push", str(f), "-m", "first", "--tenant", "acme"]) == 0
    f.write_text(MASK_ALL)
    assert main(["policy", "push", str(f), "--tenant", "acme"]) == 0
    assert main(["policy", "push", str(f), "--tenant", "acme", "--base-version", "1"]) == 1  # stale
    bad = tmp_path / "bad.yaml"
    bad.write_text("default_action: explode\n")
    assert main(["policy", "push", str(bad), "--tenant", "acme"]) == 1  # invalid: not stored
    capsys.readouterr()
    assert main(["policy", "get", "v1", "--tenant", "acme"]) == 0
    assert capsys.readouterr().out == REDACT_ALL
    assert main(["policy", "rollback", "1", "--tenant", "acme"]) == 0
    assert main(["policy", "history", "--tenant", "acme"]) == 0
    hist = capsys.readouterr().out
    assert "v3" in hist and "rollback of v1" in hist and "first" in hist
    assert main(["policy", "get", "7", "--tenant", "acme"]) == 1
    assert main(["policy", "rollback", "x", "--tenant", "acme"]) == 2
    # the CLI applies the tenant's stored policy
    src = tmp_path / "in.log"
    src.write_text("bob@corp.com\n")
    out = tmp_path / "out.log"
    assert main(["sanitize", str(src), "-o", str(out), "-q", "--tenant", "acme", "--hook", "custom"]) == 0
    assert out.read_text() == "[EMAIL_ADDRESS]\n"
    root = open_store(None, state)
    assert root.policy_version() == 0  # default tenant untouched
    root.close()
