"""Multi-tenancy: isolation in storage, keys, the guard, the REST API and the CLI,
plus the upgrade of a real pre-tenant (v3) database."""

from __future__ import annotations

import base64
import hashlib
import hmac
import shutil
import sqlite3
from pathlib import Path

import pytest

from piisafe import KeyMismatchError, PIISafeGuard, TenantError
from piisafe.cli import main
from piisafe.storage import open_store

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
# Test-only master key of tests/fixtures/piisafe_v3.db. It protects synthetic data only.
FIXTURE_MASTER_KEY = "oLsGst63V7SNh43u8IKOEI2jpQ59RbJNggB9hcKwT50="
EMAIL = "raj.mehta@corp.com"


@pytest.fixture
def state(tmp_path, monkeypatch):
    monkeypatch.delenv("PIISAFE_MASTER_KEY", raising=False)
    monkeypatch.delenv("PIISAFE_DATABASE_URL", raising=False)
    monkeypatch.delenv("PIISAFE_TENANT", raising=False)
    monkeypatch.setenv("PIISAFE_HOME", str(tmp_path / "state"))
    s = tmp_path / "state"
    store = open_store(None, s)
    store.create_tenant("acme", "Acme Corp")
    store.create_tenant("globex")
    store.close()
    return s


def guard(state: Path, tenant: str, session: str = "INC-001") -> PIISafeGuard:
    return PIISafeGuard(session_id=session, state_dir=state, tenant=tenant, ner="off")


# ================================================================ upgrade from v3


def test_v3_database_upgrades_into_default_tenant(tmp_path, monkeypatch):
    monkeypatch.delenv("PIISAFE_MASTER_KEY", raising=False)
    monkeypatch.delenv("PIISAFE_TENANT", raising=False)
    st = tmp_path / "state"
    st.mkdir()
    shutil.copy(FIXTURES / "piisafe_v3.db", st / "piisafe.db")
    (st / "master.key").write_text(FIXTURE_MASTER_KEY + "\n")

    g = PIISafeGuard(session_id="INC-001", state_dir=st, ner="off")
    # sessions written before tenants still decrypt, and keep their aliases
    assert g.restore("MAIL_001 from HOST_001") == f"{EMAIL} from 192.168.1.45"
    assert g.on_prompt(f"{EMAIL} again").sanitised_text == "MAIL_001 again"
    assert g.on_prompt("new@corp.com").sanitised_text == "MAIL_003"  # counters survived (MAIL_002 = priya)
    store = g.store
    assert sorted(s["session_id"] for s in store.list_sessions()) == ["INC-001", "INC-002"]
    assert len(store.query_runs()) == 1 and store.stats()["requests"] == 2  # the run + one add_usage
    assert [k["name"] for k in store.list_api_keys()] == ["fixture-admin"]
    g.close()

    c = sqlite3.connect(st / "piisafe.db")
    assert c.execute("SELECT value FROM meta WHERE key = 'schema_version'").fetchone() == ("5",)
    assert c.execute("SELECT DISTINCT tenant_id FROM audit").fetchall() == [("default",)]
    assert c.execute("SELECT name FROM sqlite_master WHERE name LIKE '%_v3'").fetchall() == []
    assert c.execute("PRAGMA foreign_key_check").fetchall() == []
    # new audit rows keep counting after the copied ids
    ids = [r[0] for r in c.execute("SELECT id FROM audit ORDER BY id")]
    assert ids == sorted(set(ids)) and len(ids) > 9
    c.close()


# ================================================================ storage


def test_same_session_id_is_separate_per_tenant(state):
    a, b = guard(state, "acme"), guard(state, "globex")
    assert a.on_prompt(EMAIL).sanitised_text == "MAIL_001"
    assert b.on_prompt("someone@else.org").sanitised_text == "MAIL_001"
    assert b.on_prompt(EMAIL).sanitised_text == "MAIL_002"  # globex never saw acme's registry
    assert a.restore("MAIL_002") == "MAIL_002"  # acme has no MAIL_002
    for g in (a, b):
        g.close()

    root = open_store(None, state)
    acme, globex, default = root.scoped("acme"), root.scoped("globex"), root
    assert [s["session_id"] for s in acme.list_sessions()] == ["INC-001"]
    assert default.list_sessions() == []
    assert len(acme.query_audit()) == 1 and len(globex.query_audit()) == 2
    assert acme.stats()["findings"] == 1 and globex.stats()["findings"] == 2
    assert {e["kind"] for e in acme.query_events()} == {"restore"} and globex.query_events() == []

    globex.delete_session("INC-001")
    assert acme.get_session("INC-001") is not None and globex.get_session("INC-001") is None
    assert len(acme.load_entities("INC-001")) == 1
    root.close()


def test_api_keys_runs_usage_reviews_are_per_tenant(state):
    root = open_store(None, state)
    acme, globex = root.scoped("acme"), root.scoped("globex")
    acme.create_api_key("k1", "a", "admin", "h1", "psk_a")
    acme.add_usage("api", 3, 1)
    acme.insert_run({"id": "r1", "ts": 1.0, "session_id": "S", "source": "x", "origin": "cli",
                     "hook_type": "on_prompt", "status": "ok", "records": 1, "findings": 0,
                     "max_risk": 0.0, "duration_s": 0.1})
    acme.record_review("S", "USER_002", "USER_001", "keep", "me")
    assert globex.list_api_keys() == [] and globex.count_admin_keys() == 0
    assert globex.revoke_api_key("k1") == 0  # cannot revoke another tenant's key
    assert globex.get_run("r1") is None and globex.query_runs() == []
    assert globex.stats()["requests"] == 0 and acme.stats()["requests"] == 1
    assert root.find_api_key("h1")["tenant_id"] == "acme"  # lookup is global: the key decides
    root.close()


def test_scoped_view_does_not_close_the_connection(state):
    root = open_store(None, state)
    view = root.scoped("acme")
    view.close()
    assert root.list_tenants()  # still open
    owned = open_store(None, state).scoped("acme", owning=True)
    owned.close()
    with pytest.raises(sqlite3.ProgrammingError):
        owned.list_sessions()
    root.close()


def test_tenant_registry(state):
    root = open_store(None, state)
    assert [t["tenant_id"] for t in root.list_tenants()] == ["default", "acme", "globex"]
    assert root.create_tenant("acme") is False
    with pytest.raises(TenantError):
        root.create_tenant("Not Valid!")
    with pytest.raises(TenantError):
        root.set_tenant_disabled("default", True)
    assert root.set_tenant_disabled("globex", True) == 1
    root.close()


# ================================================================ keys + guard


def test_tenant_keys_are_independent(state):
    a, d = guard(state, "acme"), guard(state, "default")
    # 'default' derives exactly as before tenants existed
    master = d.keys.master_bytes()
    old = base64.urlsafe_b64encode(hmac.new(master, b"piisafe:session:INC-001", hashlib.sha256).digest()).decode()
    assert d.session_key() == old
    assert a.session_key() != d.session_key()
    a.on_prompt(EMAIL)
    a.close()
    # acme's session cannot be opened with the default tenant's key for the same id
    with pytest.raises(KeyMismatchError):
        PIISafeGuard(session_id="INC-001", state_dir=state, tenant="acme", session_key=d.session_key(), ner="off")
    d.close()


def test_unknown_or_disabled_tenant_is_refused(state, monkeypatch):
    with pytest.raises(TenantError, match="does not exist"):
        guard(state, "initech")
    root = open_store(None, state)
    root.set_tenant_disabled("globex", True)
    root.close()
    with pytest.raises(TenantError, match="disabled"):
        guard(state, "globex")
    monkeypatch.setenv("PIISAFE_TENANT", "acme")
    g = PIISafeGuard(session_id="env", state_dir=state, ner="off")
    assert g.tenant == "acme" and g.store.tenant_id == "acme"
    g.close()


# ================================================================ REST API


@pytest.fixture
def api(state):
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    from piisafe.server import create_app
    from piisafe.server.auth import create_api_key

    app = create_app(state)
    root = open_store(None, state)
    keys = {}
    for tenant in ("acme", "globex"):
        for role in ("admin", "analyst"):
            _, k = create_api_key(root.scoped(tenant), f"{tenant}-{role}", role)
            keys[f"{tenant}-{role}"] = {"Authorization": f"Bearer {k}"}
    root.close()
    with TestClient(app) as client:
        yield client, keys


def test_api_tenant_comes_from_the_key(api):
    c, k = api
    assert c.get("/api/me", headers=k["acme-admin"]).json()["tenant"] == "acme"
    # a tenant named in the body is not a field: it is ignored, the key decides
    r = c.post("/api/sanitize", json={"text": EMAIL, "session_id": "S1", "tenant": "globex"}, headers=k["acme-admin"])
    assert r.status_code == 200 and r.json()["sanitised_text"] == "MAIL_001"
    assert c.get("/api/sessions", headers=k["globex-admin"]).json() == []


def test_api_no_route_crosses_tenants(api):
    c, k = api
    A, B = k["acme-admin"], k["globex-admin"]
    assert c.post("/api/sanitize", json={"text": f"{EMAIL} and Raj Mehta", "session_id": "S1"},
                  headers=A).status_code == 200
    up = c.post("/api/sanitize/file", headers=A, data={"session_id": "S1"},
                files={"file": ("a.log", b"user bob@corp.com\n")})
    run_id = up.json()["run_id"]
    assert c.get(f"/api/runs/{run_id}/output", headers=A).status_code == 200

    # tenant B sees nothing of tenant A ...
    assert c.get("/api/sessions", headers=B).json() == []
    assert c.get("/api/sessions/S1", headers=B).status_code == 404
    assert c.get("/api/runs", headers=B).json() == []
    assert c.get(f"/api/runs/{run_id}/output", headers=B).status_code == 404
    assert c.get("/api/audit", headers=B).json() == []
    assert c.get("/api/audit?session_id=S1", headers=B).json() == []
    assert c.get("/api/events", headers=B).json() == []
    assert c.get("/api/reviews", headers=B).json() == []
    assert c.get("/api/stats", headers=B).json()["findings"] == 0
    assert [x["name"] for x in c.get("/api/keys", headers=B).json()] == ["globex-admin", "globex-analyst"]
    # ... cannot restore, re-identify, review or delete it ...
    assert c.post("/api/restore", json={"session_id": "S1", "text": "MAIL_001"}, headers=B).status_code == 404
    assert c.post("/api/reidentify", json={"session_id": "S1", "aliases": ["MAIL_001"]},
                  headers=B).status_code == 404
    assert c.post("/api/reviews", json={"session_id": "S1", "alias": "USER_001", "candidate": "USER_002",
                                        "decision": "merge"}, headers=B).status_code == 404
    assert c.delete("/api/sessions/S1", headers=B).status_code == 404
    acme_key_id = c.get("/api/keys", headers=A).json()[0]["id"]
    assert c.delete(f"/api/keys/{acme_key_id}", headers=B).status_code == 404
    # ... and the same session id in B is a new, empty session
    r = c.post("/api/sanitize", json={"text": "other@x.org", "session_id": "S1"}, headers=B)
    assert r.json()["sanitised_text"] == "MAIL_001"
    assert c.post("/api/restore", json={"session_id": "S1", "text": "MAIL_001"}, headers=B).json()["text"] \
        == "other@x.org"
    # tenant A is untouched
    assert c.post("/api/restore", json={"session_id": "S1", "text": "MAIL_001"}, headers=A).json()["text"] == EMAIL
    assert c.get("/api/sessions/S1", headers=A).status_code == 200


def test_api_policy_is_per_tenant(api):
    c, k = api
    yaml_text = c.get("/api/policy", headers=k["acme-admin"]).json()["yaml"]
    assert c.put("/api/policy", json={"yaml": "version: '1.0'\ndefault_action: redact\n"},
                 headers=k["acme-admin"]).status_code == 200
    a = c.post("/api/sanitize", json={"text": "bob@corp.com", "hook": "custom_hook"}, headers=k["acme-admin"])
    b = c.post("/api/sanitize", json={"text": "bob@corp.com", "hook": "custom_hook"}, headers=k["globex-admin"])
    assert a.json()["sanitised_text"] == "[EMAIL_ADDRESS]"
    assert b.json()["sanitised_text"] == "MAIL_001"  # globex still on the base policy
    assert c.get("/api/policy", headers=k["globex-admin"]).json()["yaml"] == yaml_text


def test_api_disabled_tenant_is_locked_out(api, state):
    c, k = api
    root = open_store(None, state)
    root.set_tenant_disabled("globex", True)
    root.close()
    assert c.get("/api/me", headers=k["globex-admin"]).status_code == 403
    assert c.get("/api/me", headers=k["acme-admin"]).status_code == 200


# ================================================================ CLI


def test_cli_tenants_and_scoped_commands(state, tmp_path, capsys):
    assert main(["tenants", "create", "initech", "--name", "Initech"]) == 0
    assert main(["tenants", "create", "initech"]) == 1
    assert main(["tenants", "create", "Bad_Id"]) == 1
    src = tmp_path / "in.log"
    src.write_text(f"{EMAIL}\n")
    out = tmp_path / "out.log"
    assert main(["sanitize", str(src), "-o", str(out), "-s", "S1", "-q", "--tenant", "initech"]) == 0
    assert out.read_text() == "MAIL_001\n"
    capsys.readouterr()
    assert main(["sessions", "list", "--tenant", "initech"]) == 0
    assert "S1" in capsys.readouterr().out
    assert main(["sessions", "list"]) == 0  # default tenant: nothing
    assert "S1" not in capsys.readouterr().out
    assert main(["sessions", "list", "--tenant", "nope"]) == 1  # unknown tenant
    assert main(["keys", "create", "init-admin", "--role", "admin", "--tenant", "initech"]) == 0
    root = open_store(None, state)
    assert [k["name"] for k in root.scoped("initech").list_api_keys()] == ["init-admin"]
    assert root.list_api_keys() == []
    root.close()
    assert main(["tenants", "disable", "initech"]) == 0
    assert main(["sanitize", str(src), "-o", str(out), "-s", "S2", "-q", "--tenant", "initech"]) == 1
    assert main(["tenants", "list"]) == 0
