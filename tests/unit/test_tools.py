"""Phase 2 agent hooks: on_tool_result, on_outbound and per-tool restore."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass

import pytest

from piisafe import PIISafeGuard, Policy, PolicyBlockError, PolicyError

EMAIL = "raj.mehta@corp.com"
IP = "192.168.1.45"


def _policy(tools: dict) -> Policy:
    data = {"version": "1.0", "tools": tools}
    base = Policy.default()
    pol = Policy.from_dict(data)
    pol.policies = base.policies  # keep the default per-hook rules
    return pol


@pytest.fixture
def tool_guard() -> PIISafeGuard:
    pol = _policy({"lookup_user": {"restore": ["EMAIL_ADDRESS"]}, "crm_*": {"restore": True}})
    g = PIISafeGuard(pol, session_id="tools", ephemeral=True, ner="heuristic")
    g.on_prompt(f"{EMAIL} logged in from {IP}")  # MAIL_001, HOST_001
    yield g
    g.close()


# ------------------------------------------------------------------ aliases are stable


def test_aliases_are_not_re_aliased(heuristic_guard):
    g = heuristic_guard
    assert g.on_prompt(f"{EMAIL} from {IP}, Raj Mehta").sanitised_text == "MAIL_001 from HOST_001, USER_001"
    # field hints used to force a new alias for an alias ({"email": "MAIL_001"} -> MAIL_002)
    out = g.on_tool_call("x", {"src_ip": "HOST_001", "email": "MAIL_001", "user": "USER_001"})
    assert out == {"src_ip": "HOST_001", "email": "MAIL_001", "user": "USER_001"}
    # free text: 'Tell USER_001' used to become a USERNAME alias
    assert g.on_prompt("Tell USER_001 that MAIL_001 was locked").sanitised_text == \
        "Tell USER_001 that MAIL_001 was locked"


def test_unknown_alias_shaped_text_is_still_checked(heuristic_guard):
    # only aliases registered in this session are protected
    out = heuristic_guard.on_tool_call("x", {"email": "MAIL_009"})
    assert out == {"email": "MAIL_001"}


# ------------------------------------------------------------------ on_tool_result / on_outbound


def test_on_tool_result_keeps_shape_and_aliases(tool_guard):
    out = tool_guard.on_tool_result("lookup_user", {
        "email": EMAIL, "manager": "priya.shah@corp.com", "logins": [IP, "10.0.0.7"], "count": 2,
    })
    assert out == {"email": "MAIL_001", "manager": "MAIL_002", "logins": ["HOST_001", "HOST_002"], "count": 2}
    assert tool_guard.on_tool_result("t", f"user {EMAIL}") == "user MAIL_001"


def test_on_tool_result_secrets_are_redacted(tool_guard):
    assert tool_guard.on_tool_result("t", "password=hunter2!") == "password=[SECRET]"


@dataclass
class _Row:
    email: str
    n: int


class _Opaque:
    def __str__(self) -> str:
        return f"owner {EMAIL}"


def test_on_tool_result_objects_fail_closed(tool_guard):
    assert tool_guard.on_tool_result("t", _Row(EMAIL, 1)) == {"email": "MAIL_001", "n": 1}
    assert tool_guard.on_tool_result("t", _Opaque()) == "owner MAIL_001"
    assert tool_guard.on_tool_result("t", (EMAIL, None)) == ["MAIL_001", None]


def test_on_outbound_keeps_aliases_and_catches_new_pii(tool_guard):
    r = tool_guard.on_outbound(f"MAIL_001 used HOST_001; also mail {EMAIL} or priya.shah@corp.com")
    assert r.sanitised_text == "MAIL_001 used HOST_001; also mail MAIL_001 or MAIL_002"
    assert r.hook_type == "on_outbound"


# ------------------------------------------------------------------ tools policy


def test_tools_policy_parsing():
    pol = _policy({"a": {"restore": True}, "b": {"restore": ["EMAIL_ADDRESS"]},
                   "c": None, "fw_*": {"restore": "IP_ADDRESS"}, "fw_audit": {"restore": False}})
    assert pol.tool("a").restores("PERSON")
    assert pol.tool("b").restores("EMAIL_ADDRESS") and not pol.tool("b").restores("PERSON")
    assert not pol.tool("c").restore and not pol.tool("unlisted").restore
    assert pol.tool("fw_block").restores("IP_ADDRESS")
    assert not pol.tool("fw_audit").restore  # exact name beats the glob


def test_tools_policy_errors_are_reported():
    with pytest.raises(PolicyError) as e:
        Policy.from_dict({"tools": {"a": {"restores": True}, "b": {"restore": ["email"]}, "c": {"restore": 3},
                                    "d": "yes"}})
    msg = str(e.value)
    assert "tools.a: unknown key 'restores'" in msg and "did you mean 'restore'" in msg
    assert "invalid entity_type 'email'" in msg
    assert "tools.c.restore" in msg and "tools.d: must be a mapping" in msg


def test_default_policy_has_rules_for_new_hooks():
    pol = Policy.default()
    assert pol.action_for("SECRET", "on_tool_result")[0].value == "redact"
    assert pol.action_for("EMAIL_ADDRESS", "on_outbound")[0].value == "pseudonymise"
    assert pol.tools == {}
    assert {"on_tool_result", "on_outbound"} <= set(pol.hook_names())


# ------------------------------------------------------------------ restore on tool calls


def test_tool_gets_only_the_types_it_is_allowed(tool_guard):
    seen = {}

    @tool_guard.wrap_tool
    def lookup_user(email: str, host: str) -> dict:
        seen.update(email=email, host=host)
        return {"email": email, "last_host": host, "note": f"{email} is locked"}

    out = lookup_user(email="MAIL_001", host="HOST_001")
    assert seen == {"email": EMAIL, "host": "HOST_001"}  # IP_ADDRESS is not in its restore list
    assert out == {"email": "MAIL_001", "last_host": "HOST_001", "note": "MAIL_001 is locked"}
    assert lookup_user.__name__ == "lookup_user"


def test_unlisted_tool_never_sees_real_values(tool_guard):
    seen = []
    tool_guard.call_tool("send_slack", lambda text: seen.append(text) or "sent", {"text": "MAIL_001 on HOST_001"})
    assert seen == ["MAIL_001 on HOST_001"]
    assert not [e for e in tool_guard.store.query_events("tools") if e["kind"] == "tool_restore"]


def test_glob_tool_restores_every_type(tool_guard):
    got = tool_guard.prepare_tool_call("crm_update", {"q": "MAIL_001 HOST_001 USER_404"})
    assert got == {"q": f"{EMAIL} {IP} USER_404"}  # unknown aliases are left alone


def test_tool_restore_is_audited_without_values(tool_guard):
    tool_guard.prepare_tool_call("lookup_user", {"email": "MAIL_001", "cc": ["MAIL_001"]})
    ev = [e for e in tool_guard.store.query_events("tools") if e["kind"] == "tool_restore"]
    assert len(ev) == 1
    assert ev[0]["detail"] == {"tool": "lookup_user", "aliases_restored": 2, "entity_types": ["EMAIL_ADDRESS"]}
    assert EMAIL not in str(ev[0])


def test_raw_pii_from_the_llm_still_follows_on_tool_call_policy(tool_guard):
    # raw values are pseudonymised first, then restored: the tool gets the real email
    assert tool_guard.prepare_tool_call("lookup_user", {"email": EMAIL}) == {"email": EMAIL}
    # default tool_guard redacts raw IPs, and a raw secret still blocks the call
    assert tool_guard.prepare_tool_call("crm_x", {"ip": "10.9.9.9"}) == {"ip": "[IP_ADDRESS]"}
    with pytest.raises(PolicyBlockError):
        tool_guard.prepare_tool_call("crm_x", {"q": "password=hunter2!"})


def test_wrap_tool_async(tool_guard):
    @tool_guard.wrap_tool
    async def lookup_user(email: str) -> str:
        return f"found {email}"

    assert asyncio.run(lookup_user(email="MAIL_001")) == "found MAIL_001"
