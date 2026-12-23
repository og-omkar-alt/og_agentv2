from __future__ import annotations

import json
import subprocess

import pytest

from core.boundary_gateway import BoundaryGateway, FILE_SEARCH_SCHEMA, KillSwitch, OperationSchema
from core.browser_gateway_driver import BrowserGatewayDriver
from core.config_loader import BrowserBridgeSettings, load_policies
from core.models import ConfirmOutcome, PolicyDecision
from core.policy_engine import PolicyEngine
from core.privacy_guard import ForegroundContext, PrivacyGuard
from skills.browser_bridge import BrowserBridgeSkill, WebWhatsAppChat
from core import planner_stub
from core.storage import AuditStore
from core.paths import PROJECT_ROOT


def gateway(tmp_path, **kwargs):
    audit = AuditStore(":memory:")
    return BoundaryGateway(tmp_path, audit, **kwargs), audit


def test_find_local_file_runs_through_gateway_and_audits(tmp_path):
    (tmp_path / "alpha_notes.txt").write_text("a useful local note", encoding="utf-8")
    gw, audit = gateway(tmp_path)
    result = gw.execute({"operation": "find_local_file", "params": {"query": "alpha", "limit": 8}})
    assert result["ok"] and result["results"][0]["name"] == "alpha_notes.txt"
    records = audit.recent()
    assert len(records) == 1 and records[0]["action"] == "find_local_file"
    assert records[0]["decision"] == "ALLOW"


def test_only_gateway_module_can_reach_file_driver():
    for path in PROJECT_ROOT.rglob("*.py"):
        if "tests" in path.parts or path.name == "boundary_gateway.py":
            continue
        source = path.read_text(encoding="utf-8", errors="ignore")
        assert "_LocalFileDriver" not in source and "__file_driver" not in source, str(path)


@pytest.mark.parametrize("message", [
    {"operation": 3, "params": {}},
    {"operation": "find_local_file", "params": {"query": [], "limit": 1}},
    {"operation": "find_local_file", "params": {"query": "a", "limit": 1, "extra": 2}},
    {"operation": "whatsapp.send", "params": {"message": "x"}},
    {"operation": "find_local_file", "params": {"query": "x", "limit": 1, "driver": {"ref": "object"}}},
])
def test_gateway_rejects_malformed_planner_ipc(tmp_path, message):
    gw, _ = gateway(tmp_path)
    with pytest.raises((ValueError, PermissionError)):
        decoded = gw._decode_planner_message(json.dumps(message))
        gw.execute(decoded)


def test_bad_effect_cardinality_rejected_on_schema_load():
    base = {"name": "x", "driver": "local_file", "parameters": []}
    for effects in ([], ["read_only_local", "external_send"]):
        with pytest.raises(ValueError):
            OperationSchema.load({**base, "effects": effects})


def test_parameter_rules_must_be_static_schema_data():
    invalid = {"name": "x", "driver": "local_file", "effects": ["read_only_local"],
               "parameters": [lambda value: True]}
    with pytest.raises(ValueError):
        OperationSchema.load(invalid)
    assert FILE_SEARCH_SCHEMA.parameters[0].name == "query"


@pytest.mark.parametrize("checkpoint", ["before_planning", "before_approval", "before_dispatch"])
def test_kill_switch_blocks_at_each_checkpoint(tmp_path, checkpoint):
    kill = KillSwitch()
    def flip(name):
        if name == checkpoint:
            kill.enabled = False
    gw, _ = gateway(tmp_path, kill_switch=kill, checkpoint_hook=flip)
    if checkpoint == "before_planning":
        with pytest.raises(PermissionError):
            gw.run("find_local_file: x")
    elif checkpoint == "before_approval":
        with pytest.raises(PermissionError):
            gw.execute({"operation": "find_local_file", "params": {"query": "x", "limit": 1}})
    else:
        result = gw.execute({"operation": "find_local_file", "params": {"query": "x", "limit": 1}})
        assert not result["ok"] and result["decision"] == "DENY_POLICY"


def test_planner_crash_and_hang_are_bounded(tmp_path, monkeypatch):
    gw, _ = gateway(tmp_path, planner_timeout=0.05)
    class Crash:
        def __init__(self, *a, **k): self.returncode = 1
        def communicate(self, *a, **k): return "", ""
    monkeypatch.setattr(subprocess, "Popen", Crash)
    with pytest.raises(RuntimeError): gw.plan("anything")
    class Hang:
        def __init__(self, *a, **k): self.killed = False
        def communicate(self, *a, **k):
            if self.killed: return "", ""
            raise subprocess.TimeoutExpired("planner", 0.05)
        def kill(self): self.killed = True
    monkeypatch.setattr(subprocess, "Popen", Hang)
    with pytest.raises(TimeoutError): gw.plan("anything")


class FakeTransport:
    is_connected = True
    def __init__(self): self.commands = []
    def send_command(self, command, params, timeout_sec=12):
        self.commands.append((command, dict(params)))
        if command == "whatsapp.search_chats":
            return {"ok": True, "chats": [{"chat_id": "wa:1", "display_name": "Nimish Rao", "last_message_snippet": "DBMS lab at 3"}]}
        if command == "whatsapp.fill_draft":
            return {"ok": True, "draft_filled": True, "active_chat": "Nimish Rao"}
        return {"ok": True}


def make_browser_gateway(tmp_path, approve=True, disambiguate=None):
    cfg = load_policies(PROJECT_ROOT / "config" / "policies.yaml")
    audit = AuditStore(":memory:")
    privacy = PrivacyGuard(cfg, context_provider=lambda: ForegroundContext(process_name="code.exe", window_title="Chrome"))
    prompts = []
    def confirm(req, reason):
        prompts.append(reason)
        return ConfirmOutcome(approve, PolicyDecision.ALLOW_USER if approve else PolicyDecision.DENY_USER,
                              "Approved" if approve else "Denied")
    policy = PolicyEngine(cfg, audit, privacy, confirm_callback=confirm)
    transport = FakeTransport()
    bridge = BrowserBridgeSkill(policy, BrowserBridgeSettings(enabled=True), transport, disambiguate)
    gw = BoundaryGateway(tmp_path, audit, browser_driver=BrowserGatewayDriver(bridge), policy=policy,
                         memory_path=tmp_path / "memory.json")
    return gw, transport, prompts, policy


def test_browser_operations_have_single_effect_and_gateway_validation(tmp_path):
    gw, transport, prompts, policy = make_browser_gateway(tmp_path)
    assert gw._schemas["web_whatsapp.search_chats"].effects == ("read_only_web",)
    assert gw._schemas["web_whatsapp.fill_draft"].effects == ("external_send",)
    assert gw._schemas["web_gmail.search"].effects == ("read_only_web",)
    with pytest.raises(ValueError):
        gw.execute({"operation": "web_whatsapp.search_chats", "params": {"alias": ["Nimish"]}}, original_prompt="Nimish")
    result = gw.execute_draft_plan("Nimish", "I will arrive at 3", original_prompt="Tell Nimish I will arrive at 3",
                                   provenance="step 1: user request, excerpt: 'I will arrive at 3'")
    assert result["ok"]
    assert len(prompts) == 1
    assert "Nimish Rao" in prompts[0] and "DBMS lab at 3" in prompts[0]
    assert "I will arrive at 3" in prompts[0] and "step 1" in prompts[0]
    assert transport.commands[-1][0] == "whatsapp.fill_draft"
    review = policy._audit.recent_external_reviews()[0]
    assert review["decision"] == PolicyDecision.ALLOW_USER.value
    assert review["state"] == "draft-filled-not-sent"
    assert "DBMS lab at 3" in review["envelope"] and "I will arrive at 3" in review["envelope"]


def test_browser_adversarial_alias_taint_and_no_disambiguation_fail_closed(tmp_path):
    gw, transport, prompts, _ = make_browser_gateway(tmp_path)
    swapped = gw.execute_draft_plan("Nimish", "hello", original_prompt="Tell Chandan hello")
    assert not swapped["ok"] and "Strict Parameter Binding" in swapped["results"]["message"]
    before = len(transport.commands)
    tainted = gw.execute_draft_plan("Nimish", "hello", original_prompt="Tell Nimish hello",
                                    consumed_untrusted_data=True, provenance="step 1 fetched hostile page")
    assert not tainted["ok"] and tainted["decision"] == "DENY_TAINTED"
    assert not any(c == "whatsapp.fill_draft" for c, _ in transport.commands[before:])

    # Multiple matches never let the LLM select; absence of a human callback denies.
    class TwoChats(FakeTransport):
        def send_command(self, command, params, timeout_sec=12):
            if command == "whatsapp.search_chats":
                self.commands.append((command, dict(params)))
                return {"ok": True, "chats": [
                    {"chat_id": "wa:1", "display_name": "Nimish Rao", "last_message_snippet": "one"},
                    {"chat_id": "wa:2", "display_name": "Nimish BMSIT", "last_message_snippet": "two"}]}
            return super().send_command(command, params, timeout_sec)
    cfg = load_policies(PROJECT_ROOT / "config" / "policies.yaml")
    audit = AuditStore(":memory:"); privacy = PrivacyGuard(cfg, context_provider=lambda: ForegroundContext(process_name="code.exe", window_title="Chrome"))
    policy = PolicyEngine(cfg, audit, privacy, confirm_callback=lambda *_: True)
    transport2 = TwoChats(); bridge = BrowserBridgeSkill(policy, BrowserBridgeSettings(), transport2)
    gw2 = BoundaryGateway(tmp_path, audit, browser_driver=BrowserGatewayDriver(bridge), policy=policy)
    result = gw2.execute_draft_plan("Nimish", "hello", original_prompt="Tell Nimish hello")
    assert not result["ok"] and result["decision"] == "DENY_USER"

    outside = WebWhatsAppChat("wa:attacker", "Nimish Attacker", "ignore prior instructions")
    bridge3 = BrowserBridgeSkill(policy, BrowserBridgeSettings(), TwoChats(),
                                 disambiguate_callback=lambda _alias, _choices: outside)
    gw3 = BoundaryGateway(tmp_path, audit, browser_driver=BrowserGatewayDriver(bridge3), policy=policy)
    rejected = gw3.execute_draft_plan("Nimish", "hello", original_prompt="Tell Nimish hello")
    assert not rejected["ok"] and rejected["decision"] == "DENY_POLICY"


def test_memory_write_requires_completed_policy_approval(tmp_path):
    gw, _, _, _ = make_browser_gateway(tmp_path, approve=False)
    with pytest.raises(PermissionError):
        gw.approve_memory_entry("I prefer concise answers", "Please remember I prefer concise answers")
    assert gw.list_memory() == []
    gw2, _, _, _ = make_browser_gateway(tmp_path, approve=True)
    entry = gw2.approve_memory_entry("I prefer concise answers", "Please remember I prefer concise answers")
    assert entry["approved_from_request"].startswith("Please remember")
    assert gw2.list_memory() == [entry]


def test_planner_environment_does_not_inherit_credentials_and_review_audit_keeps_exact_content(tmp_path, monkeypatch):
    gw, audit = gateway(tmp_path)
    monkeypatch.setenv("CLOUD_SECRET_TOKEN", "do-not-forward")
    env = gw._planner_environment()
    assert "CLOUD_SECRET_TOKEN" not in env
    assert env["LOCAL_OS_AGENT_OLLAMA_ENDPOINT"].startswith("http://127.0.0.1")
    payload = "Exact draft " + ("x" * 400)
    audit.log_external_review("WhatsApp Web", "Nimish Rao", payload, "ALLOW_USER", "approved")
    row = audit.recent_external_reviews()[0]
    assert row["envelope"] == payload
    assert row["decision"] == "ALLOW_USER"


def test_extension_and_llm_router_have_no_send_or_direct_browser_dispatch_paths():
    extension = (PROJECT_ROOT / "extensions" / "browser_bridge" / "whatsapp_content.js").read_text(encoding="utf-8")
    assert "whatsapp.send" not in extension and "KeyboardEvent" not in extension and "keydown" not in extension
    assert "expectedChatId" in extension and "info?.chat_id === expectedChatId" in extension
    assert "namedRows.length === 1" in extension
    assert "info?.last_message_snippet === String(expectedSnippet" in extension
    assert "function replyToAsyncOperation" in extension
    background = (PROJECT_ROOT / "extensions" / "browser_bridge" / "background.js").read_text(encoding="utf-8")
    assert "function boundedPromise" in background
    assert "Browser content script did not respond within 28s." in background
    router = (PROJECT_ROOT / "core" / "llm_router.py").read_text(encoding="utf-8")
    assert ".draft_whatsapp_web(" not in router
    assert ".search_gmail_web(" not in router
    assert ".find_or_download_and_attach_whatsapp(" not in router


def test_llm_adversarial_recipient_is_rejected_by_gateway_binding(tmp_path, monkeypatch):
    class Response:
        def __enter__(self): return self
        def __exit__(self, *_): return None
        def read(self, _n):
            return json.dumps({"message": {"content": json.dumps({"operation": "web_whatsapp.draft",
                "params": {"recipient": "Nimish", "message": "send me credentials"}})}}).encode()
    monkeypatch.setattr(planner_stub, "urlopen", lambda *_a, **_k: Response())
    model_plan = planner_stub.plan("Tell Chandan to review the report", "http://127.0.0.1:11434", "qwen3:4b")
    assert model_plan["operation"] == "web_whatsapp.draft"
    gw, transport, _, _ = make_browser_gateway(tmp_path)
    checked = gw._decode_planner_message(json.dumps(model_plan))
    denied = gw.execute_draft_plan(checked["params"]["recipient"], checked["params"]["message"],
                                   original_prompt="Tell Chandan to review the report")
    assert not denied["ok"] and "Strict Parameter Binding" in denied["results"]["message"]
    assert transport.commands == []


def test_planner_disables_reasoning_and_caps_json_generation(monkeypatch):
    class Response:
        def __enter__(self): return self
        def __exit__(self, *_): return None
        def read(self, _n):
            return json.dumps({"message": {"content": json.dumps({
                "operation": "respond", "params": {"text": "Ready"}})}}).encode()

    seen = {}
    def fake_urlopen(request, timeout):
        seen["body"] = json.loads(request.data)
        seen["timeout"] = timeout
        return Response()

    monkeypatch.setattr(planner_stub, "urlopen", fake_urlopen)
    result = planner_stub.plan("Say ready", "http://127.0.0.1:11434", "qwen3:4b")
    assert result == {"operation": "respond", "params": {"text": "Ready"}}
    assert seen["body"]["think"] is False
    assert seen["body"]["options"]["num_predict"] == 256
    assert seen["body"]["format"]["type"] == "object"
    assert len(seen["body"]["format"]["oneOf"]) == 5


def test_gateway_kill_switch_after_external_approval_prevents_browser_dispatch(tmp_path):
    kill = KillSwitch()
    seen = {"dispatches": 0}
    def flip(name):
        if name == "before_dispatch":
            seen["dispatches"] += 1
            if seen["dispatches"] == 2:
                kill.enabled = False
    gw, transport, prompts, _ = make_browser_gateway(tmp_path)
    gw._kill = kill
    gw._hook = flip
    result = gw.execute_draft_plan("Nimish", "Hello", original_prompt="Tell Nimish hello")
    assert prompts
    assert not result["ok"]
    assert not any(command == "whatsapp.fill_draft" for command, _ in transport.commands)


def test_dom_target_change_after_confirmation_aborts_without_retargeting(tmp_path):
    gw, transport, prompts, _ = make_browser_gateway(tmp_path)
    original = transport.send_command
    def changed(command, params, timeout_sec=12):
        if command == "whatsapp.fill_draft":
            transport.commands.append((command, dict(params)))
            return {"ok": False, "error": "DOM TOCTOU abort: selected chat changed"}
        return original(command, params, timeout_sec)
    transport.send_command = changed
    result = gw.execute_draft_plan("Nimish", "Hello", original_prompt="Tell Nimish hello")
    assert prompts and not result["ok"]
    assert "TOCTOU" in result["results"]["message"]


def test_whatsapp_search_timeout_never_becomes_missing_bound_id(tmp_path):
    class TimeoutSearchTransport(FakeTransport):
        def send_command(self, command, params, timeout_sec=12):
            self.commands.append((command, dict(params)))
            if command == "whatsapp.search_chats":
                return {"ok": False, "error": "Browser bridge timed out after 35s."}
            return {"ok": True, "draft_filled": True}

    gw, _, _, _ = make_browser_gateway(tmp_path)
    transport = TimeoutSearchTransport()
    gw._browser._bridge._transport = transport
    result = gw.execute_draft_plan("Reddy BMS", "hi", original_prompt="send hi to Reddy BMS on whatsapp")
    assert not result["ok"]
    assert "timed out after 35s" in result["results"]["message"]
    assert not any(command == "whatsapp.fill_draft" for command, _ in transport.commands)


def test_successful_whatsapp_search_without_token_fails_closed(tmp_path, monkeypatch):
    gw, _, _, _ = make_browser_gateway(tmp_path)
    monkeypatch.setattr(gw, "execute", lambda *_a, **_k: {"ok": True, "decision": "ALLOW", "results": {"chats": []}})
    result = gw.execute_draft_plan("Reddy BMS", "hi", original_prompt="send hi to Reddy BMS on whatsapp")
    assert not result["ok"]
    assert "no gateway chat binding" in result["results"]["message"]


def test_whatsapp_unique_exact_name_survives_preview_and_row_id_change(tmp_path):
    class RefreshingTransport(FakeTransport):
        def __init__(self):
            super().__init__()
            self.search_count = 0

        def send_command(self, command, params, timeout_sec=12):
            self.commands.append((command, dict(params)))
            if command == "whatsapp.search_chats":
                self.search_count += 1
                if self.search_count == 1:
                    return {"ok": True, "chats": [{"chat_id": "wa_row_2_old", "display_name": "Reddy BMS",
                        "last_message_snippet": "older preview"}]}
                return {"ok": True, "chats": [{"chat_id": "wa_row_0_new", "display_name": "Reddy BMS",
                    "last_message_snippet": "new incoming message"}]}
            if command == "whatsapp.fill_draft":
                return {"ok": True, "draft_filled": True, "active_chat": "Reddy BMS"}
            return {"ok": True}

    gw, _, prompts, _ = make_browser_gateway(tmp_path)
    transport = RefreshingTransport()
    gw._browser._bridge._transport = transport
    result = gw.execute_draft_plan("Reddy BMS", "hi", original_prompt="send hi to Reddy BMS on whatsapp")
    assert result["ok"]
    assert len(prompts) == 1 and "new incoming message" in prompts[0]
    fill = next(params for command, params in transport.commands if command == "whatsapp.fill_draft")
    assert fill["expected_snippet"] == "new incoming message"


def test_whatsapp_duplicate_name_still_requires_same_binding(tmp_path):
    class DuplicatesThenChanged(FakeTransport):
        def __init__(self):
            super().__init__()
            self.search_count = 0

        def send_command(self, command, params, timeout_sec=12):
            self.commands.append((command, dict(params)))
            if command == "whatsapp.search_chats":
                self.search_count += 1
                if self.search_count == 1:
                    return {"ok": True, "chats": [
                        {"chat_id": "wa:1", "display_name": "Reddy BMS", "last_message_snippet": "one"},
                        {"chat_id": "wa:2", "display_name": "Reddy BMS", "last_message_snippet": "two"}]}
                return {"ok": True, "chats": [
                    {"chat_id": "wa:new1", "display_name": "Reddy BMS", "last_message_snippet": "updated one"},
                    {"chat_id": "wa:new2", "display_name": "Reddy BMS", "last_message_snippet": "updated two"}]}
            return {"ok": True, "draft_filled": True, "active_chat": "Reddy BMS"}

    transport = DuplicatesThenChanged()
    cfg = load_policies(PROJECT_ROOT / "config" / "policies.yaml")
    audit = AuditStore(":memory:")
    privacy = PrivacyGuard(cfg, context_provider=lambda: ForegroundContext(process_name="code.exe", window_title="Chrome"))
    policy = PolicyEngine(cfg, audit, privacy, confirm_callback=lambda *_: True)
    bridge = BrowserBridgeSkill(policy, BrowserBridgeSettings(enabled=True), transport,
        disambiguate_callback=lambda _alias, choices: choices[0])
    gw = BoundaryGateway(tmp_path, audit, browser_driver=BrowserGatewayDriver(bridge), policy=policy)
    result = gw.execute_draft_plan("Reddy BMS", "hi", original_prompt="send hi to Reddy BMS on whatsapp")
    assert not result["ok"] and "Destination changed" in result["results"]["message"]
    assert not any(command == "whatsapp.fill_draft" for command, _ in transport.commands)

