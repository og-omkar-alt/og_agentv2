"""Phase 6 regression and integration tests for the scoped ChatGPT MV3 backend.

Every test here states the security invariant it protects.
"""
from __future__ import annotations

import json
from pathlib import Path
import re
import subprocess
import threading
from typing import Any

import pytest

from core.boundary_gateway import BoundaryGateway
from core.config_loader import load_policies
from core.daemon import AgentDaemon
from core.models import ConfirmOutcome, PolicyDecision
from core.native_host import ALLOWED_NATIVE_COMMANDS
from core.paths import PROJECT_ROOT
from core.policy_engine import PolicyEngine
from core.privacy_guard import ForegroundContext, PrivacyGuard
from core.storage import AuditStore
from skills.ai_chat_bridge import ConversationRef
from skills.browser_bridge import ALLOWED_BRIDGE_COMMANDS
from skills.chatgpt_browser_backend import BrowserChatGPTBackend, CHATGPT_ORIGIN

EXPECTED_CHATGPT_COMMANDS = frozenset(
    {
        "ai_chat.get_active_conversation",
        "ai_chat.list_conversations",
        "ai_chat.open_app",
        "ai_chat.start_new_chat",
        "ai_chat.open_conversation",
        "ai_chat.submit_prompt",
        "ai_chat.wait_for_completion",
        "ai_chat.verify_message_present",
    }
)


class FakeChatGPTTransport:
    """Deterministic BrowserTransport stub for testing BrowserChatGPTBackend + BoundaryGateway."""

    def __init__(self, connected: bool = True) -> None:
        self._connected = connected
        self.sent: list[tuple[str, dict[str, Any]]] = []
        self.active_state: dict[str, Any] = {
            "ok": True,
            "app": "chatgpt",
            "origin": CHATGPT_ORIGIN,
            "tab_id": 101,
            "document_nonce": "nonce-old-001",
            "conversation_id": "conv-old-123456",
            "is_blank_new_chat": False,
            "title": "Old Chat",
        }
        self.next_active_after_new: dict[str, Any] = {
            "ok": True,
            "app": "chatgpt",
            "origin": CHATGPT_ORIGIN,
            "tab_id": 101,
            "document_nonce": "nonce-new-002",
            "conversation_id": "",
            "is_blank_new_chat": True,
            "title": "New chat",
        }
        self.submit_response: dict[str, Any] = {
            "ok": True,
            "submitted": True,
            "verified": True,
            "origin": CHATGPT_ORIGIN,
            "tab_id": 101,
            "document_nonce": "nonce-new-002",
            "conversation_id": "conv-created-002",
            "is_blank_new_chat": False,
            "title": "New Chat",
        }
        self.on_get_active = None
        self.on_submit = None

    @property
    def is_connected(self) -> bool:
        return self._connected

    def send_command(
        self,
        cmd: str,
        params: dict[str, Any],
        timeout_sec: float | None = None,
        cancel_event: threading.Event | None = None,
    ) -> dict[str, Any]:
        self.sent.append((cmd, dict(params)))
        if cmd == "ai_chat.get_active_conversation":
            if self.on_get_active is not None:
                return dict(self.on_get_active())
            return dict(self.active_state)
        if cmd == "ai_chat.start_new_chat":
            self.active_state = dict(self.next_active_after_new)
            return dict(self.active_state)
        if cmd == "ai_chat.open_conversation":
            self.active_state = {
                "ok": True,
                "app": "chatgpt",
                "origin": CHATGPT_ORIGIN,
                "tab_id": self.active_state["tab_id"],
                "document_nonce": self.active_state["document_nonce"],
                "conversation_id": params["conversation_id"],
                "is_blank_new_chat": False,
                "title": "Target Chat",
            }
            return dict(self.active_state)
        if cmd == "ai_chat.submit_prompt":
            if self.on_submit is not None:
                return dict(self.on_submit(params))
            return dict(self.submit_response)
        if cmd == "ai_chat.wait_for_completion":
            return {"ok": True, "completed": True, "response_text": "Verified assistant answer."}
        if cmd == "ai_chat.verify_message_present":
            return {"ok": True, "present": True}
        return {"ok": False, "error": f"Unexpected command {cmd}"}


def _approve_outcome(reason: str = "ok") -> ConfirmOutcome:
    return ConfirmOutcome(True, PolicyDecision.ALLOW_USER, reason)


def _deny_outcome(reason: str = "denied") -> ConfirmOutcome:
    return ConfirmOutcome(False, PolicyDecision.DENY_USER, reason)


def _make_gateway(tmp_path: Path, transport: FakeChatGPTTransport, *, confirm_fn=None, hook=None):
    audit = AuditStore(tmp_path / "audit.db")
    policy_cfg = load_policies(PROJECT_ROOT / "config" / "policies.yaml")
    privacy = PrivacyGuard(
        policy_cfg,
        context_provider=lambda: ForegroundContext(process_name="chrome.exe", window_title="ChatGPT"),
    )
    if confirm_fn is None:
        confirm_fn = lambda _req, _reason="": _approve_outcome()
    policy = PolicyEngine(policy=policy_cfg, audit_store=audit, privacy_guard=privacy, confirm_callback=confirm_fn)
    backend = BrowserChatGPTBackend(transport)
    gw = BoundaryGateway(
        tmp_path,
        audit,
        policy=policy,
        ai_chat_backend=backend,
        checkpoint_hook=hook,
        memory_path=tmp_path / "mem.json",
    )
    return gw, backend, audit


def test_allowlists_match_and_reject_generic_commands() -> None:
    """Invariant: only exact ChatGPT commands are allowlisted across Python & MV3 layers."""
    ext_dir = PROJECT_ROOT / "extensions" / "browser_bridge"
    bg_js = (ext_dir / "background.js").read_text(encoding="utf-8")
    cg_js = (ext_dir / "chatgpt_content.js").read_text(encoding="utf-8")

    assert EXPECTED_CHATGPT_COMMANDS.issubset(ALLOWED_NATIVE_COMMANDS)
    assert EXPECTED_CHATGPT_COMMANDS.issubset(ALLOWED_BRIDGE_COMMANDS)

    for cmd in EXPECTED_CHATGPT_COMMANDS:
        assert f'"{cmd}"' in bg_js
        assert f'"{cmd}"' in cg_js

    forbidden = {"browser.execute", "browser.run_javascript", "eval", "exec", "whatsapp.send", "gmail.send"}
    assert ALLOWED_NATIVE_COMMANDS.isdisjoint(forbidden)
    assert ALLOWED_BRIDGE_COMMANDS.isdisjoint(forbidden)
    for bad in forbidden:
        assert f'"{bad}"' not in cg_js
        assert f'"{bad}"' not in bg_js


def test_origin_enforcement_and_gemini_rejection(tmp_path: Path) -> None:
    """Invariant: BrowserChatGPTBackend only accepts https://chatgpt.com and rejects other providers."""
    transport = FakeChatGPTTransport()
    transport.active_state["origin"] = "https://evil.example"
    backend = BrowserChatGPTBackend(transport)
    assert backend.get_active_conversation("chatgpt") is None
    with pytest.raises(ValueError, match="only supports 'chatgpt'"):
        backend.get_active_conversation("gemini")


def test_submit_prompt_requires_explicit_expected_destination() -> None:
    """Invariant: direct backend submission without gateway-bound destination fails closed."""
    transport = FakeChatGPTTransport()
    backend = BrowserChatGPTBackend(transport)
    with pytest.raises(ValueError, match="expected_destination"):
        backend.submit_prompt("chatgpt", "hello")
    assert not any(c == "ai_chat.submit_prompt" for c, _ in transport.sent)


def test_blank_new_chat_binding_and_verified_submit_via_gateway(tmp_path: Path) -> None:
    """Invariant: blank new chat binds (origin, tab_id, document_nonce, is_blank_new_chat=True)."""
    transport = FakeChatGPTTransport()
    seen_envelopes: list[str] = []

    def confirm(req, _reason=""):
        seen_envelopes.append(req.target_summary)
        return _approve_outcome()

    gw, _backend, _audit = _make_gateway(tmp_path, transport, confirm_fn=confirm)
    start_res = gw.execute({"operation": "ai_chat.start_new_chat", "params": {"app": "chatgpt"}}, used_llm=False)
    assert start_res["ok"] is True
    bid = start_res["results"]["binding_id"]
    assert start_res["results"]["conversation"]["is_blank_new_chat"] is True
    assert start_res["results"]["conversation"]["tab_id"] == 101
    assert start_res["results"]["conversation"]["document_nonce"] == "nonce-new-002"

    sub_res = gw.execute(
        {"operation": "ai_chat.submit_prompt", "params": {"app": "chatgpt", "binding_id": bid, "prompt": "Explain TCP."}},
        used_llm=False,
    )
    assert sub_res["ok"] is True
    assert sub_res["results"]["dispatch_status"] == "COMPLETED"
    assert any("Document nonce: nonce-new-002" in e and "Tab ID: 101" in e for e in seen_envelopes)

    # Binding is strictly one-time (duplicate submission prevented).
    reuse_res = gw.execute(
        {"operation": "ai_chat.submit_prompt", "params": {"app": "chatgpt", "binding_id": bid, "prompt": "Explain TCP."}},
        used_llm=False,
    )
    assert reuse_res["ok"] is False
    assert reuse_res["results"]["dispatch_status"] == "NOT_DISPATCHED"
    assert sum(1 for c, _ in transport.sent if c == "ai_chat.submit_prompt") == 1


@pytest.mark.parametrize(
    "mutation,label",
    [
        ({"tab_id": 999}, "wrong tab_id"),
        ({"document_nonce": "nonce-replaced-999"}, "document replacement"),
        ({"origin": "https://other.example"}, "wrong origin"),
        ({"conversation_id": "conv-hijack-999", "is_blank_new_chat": False}, "conversation switched"),
    ],
)
def test_destination_mismatch_before_approval_aborts_submit(tmp_path: Path, mutation: dict[str, Any], label: str) -> None:
    """Invariant: any tab/nonce/origin/conversation change before approval aborts with zero submits."""
    transport = FakeChatGPTTransport()
    gw, _backend, _audit = _make_gateway(tmp_path, transport)
    start_res = gw.execute({"operation": "ai_chat.start_new_chat", "params": {"app": "chatgpt"}}, used_llm=False)
    bid = start_res["results"]["binding_id"]

    transport.active_state.update(mutation)
    sub_res = gw.execute(
        {"operation": "ai_chat.submit_prompt", "params": {"app": "chatgpt", "binding_id": bid, "prompt": f"Test {label}"}},
        used_llm=False,
    )
    assert sub_res["ok"] is False
    assert sub_res["decision"] == "ABORTED_TOCTOU"
    assert sub_res["results"]["dispatch_status"] == "NOT_DISPATCHED"
    assert not any(c == "ai_chat.submit_prompt" for c, _ in transport.sent)


def test_conversation_switch_after_approval_aborts_submit(tmp_path: Path) -> None:
    """Invariant: switching tab/document/conversation after user approves aborts before submit."""
    transport = FakeChatGPTTransport()

    def confirm(req, _reason=""):
        if req.action == "submit_prompt":
            transport.active_state["document_nonce"] = "nonce-swapped-after-approval"
        return _approve_outcome()

    gw, _backend, _audit = _make_gateway(tmp_path, transport, confirm_fn=confirm)
    start_res = gw.execute({"operation": "ai_chat.start_new_chat", "params": {"app": "chatgpt"}}, used_llm=False)
    bid = start_res["results"]["binding_id"]
    sub_res = gw.execute(
        {"operation": "ai_chat.submit_prompt", "params": {"app": "chatgpt", "binding_id": bid, "prompt": "Hello"}},
        used_llm=False,
    )
    assert sub_res["ok"] is False
    assert sub_res["decision"] == "ABORTED_TOCTOU"
    assert not any(c == "ai_chat.submit_prompt" for c, _ in transport.sent)


def test_existing_conversation_id_mismatch_rejected(tmp_path: Path) -> None:
    """Invariant: existing conversation binding rejects mismatched conversation_id."""
    transport = FakeChatGPTTransport()
    gw, _backend, _audit = _make_gateway(tmp_path, transport)
    open_res = gw.execute(
        {"operation": "ai_chat.open_conversation", "params": {"app": "chatgpt", "conversation_id": "conv-abc-12345", "title": "Study"}},
        used_llm=False,
    )
    assert open_res["ok"] is True
    bid = open_res["results"]["binding_id"]
    transport.active_state.update(
        {"conversation_id": "conv-xyz-99999", "is_blank_new_chat": False, "document_nonce": "nonce-old-001"}
    )
    sub_res = gw.execute(
        {"operation": "ai_chat.submit_prompt", "params": {"app": "chatgpt", "binding_id": bid, "prompt": "Follow-up"}},
        used_llm=False,
    )
    assert sub_res["ok"] is False
    assert sub_res["decision"] == "ABORTED_TOCTOU"
    assert not any(c == "ai_chat.submit_prompt" for c, _ in transport.sent)


def test_approval_denied_and_cancel_before_dispatch(tmp_path: Path) -> None:
    """Invariant: denied approval or pre-dispatch cancellation yields zero submit commands."""
    transport = FakeChatGPTTransport()
    gw_deny, _, _ = _make_gateway(
        tmp_path / "deny",
        transport,
        confirm_fn=lambda r, _rsn="": _approve_outcome() if r.action != "submit_prompt" else _deny_outcome(),
    )
    bid1 = gw_deny.execute({"operation": "ai_chat.start_new_chat", "params": {"app": "chatgpt"}}, used_llm=False)["results"]["binding_id"]
    res_deny = gw_deny.execute({"operation": "ai_chat.submit_prompt", "params": {"app": "chatgpt", "binding_id": bid1, "prompt": "Denied"}}, used_llm=False)
    assert res_deny["ok"] is False
    assert res_deny["results"]["dispatch_status"] == "NOT_DISPATCHED"

    cancel = threading.Event()
    transport2 = FakeChatGPTTransport()
    gw_cancel, _, _ = _make_gateway(
        tmp_path / "cancel",
        transport2,
        hook=lambda stage: cancel.set() if stage == "before_dispatch" else None,
    )
    # Start new chat without triggering cancel first
    gw_cancel._hook = None
    bid2 = gw_cancel.execute({"operation": "ai_chat.start_new_chat", "params": {"app": "chatgpt"}}, used_llm=False)["results"]["binding_id"]
    gw_cancel._hook = lambda stage: cancel.set() if stage == "before_dispatch" else None
    res_cancel = gw_cancel.execute(
        {"operation": "ai_chat.submit_prompt", "params": {"app": "chatgpt", "binding_id": bid2, "prompt": "Cancelled"}},
        used_llm=False,
        cancel_event=cancel,
    )
    assert res_cancel["ok"] is False
    assert res_cancel["decision"] == "CANCELLED"
    assert res_cancel["results"]["dispatch_status"] == "NOT_DISPATCHED"
    assert not any(c == "ai_chat.submit_prompt" for c, _ in transport.sent)
    assert not any(c == "ai_chat.submit_prompt" for c, _ in transport2.sent)


def test_uncertain_dispatch_does_not_retry(tmp_path: Path) -> None:
    """Invariant: uncertain/timed-out submit returns UNCERTAIN and never retries automatically."""
    transport = FakeChatGPTTransport()
    transport.submit_response = {"ok": False, "uncertain": True, "error": "DOM confirmation timeout."}
    gw, _backend, _audit = _make_gateway(tmp_path, transport)
    bid = gw.execute({"operation": "ai_chat.start_new_chat", "params": {"app": "chatgpt"}}, used_llm=False)["results"]["binding_id"]
    res = gw.execute({"operation": "ai_chat.submit_prompt", "params": {"app": "chatgpt", "binding_id": bid, "prompt": "Hi"}}, used_llm=False)
    assert res["ok"] is False
    assert res["decision"] == "UNCERTAIN"
    assert res["results"]["dispatch_status"] == "UNCERTAIN"
    assert sum(1 for c, _ in transport.sent if c == "ai_chat.submit_prompt") == 1


def test_agent_daemon_stays_fail_closed_without_chatgpt_backend(tmp_path: Path) -> None:
    """Invariant: real AgentDaemon does not register ai_chat.* or instagram.* without a live backend."""
    daemon = AgentDaemon(
        settings_path=PROJECT_ROOT / "config" / "settings.yaml",
        policies_path=PROJECT_ROOT / "config" / "policies.yaml",
        confirm_callback=lambda *_: False,
        browser_transport=FakeChatGPTTransport(connected=False),
    )
    try:
        schemas = set(daemon.boundary_gateway._schemas.keys())
        assert not any(name.startswith("ai_chat.") for name in schemas)
        assert not any(name.startswith("instagram.") for name in schemas)
    finally:
        daemon.shutdown()


def test_background_js_tab_ambiguity_and_incognito_checks() -> None:
    """Invariant: MV3 service worker rejects incognito ChatGPT tabs and ambiguous multi-tab state."""
    bg_js = (PROJECT_ROOT / "extensions" / "browser_bridge" / "background.js").read_text(encoding="utf-8")
    assert "Ambiguous ChatGPT tabs" in bg_js
    assert "Privacy blind spot: incognito ChatGPT tab blocked." in bg_js
    assert "if (nonIncognito.length > 1)" in bg_js
    assert "out.tab_id = tab.id;" in bg_js


def test_chatgpt_content_js_sync_guard_and_missing_composer_via_node() -> None:
    """Invariant: content script aborts with zero Send clicks on missing composer or pre-Send swap."""
    script_path = PROJECT_ROOT / "extensions" / "browser_bridge" / "chatgpt_content.js"
    harness = rf"""
const fs = require('fs');
const vm = require('vm');

function runCase(mode) {{
  let listener = null;
  let sendClicks = 0;
  let pathname = '/';
  let currentComposer = mode === 'missing_composer' ? null : {{
    isConnected: true,
    disabled: false,
    tagName: 'TEXTAREA',
    value: '',
    getAttribute: () => null,
    getBoundingClientRect: () => ({{ width: 100, height: 40 }}),
    focus() {{}},
    dispatchEvent() {{
      if (mode === 'swap_before_send') pathname = '/c/otherconv99999';
    }},
  }};
  const sendBtn = {{
    isConnected: true,
    disabled: false,
    getAttribute: () => null,
    getBoundingClientRect: () => ({{ width: 40, height: 40 }}),
    click() {{ sendClicks += 1; }},
  }};
  const ctx = {{
    window: {{
      location: {{ origin: 'https://chatgpt.com', get pathname() {{ return pathname; }} }},
      getComputedStyle: () => ({{ display: 'block', visibility: 'visible' }}),
      HTMLTextAreaElement: function HTMLTextAreaElement() {{}},
    }},
    document: {{
      title: 'ChatGPT',
      querySelector(sel) {{
        if (sel.includes('prompt-textarea') || sel.includes('contenteditable')) return currentComposer;
        if (sel.includes('send-button') || sel.includes('Send prompt') || sel.includes('Send message')) return sendBtn;
        return null;
      }},
      querySelectorAll() {{ return []; }},
    }},
    Event: function Event(t) {{ this.type = t; }},
    InputEvent: function InputEvent(t) {{ this.type = t; }},
    crypto: require('crypto').webcrypto,
    chrome: {{ runtime: {{ onMessage: {{ addListener(fn) {{ listener = fn; }} }} }} }},
    setTimeout, clearTimeout, Date, console,
  }};
  vm.createContext(ctx);
  vm.runInContext(fs.readFileSync({json.dumps(str(script_path))}, 'utf8'), ctx);
  return new Promise((resolve) => {{
    listener({{ cmd: 'ai_chat.get_active_conversation', params: {{}} }}, null, (ident) => {{
      if (mode === 'missing_composer') {{
        // Force a blank expected destination to verify missing composer returns not_dispatched
        listener({{ cmd: 'ai_chat.submit_prompt', params: {{ text: 'hi', expected_destination: {{ origin: 'https://chatgpt.com', document_nonce: ident.document_nonce, is_blank_new_chat: true, conversation_id: '' }} }} }}, null, (res) => {{
          resolve({{ mode, res, sendClicks }});
        }});
        return;
      }}
      listener({{ cmd: 'ai_chat.submit_prompt', params: {{ text: 'hi', expected_destination: ident }} }}, null, (res) => {{
        resolve({{ mode, res, sendClicks }});
      }});
    }});
  }});
}}

Promise.all([runCase('missing_composer'), runCase('swap_before_send')]).then((results) => {{
  console.log(JSON.stringify(results));
}});
"""
    proc = subprocess.run(["node", "-e", harness], capture_output=True, text=True, check=True, timeout=10)
    results = json.loads(proc.stdout)
    by_mode = {r["mode"]: r for r in results}

    assert by_mode["missing_composer"]["sendClicks"] == 0
    assert by_mode["missing_composer"]["res"]["not_dispatched"] is True

    assert by_mode["swap_before_send"]["sendClicks"] == 0
    assert by_mode["swap_before_send"]["res"]["not_dispatched"] is True
    assert "Aborted before Send" in by_mode["swap_before_send"]["res"]["error"]


# ---------------------------------------------------------------------------
# Phase 6.1 — Destination Isolation & Gateway Contract Hardening Tests
# ---------------------------------------------------------------------------

def _make_blank_ref(tab_id: int = 101, nonce: str = "nonce-blank-1", origin: str = CHATGPT_ORIGIN) -> ConversationRef:
    return ConversationRef(
        conversation_id="",
        title="New chat",
        app="chatgpt",
        origin=origin,
        tab_id=tab_id,
        document_nonce=nonce,
        is_blank_new_chat=True,
    )


def _make_existing_ref(cid: str = "conv-existing-1", tab_id: int = 101, nonce: str = "nonce-old-1", origin: str = CHATGPT_ORIGIN) -> ConversationRef:
    return ConversationRef(
        conversation_id=cid,
        title="Existing",
        app="chatgpt",
        origin=origin,
        tab_id=tab_id,
        document_nonce=nonce,
        is_blank_new_chat=False,
    )


@pytest.mark.parametrize("mode", ["legacy_none", "missing_dest", "missing_cancel"])
def test_phase61_submit_prompt_rejects_incomplete_backend_signature(tmp_path: Path, mode: str) -> None:
    """Invariant: BoundaryGateway refuses to invoke submit_prompt lacking expected_destination or cancel_event."""
    called = {"count": 0}
    ref = _make_existing_ref()

    class _Base:
        def open_app(self, app_name: str) -> bool:
            return True
        def start_new_chat(self, app_name: str) -> bool:
            return True
        def list_conversations(self, app_name: str, query: str) -> list[ConversationRef]:
            return [ref]
        def open_conversation(self, app_name: str, r: ConversationRef) -> bool:
            return True
        def get_active_conversation(self, app_name: str) -> ConversationRef | None:
            return ref
        def get_active_conversation_title(self, app_name: str) -> str:
            return ref.title
        def wait_for_completion(self, app_name: str, timeout_sec: float, *, expected_destination=None):
            raise NotImplementedError
        def verify_message_present(self, app_name: str, text_excerpt: str, *, expected_destination=None) -> bool:
            return False

    if mode == "legacy_none":
        class _Bad(_Base):
            def submit_prompt(self, app_name: str, text: str) -> bool:
                called["count"] += 1
                return True
    elif mode == "missing_dest":
        class _Bad(_Base):
            def submit_prompt(self, app_name: str, text: str, *, cancel_event=None) -> bool:
                called["count"] += 1
                return True
    else:
        class _Bad(_Base):
            def submit_prompt(self, app_name: str, text: str, *, expected_destination=None) -> bool:
                called["count"] += 1
                return True

    audit = AuditStore(tmp_path / "audit.db")
    policy_cfg = load_policies(PROJECT_ROOT / "config" / "policies.yaml")
    privacy = PrivacyGuard(policy_cfg, context_provider=lambda: ForegroundContext("chrome.exe", "ChatGPT"))
    policy = PolicyEngine(policy_cfg, audit, privacy, confirm_callback=lambda *_: _approve_outcome())
    gw = BoundaryGateway(tmp_path, audit, policy=policy, ai_chat_backend=_Bad(), memory_path=tmp_path / "m.json")
    open_res = gw.execute(
        {"operation": "ai_chat.open_conversation", "params": {"app": "chatgpt", "conversation_id": ref.conversation_id, "title": "Existing"}},
        used_llm=False,
    )
    assert open_res["ok"] is True
    bid = open_res["results"]["binding_id"]
    res = gw.execute(
        {"operation": "ai_chat.submit_prompt", "params": {"app": "chatgpt", "binding_id": bid, "prompt": "Test"}},
        used_llm=False,
    )
    assert res["ok"] is False
    assert res["decision"] == "DENY_POLICY"
    assert res["results"]["dispatch_status"] == "NOT_DISPATCHED"
    assert called["count"] == 0


def test_phase61_uninspectable_submit_signature_fails_closed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Invariant: uninspectable submit_prompt signature fails closed with zero calls."""
    import inspect as _inspect

    transport = FakeChatGPTTransport()
    gw, _backend, _audit = _make_gateway(tmp_path, transport)
    bid = gw.execute({"operation": "ai_chat.start_new_chat", "params": {"app": "chatgpt"}}, used_llm=False)["results"]["binding_id"]

    real_sig = _inspect.signature
    def _boom(obj):
        if getattr(obj, "__name__", "") == "submit_prompt":
            raise ValueError("signature unavailable")
        return real_sig(obj)

    monkeypatch.setattr("core.boundary_gateway.inspect.signature", _boom)
    res = gw.execute(
        {"operation": "ai_chat.submit_prompt", "params": {"app": "chatgpt", "binding_id": bid, "prompt": "Test"}},
        used_llm=False,
    )
    assert res["ok"] is False
    assert res["decision"] == "DENY_POLICY"
    assert res["results"]["dispatch_status"] == "NOT_DISPATCHED"
    assert not any(c == "ai_chat.submit_prompt" for c, _ in transport.sent)


def test_phase61_chatgpt_requires_complete_browser_identity() -> None:
    """Invariant: incomplete ChatGPT ConversationRef is rejected even when conversation_id is non-empty."""
    assert BoundaryGateway._is_valid_ai_ref(_make_existing_ref(), "chatgpt") is True
    assert BoundaryGateway._is_valid_ai_ref(_make_blank_ref(), "chatgpt") is True
    assert BoundaryGateway._is_valid_ai_ref(ConversationRef("conv-1", "T", "chatgpt"), "chatgpt") is False
    assert BoundaryGateway._is_valid_ai_ref(_make_existing_ref(origin="https://evil.example"), "chatgpt") is False
    assert BoundaryGateway._is_valid_ai_ref(_make_existing_ref(tab_id=0), "chatgpt") is False
    assert BoundaryGateway._is_valid_ai_ref(_make_existing_ref(nonce=""), "chatgpt") is False


def test_phase61_blank_transition_validation(tmp_path: Path) -> None:
    """Invariant: blank baseline accepts same/new verified blank in same tab, rejects existing/wrong-tab."""
    prev_blank = _make_blank_ref(tab_id=101, nonce="nonce-b1")
    same_blank = _make_blank_ref(tab_id=101, nonce="nonce-b1")
    new_doc_blank = _make_blank_ref(tab_id=101, nonce="nonce-b2")
    existing = _make_existing_ref(cid="conv-switched-999", tab_id=101, nonce="nonce-b1")
    other_tab_blank = _make_blank_ref(tab_id=202, nonce="nonce-b2")

    assert BoundaryGateway._is_new_ai_transition(prev_blank, same_blank, "chatgpt") is True
    assert BoundaryGateway._is_new_ai_transition(prev_blank, new_doc_blank, "chatgpt") is True
    assert BoundaryGateway._is_new_ai_transition(prev_blank, existing, "chatgpt") is False
    assert BoundaryGateway._is_new_ai_transition(prev_blank, other_tab_blank, "chatgpt") is False

    # End-to-end via BoundaryGateway: blank -> existing must NOT mint a binding
    transport = FakeChatGPTTransport()
    transport.active_state = {
        "ok": True, "app": "chatgpt", "origin": CHATGPT_ORIGIN,
        "tab_id": 101, "document_nonce": "nonce-b1",
        "conversation_id": "", "is_blank_new_chat": True, "title": "New chat",
    }
    transport.next_active_after_new = {
        "ok": True, "app": "chatgpt", "origin": CHATGPT_ORIGIN,
        "tab_id": 101, "document_nonce": "nonce-b1",
        "conversation_id": "conv-hijack-123", "is_blank_new_chat": False, "title": "Old",
    }
    gw, _backend, _audit = _make_gateway(tmp_path, transport)
    res = gw.execute({"operation": "ai_chat.start_new_chat", "params": {"app": "chatgpt"}}, used_llm=False)
    assert res["ok"] is False
    assert gw._bound_ai_convs == {}


def test_phase61_post_submit_destination_propagation_and_readback_binding(tmp_path: Path) -> None:
    """Invariant: submit returns post-submit destination identity; readback requires explicit destination."""
    transport = FakeChatGPTTransport()
    # Simulate ChatGPT assigning a conversation_id after the first message in the same document.
    transport.submit_response = {
        "ok": True,
        "submitted": True,
        "verified": True,
        "origin": CHATGPT_ORIGIN,
        "tab_id": 101,
        "document_nonce": "nonce-new-002",
        "conversation_id": "conv-assigned-777",
        "is_blank_new_chat": False,
        "title": "TCP Chat",
    }
    gw, backend, _audit = _make_gateway(tmp_path, transport)
    bid = gw.execute({"operation": "ai_chat.start_new_chat", "params": {"app": "chatgpt"}}, used_llm=False)["results"]["binding_id"]
    sub_res = gw.execute(
        {"operation": "ai_chat.submit_prompt", "params": {"app": "chatgpt", "binding_id": bid, "prompt": "Explain TCP."}},
        used_llm=False,
    )
    assert sub_res["ok"] is True
    dest = sub_res["results"]["destination"]
    assert dest["conversation_id"] == "conv-assigned-777"
    assert dest["tab_id"] == 101
    assert dest["document_nonce"] == "nonce-new-002"
    assert dest["is_blank_new_chat"] is False

    # Missing expected_destination MUST fail closed on both readback methods.
    with pytest.raises(ValueError, match="expected_destination"):
        backend.wait_for_completion("chatgpt", timeout_sec=5.0)
    with pytest.raises(ValueError, match="expected_destination"):
        backend.verify_message_present("chatgpt", "Explain TCP")

    dest_ref = ConversationRef(**dest)
    gen = backend.wait_for_completion("chatgpt", timeout_sec=5.0, expected_destination=dest_ref)
    assert gen.completed is True
    assert backend.verify_message_present("chatgpt", "Explain TCP", expected_destination=dest_ref) is True

    # Confirm exact expected_destination was transmitted for both readback commands.
    wait_calls = [p for c, p in transport.sent if c == "ai_chat.wait_for_completion"]
    verify_calls = [p for c, p in transport.sent if c == "ai_chat.verify_message_present"]
    assert wait_calls[-1]["expected_destination"]["conversation_id"] == "conv-assigned-777"
    assert wait_calls[-1]["expected_destination"]["tab_id"] == 101
    assert verify_calls[-1]["expected_destination"]["document_nonce"] == "nonce-new-002"


def test_phase61_background_js_requires_explicit_tab_for_bound_commands() -> None:
    """Invariant: MV3 service worker never falls back to another tab for bound readback/submit commands."""
    bg_js = (PROJECT_ROOT / "extensions" / "browser_bridge" / "background.js").read_text(encoding="utf-8")
    assert "CHATGPT_BOUND_COMMANDS" in bg_js
    assert '"ai_chat.submit_prompt"' in bg_js
    assert '"ai_chat.wait_for_completion"' in bg_js
    assert '"ai_chat.verify_message_present"' in bg_js
    assert "requires an explicit positive expected_destination.tab_id" in bg_js


def test_phase61_content_js_readback_isolation_and_no_leakage_via_node() -> None:
    """Invariant: wait_for_completion & verify_message_present abort with zero text leakage on mismatch."""
    script_path = PROJECT_ROOT / "extensions" / "browser_bridge" / "chatgpt_content.js"
    harness = rf"""
const fs = require('fs');
const vm = require('vm');

function makeEnv(initialPath, assistantText, onPoll) {{
  let listener = null;
  let pathname = initialPath;
  let polls = 0;
  const ctx = {{
    window: {{
      location: {{ origin: 'https://chatgpt.com', get pathname() {{ return pathname; }} }},
      getComputedStyle: () => ({{ display: 'block', visibility: 'visible' }}),
      HTMLTextAreaElement: function HTMLTextAreaElement() {{}},
    }},
    document: {{
      title: 'ChatGPT',
      querySelector() {{ return null; }},
      querySelectorAll(sel) {{
        if (sel.includes('assistant') || sel === '[data-message-author-role]') {{
          if (onPoll) {{
            polls += 1;
            const next = onPoll(polls);
            if (next) pathname = next;
          }}
          return [{{ innerText: assistantText }}];
        }}
        return [];
      }},
    }},
    Event: function Event(t) {{ this.type = t; }},
    InputEvent: function InputEvent(t) {{ this.type = t; }},
    crypto: require('crypto').webcrypto,
    chrome: {{ runtime: {{ onMessage: {{ addListener(fn) {{ listener = fn; }} }} }} }},
    setTimeout, clearTimeout, Date, console,
  }};
  vm.createContext(ctx);
  vm.runInContext(fs.readFileSync({json.dumps(str(script_path))}, 'utf8'), ctx);
  return (cmd, params) => new Promise((resolve) => listener({{ cmd, params }}, null, resolve));
}}

(async () => {{
  const send1 = makeEnv('/c/convA123456', 'SECRET-FROM-TAB-A');
  const ident1 = await send1('ai_chat.get_active_conversation', {{}});
  const missingDest = await send1('ai_chat.wait_for_completion', {{ timeout_sec: 1 }});
  const wrongVerify = await send1('ai_chat.verify_message_present', {{
    text_excerpt: 'SECRET',
    expected_destination: {{ origin: 'https://chatgpt.com', document_nonce: 'wrong-nonce', conversation_id: 'convA123456', is_blank_new_chat: false }},
  }});

  // Switch conversation during wait_for_completion polling
  const send2 = makeEnv('/c/convA123456', 'SECRET-LEAK-CHECK', (p) => (p >= 1 ? '/c/convB999999' : null));
  const ident2 = await send2('ai_chat.get_active_conversation', {{}});
  const switched = await send2('ai_chat.wait_for_completion', {{ timeout_sec: 2, expected_destination: ident2 }});

  console.log(JSON.stringify({{ missingDest, wrongVerify, switched }}));
}})();
"""
    proc = subprocess.run(["node", "-e", harness], capture_output=True, text=True, check=True, timeout=10)
    data = json.loads(proc.stdout)

    assert data["missingDest"]["ok"] is False
    assert data["missingDest"]["response_text"] == ""
    assert data["wrongVerify"]["ok"] is False
    assert data["wrongVerify"]["present"] is False
    assert data["switched"]["ok"] is False
    assert data["switched"]["response_text"] == ""
    assert "SECRET-LEAK-CHECK" not in json.dumps(data["switched"])


# ---------------------------------------------------------------------------
# Phase 6.2 — Structured SubmissionResult & Blank-Chat Readback Closure Tests
# ---------------------------------------------------------------------------

def test_phase62_bare_true_and_missing_or_invalid_destination_are_uncertain(tmp_path: Path) -> None:
    """Invariant: submit_prompt returning bare True, destination=None, or invalid dest -> UNCERTAIN (never COMPLETED)."""
    from skills.ai_chat_bridge import SubmissionResult

    ref = _make_existing_ref()

    for label, ret_val in [
        ("bare_true", True),
        ("ok_int_1", SubmissionResult(ok=1, destination=ref)),  # type: ignore[arg-type]
        ("ok_str_yes", SubmissionResult(ok="yes", destination=ref)),  # type: ignore[arg-type]
        ("ok_false", SubmissionResult(ok=False, destination=ref)),
        ("dest_none", SubmissionResult(ok=True, destination=None)),
        ("dest_blank", SubmissionResult(ok=True, destination=_make_blank_ref(tab_id=101, nonce="nonce-old-1"))),
        ("dest_wrong_cid", SubmissionResult(ok=True, destination=_make_existing_ref(cid="conv-other-999", tab_id=101, nonce="nonce-old-1"))),
        ("dest_wrong_nonce", SubmissionResult(ok=True, destination=_make_existing_ref(cid=ref.conversation_id, tab_id=101, nonce="nonce-swap"))),
    ]:
        calls = {"submit": 0}

        class _MockAI:
            def open_app(self, app_name: str) -> bool:
                return True
            def start_new_chat(self, app_name: str) -> bool:
                return True
            def list_conversations(self, app_name: str, query: str):
                return [ref]
            def open_conversation(self, app_name: str, r: ConversationRef) -> bool:
                return True
            def get_active_conversation(self, app_name: str):
                return ref
            def get_active_conversation_title(self, app_name: str) -> str:
                return ref.title
            def submit_prompt(self, app_name: str, text: str, *, expected_destination=None, cancel_event=None):
                calls["submit"] += 1
                return ret_val
            def wait_for_completion(self, app_name: str, timeout_sec: float, *, expected_destination=None):
                raise AssertionError("should not be called")
            def verify_message_present(self, app_name: str, text_excerpt: str, *, expected_destination=None) -> bool:
                return False

        sub_dir = tmp_path / label
        audit = AuditStore(sub_dir / "audit.db")
        policy_cfg = load_policies(PROJECT_ROOT / "config" / "policies.yaml")
        privacy = PrivacyGuard(policy_cfg, context_provider=lambda: ForegroundContext("chrome.exe", "ChatGPT"))
        policy = PolicyEngine(policy_cfg, audit, privacy, confirm_callback=lambda *_: _approve_outcome())
        gw = BoundaryGateway(sub_dir, audit, policy=policy, ai_chat_backend=_MockAI(), memory_path=sub_dir / "m.json")
        bid = gw.execute(
            {"operation": "ai_chat.open_conversation", "params": {"app": "chatgpt", "conversation_id": ref.conversation_id, "title": "Existing"}},
            used_llm=False,
        )["results"]["binding_id"]
        res = gw.execute(
            {"operation": "ai_chat.submit_prompt", "params": {"app": "chatgpt", "binding_id": bid, "prompt": "Hello"}},
            used_llm=False,
        )
        assert res["ok"] is False, label
        assert res["decision"] == "UNCERTAIN", label
        assert res["results"]["dispatch_status"] == "UNCERTAIN", label
        assert "destination" not in res["results"], label
        assert calls["submit"] == 1, label


def test_phase62_blank_chat_remains_blank_after_send_is_uncertain(tmp_path: Path) -> None:
    """Invariant: if ChatGPT never assigns a concrete conversation_id after Send, return UNCERTAIN."""
    transport = FakeChatGPTTransport()
    transport.submit_response = {
        "ok": True,
        "submitted": True,
        "verified": True,
        "origin": CHATGPT_ORIGIN,
        "tab_id": 101,
        "document_nonce": "nonce-new-002",
        "conversation_id": "",
        "is_blank_new_chat": True,
        "title": "New chat",
    }
    gw, _backend, _audit = _make_gateway(tmp_path, transport)
    bid = gw.execute({"operation": "ai_chat.start_new_chat", "params": {"app": "chatgpt"}}, used_llm=False)["results"]["binding_id"]
    res = gw.execute(
        {"operation": "ai_chat.submit_prompt", "params": {"app": "chatgpt", "binding_id": bid, "prompt": "Hello"}},
        used_llm=False,
    )
    assert res["ok"] is False
    assert res["decision"] == "UNCERTAIN"
    assert res["results"]["dispatch_status"] == "UNCERTAIN"


def test_phase62_readback_rejects_blank_destination() -> None:
    """Invariant: blank destination can never authorize wait_for_completion or verify_message_present."""
    transport = FakeChatGPTTransport()
    backend = BrowserChatGPTBackend(transport)
    blank = _make_blank_ref()
    with pytest.raises(ValueError, match="non-blank"):
        backend.wait_for_completion("chatgpt", timeout_sec=5.0, expected_destination=blank)
    with pytest.raises(ValueError, match="non-blank"):
        backend.verify_message_present("chatgpt", "hello", expected_destination=blank)
    assert not any(c in ("ai_chat.wait_for_completion", "ai_chat.verify_message_present") for c, _ in transport.sent)


def test_phase62_content_js_rejects_blank_readback_and_nonce_swap_via_node() -> None:
    """Invariant: chatgpt_content.js rejects blank expected destination and aborts on nonce/conversation swap."""
    script_path = PROJECT_ROOT / "extensions" / "browser_bridge" / "chatgpt_content.js"
    harness = rf"""
const fs = require('fs');
const vm = require('vm');

function makeEnv(initialPath, assistantText) {{
  let listener = null;
  let pathname = initialPath;
  const ctx = {{
    window: {{
      location: {{ origin: 'https://chatgpt.com', get pathname() {{ return pathname; }} }},
      getComputedStyle: () => ({{ display: 'block', visibility: 'visible' }}),
      HTMLTextAreaElement: function HTMLTextAreaElement() {{}},
    }},
    document: {{
      title: 'ChatGPT',
      querySelector() {{ return null; }},
      querySelectorAll(sel) {{
        if (sel.includes('assistant') || sel === '[data-message-author-role]') {{
          return [{{ innerText: assistantText }}];
        }}
        return [];
      }},
    }},
    Event: function Event(t) {{ this.type = t; }},
    InputEvent: function InputEvent(t) {{ this.type = t; }},
    crypto: require('crypto').webcrypto,
    chrome: {{ runtime: {{ onMessage: {{ addListener(fn) {{ listener = fn; }} }} }} }},
    setTimeout, clearTimeout, Date, console,
  }};
  vm.createContext(ctx);
  vm.runInContext(fs.readFileSync({json.dumps(str(script_path))}, 'utf8'), ctx);
  return (cmd, params) => new Promise((resolve) => listener({{ cmd, params }}, null, resolve));
}}

(async () => {{
  const send = makeEnv('/c/convA123456', 'SECRET-BLANK-WILDCARD');
  const ident = await send('ai_chat.get_active_conversation', {{}});
  const blankWait = await send('ai_chat.wait_for_completion', {{
    timeout_sec: 1,
    expected_destination: {{ origin: 'https://chatgpt.com', document_nonce: ident.document_nonce, conversation_id: '', is_blank_new_chat: true }},
  }});
  const blankVerify = await send('ai_chat.verify_message_present', {{
    text_excerpt: 'SECRET',
    expected_destination: {{ origin: 'https://chatgpt.com', document_nonce: ident.document_nonce, conversation_id: '', is_blank_new_chat: true }},
  }});
  const badNonceWait = await send('ai_chat.wait_for_completion', {{
    timeout_sec: 1,
    expected_destination: {{ origin: 'https://chatgpt.com', document_nonce: 'stale-nonce', conversation_id: 'convA123456', is_blank_new_chat: false }},
  }});
  console.log(JSON.stringify({{ blankWait, blankVerify, badNonceWait }}));
}})();
"""
    proc = subprocess.run(["node", "-e", harness], capture_output=True, text=True, check=True, timeout=10)
    data = json.loads(proc.stdout)

    assert data["blankWait"]["ok"] is False
    assert data["blankWait"]["response_text"] == ""
    assert data["blankVerify"]["ok"] is False
    assert data["blankVerify"]["present"] is False
    assert data["badNonceWait"]["ok"] is False
    assert data["badNonceWait"]["response_text"] == ""
    assert "SECRET-BLANK-WILDCARD" not in json.dumps(data)


def test_phase63_valid_structured_submission_result_succeeds(tmp_path: Path) -> None:
    """Invariant: exact SubmissionResult(ok=True, destination=valid_ref) succeeds and returns destination."""
    from skills.ai_chat_bridge import SubmissionResult

    ref = _make_existing_ref()

    class _ValidAI:
        def open_app(self, app_name: str) -> bool:
            return True
        def start_new_chat(self, app_name: str) -> bool:
            return True
        def list_conversations(self, app_name: str, query: str):
            return [ref]
        def open_conversation(self, app_name: str, r: ConversationRef) -> bool:
            return True
        def get_active_conversation(self, app_name: str):
            return ref
        def get_active_conversation_title(self, app_name: str) -> str:
            return ref.title
        def submit_prompt(self, app_name: str, text: str, *, expected_destination=None, cancel_event=None):
            return SubmissionResult(ok=True, destination=ref)
        def wait_for_completion(self, app_name: str, timeout_sec: float, *, expected_destination=None):
            raise AssertionError("not used")
        def verify_message_present(self, app_name: str, text_excerpt: str, *, expected_destination=None) -> bool:
            return True

    audit = AuditStore(tmp_path / "audit.db")
    policy_cfg = load_policies(PROJECT_ROOT / "config" / "policies.yaml")
    privacy = PrivacyGuard(policy_cfg, context_provider=lambda: ForegroundContext("chrome.exe", "ChatGPT"))
    policy = PolicyEngine(policy_cfg, audit, privacy, confirm_callback=lambda *_: _approve_outcome())
    gw = BoundaryGateway(tmp_path, audit, policy=policy, ai_chat_backend=_ValidAI(), memory_path=tmp_path / "m.json")
    bid = gw.execute(
        {"operation": "ai_chat.open_conversation", "params": {"app": "chatgpt", "conversation_id": ref.conversation_id, "title": "Existing"}},
        used_llm=False,
    )["results"]["binding_id"]
    res = gw.execute(
        {"operation": "ai_chat.submit_prompt", "params": {"app": "chatgpt", "binding_id": bid, "prompt": "Hello"}},
        used_llm=False,
    )
    assert res["ok"] is True
    assert res["results"]["dispatch_status"] == "COMPLETED"
    assert res["results"]["destination"]["conversation_id"] == ref.conversation_id
    assert res["results"]["destination"]["tab_id"] == ref.tab_id
    assert res["results"]["destination"]["document_nonce"] == ref.document_nonce
    assert res["results"]["destination"]["is_blank_new_chat"] is False
