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
            "document_nonce": "nonce-new-002",
            "conversation_id": "",
            "is_blank_new_chat": True,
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
