"""Phase 7.3 regression tests for read-only ChatGPT identity & DOM inspection."""
from __future__ import annotations

import json
import subprocess
from typing import Any

import pytest

from core.config_loader import BrowserBridgeSettings, load_policies
from core.daemon import AgentDaemon
from core.native_host import ALLOWED_NATIVE_COMMANDS
from core.paths import PROJECT_ROOT
from core.policy_engine import PolicyEngine
from core.privacy_guard import ForegroundContext, PrivacyGuard
from core.storage import AuditStore
from skills.browser_bridge import ALLOWED_BRIDGE_COMMANDS, BrowserBridgeSkill


class _FakeReadOnlyTransport:
    def __init__(self, *, connected: bool = True, responses: dict[str, Any] | None = None) -> None:
        self._connected = connected
        self._responses: dict[str, Any] = responses if responses is not None else {
            "ai_chat.get_active_conversation": {
                "ok": True,
                "origin": "https://chatgpt.com",
                "tab_id": 42,
                "document_nonce": "nonce-secret-should-not-print",
                "is_blank_new_chat": False,
            },
            "ai_chat.list_conversations": {
                "ok": True,
                "origin": "https://chatgpt.com",
                "tab_id": 42,
                "conversation_count": 2,
            },
            "ai_chat.inspect_dom": {
                "ok": True,
                "origin": "https://chatgpt.com",
                "tab_id": 42,
                "document_nonce": "nonce-secret-should-not-print",
                "selectors": {
                    "prompt_textarea": True,
                    "send_button": True,
                    "message_author_role": True,
                    "sidebar_links": True,
                },
                "sidebar_link_count": 2,
            },
        }
        self.calls: list[tuple[str, dict[str, Any], float | None]] = []

    @property
    def is_connected(self) -> bool:
        return self._connected

    def send_command(
        self,
        cmd: str,
        params: dict[str, Any],
        timeout_sec: float | None = None,
        cancel_event=None,
    ) -> dict[str, Any]:
        self.calls.append((cmd, dict(params), timeout_sec))
        val = self._responses.get(cmd, {"ok": False, "error": f"No mock for {cmd}"})
        if isinstance(val, Exception):
            raise val
        return val


def _make_skill(transport: _FakeReadOnlyTransport) -> BrowserBridgeSkill:
    cfg = load_policies(PROJECT_ROOT / "config" / "policies.yaml")
    audit = AuditStore(":memory:")
    privacy = PrivacyGuard(cfg, context_provider=lambda: ForegroundContext("chrome.exe", "ChatGPT"))
    policy = PolicyEngine(cfg, audit, privacy)
    settings = BrowserBridgeSettings(enabled=True, port=0)
    return BrowserBridgeSkill(policy=policy, settings=settings, transport=transport)


def test_allowlists_include_inspect_dom_consistently() -> None:
    ext_dir = PROJECT_ROOT / "extensions" / "browser_bridge"
    bg_js = (ext_dir / "background.js").read_text(encoding="utf-8")
    cg_js = (ext_dir / "chatgpt_content.js").read_text(encoding="utf-8")
    assert "ai_chat.inspect_dom" in ALLOWED_NATIVE_COMMANDS
    assert "ai_chat.inspect_dom" in ALLOWED_BRIDGE_COMMANDS
    assert '"ai_chat.inspect_dom"' in bg_js
    assert '"ai_chat.inspect_dom"' in cg_js


def test_readonly_check_valid_existing_conversation_and_no_leakage() -> None:
    t = _FakeReadOnlyTransport()
    skill = _make_skill(t)
    ok, report = skill.chatgpt_readonly_check()
    assert ok is True
    assert "Native Messaging connected: True" in report
    assert "Origin valid (https://chatgpt.com): True" in report
    assert "Tab ID valid: True (42)" in report
    assert "Document nonce present: True" in report
    assert "Conversation state: existing-conversation" in report
    assert "Conversation listing count: 2" in report
    assert "#prompt-textarea: True" in report
    assert 'button[data-testid="send-button"]: True' in report
    assert "[data-message-author-role]: True" in report
    assert 'nav a[href*="/c/"]: True (count=2)' in report

    # Zero leakage of titles, IDs, or nonce values
    assert "SECRET CONVERSATION TITLE" not in report
    assert "PRIVATE TITLE 1" not in report
    assert "nonce-secret-should-not-print" not in report
    assert "conv-abc-123456" not in report

    # Exact commands, params (summary_only=True, count_only=True, pinned tab_id), timeouts, and zero submit/navigation calls
    assert t.calls == [
        ("ai_chat.get_active_conversation", {"app": "chatgpt", "identity_summary_only": True}, 10.0),
        ("ai_chat.list_conversations", {"app": "chatgpt", "query": "", "count_only": True, "tab_id": 42}, 10.0),
        ("ai_chat.inspect_dom", {"app": "chatgpt", "tab_id": 42}, 10.0),
    ]


def test_readonly_check_blank_new_chat_and_empty_listing() -> None:
    t = _FakeReadOnlyTransport()
    t._responses["ai_chat.get_active_conversation"] = {
        "ok": True,
        "origin": "https://chatgpt.com",
        "tab_id": 7,
        "document_nonce": "nonce-blank-1",
        "is_blank_new_chat": True,
    }
    t._responses["ai_chat.list_conversations"] = {
        "ok": True,
        "origin": "https://chatgpt.com",
        "tab_id": 7,
        "conversation_count": 0,
    }
    t._responses["ai_chat.inspect_dom"] = {
        "ok": True,
        "origin": "https://chatgpt.com",
        "tab_id": 7,
        "document_nonce": "nonce-blank-1",
        "selectors": {
            "prompt_textarea": True,
            "send_button": False,
            "message_author_role": False,
            "sidebar_links": False,
        },
        "sidebar_link_count": 0,
    }
    ok, report = _make_skill(t).chatgpt_readonly_check()
    assert ok is True
    assert "Conversation state: blank-new-chat" in report
    assert "Conversation listing count: 0" in report
    assert 'button[data-testid="send-button"]: False' in report


@pytest.mark.parametrize(
    "bad_ident",
    [
        {"ok": True, "origin": "https://chatgpt.com", "tab_id": 0, "document_nonce": "n", "is_blank_new_chat": False},
        {"ok": True, "origin": "https://chatgpt.com", "tab_id": 5, "document_nonce": "", "is_blank_new_chat": False},
        {"ok": True, "origin": "https://evil.example", "tab_id": 5, "document_nonce": "n", "is_blank_new_chat": False},
        {"ok": False, "error": "Ambiguous ChatGPT tabs: found 2 open tabs."},
    ],
)
def test_readonly_check_fails_closed_on_bad_identity_or_ambiguity(bad_ident: dict[str, Any]) -> None:
    t = _FakeReadOnlyTransport()
    t._responses["ai_chat.get_active_conversation"] = bad_ident
    ok, report = _make_skill(t).chatgpt_readonly_check()
    assert ok is False
    assert "FAILED" in report
    assert not any(c in ("ai_chat.list_conversations", "ai_chat.inspect_dom") for c, _, _ in t.calls)


def test_readonly_check_disconnected_and_failed_response() -> None:
    t_off = _FakeReadOnlyTransport(connected=False)
    ok_off, rep_off = _make_skill(t_off).chatgpt_readonly_check()
    assert ok_off is False
    assert "not connected" in rep_off.lower()
    assert t_off.calls == []

    t_err = _FakeReadOnlyTransport(connected=True)
    t_err._responses["ai_chat.inspect_dom"] = RuntimeError("Bridge timeout token=secretval999")
    ok_err, rep_err = _make_skill(t_err).chatgpt_readonly_check()
    assert ok_err is False
    assert "secretval999" not in rep_err


def test_daemon_chatgpt_readonly_check_cli_and_help() -> None:
    t = _FakeReadOnlyTransport()
    daemon = AgentDaemon(
        settings_path=PROJECT_ROOT / "config" / "settings.yaml",
        policies_path=PROJECT_ROOT / "config" / "policies.yaml",
        confirm_callback=lambda *_: False,
        browser_transport=t,
    )
    try:
        assert "chatgpt-readonly-check" in daemon.handle_command("help")
        out = daemon.handle_command("chatgpt-readonly-check")
        assert "Status: OK (read-only verification passed; zero prompts submitted)" in out
        schemas = set(daemon.boundary_gateway._schemas.keys())
        assert not any(n.startswith("ai_chat.") for n in schemas)
        assert not any(n.startswith("instagram.") for n in schemas)
    finally:
        daemon.shutdown()


def test_chatgpt_content_js_inspect_dom_via_node() -> None:
    script_path = PROJECT_ROOT / "extensions" / "browser_bridge" / "chatgpt_content.js"
    harness = rf"""
const fs = require('fs');
const vm = require('vm');
function runCase(matchSel) {{
  let listener = null;
  const visibleComposer = {{
    isConnected: true,
    disabled: false,
    getAttribute: () => null,
    getBoundingClientRect: () => ({{ width: 200, height: 40 }}),
  }};
  const ctx = {{
    window: {{
      location: {{ origin: 'https://chatgpt.com', pathname: '/c/convTest12345' }},
      getComputedStyle: () => ({{ display: 'block', visibility: 'visible' }}),
      HTMLTextAreaElement: function HTMLTextAreaElement() {{}},
    }},
    document: {{
      title: 'SECRET PAGE TITLE',
      querySelector(sel) {{
        if (sel === matchSel) return visibleComposer;
        if (sel === '[data-message-author-role]') return {{ innerText: 'SECRET MESSAGE BODY' }};
        return null;
      }},
      querySelectorAll(sel) {{
        if (sel === 'nav a[href*="/c/"]') return Array.from({{ length: 65 }}, (_, i) => ({{ textContent: 'PRIVATE-' + i }}));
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
  return new Promise((resolve) => {{
    listener({{ cmd: 'ai_chat.inspect_dom', params: {{}} }}, null, resolve);
  }});
}}
Promise.all([runCase('#prompt-textarea'), runCase('main [contenteditable="true"]')]).then(([legacy, ce]) => {{
  console.log(JSON.stringify({{ legacy, ce }}));
}});
"""
    proc = subprocess.run(["node", "-e", harness], capture_output=True, text=True, check=True, timeout=10)
    both = json.loads(proc.stdout)
    for key in ("legacy", "ce"):
        data = both[key]
        assert data["ok"] is True
        assert data["origin"] == "https://chatgpt.com"
        assert data["selectors"] == {
            "prompt_textarea": True,
            "send_button": False,
            "message_author_role": True,
            "sidebar_links": True,
        }
        assert data["sidebar_link_count"] == 50  # bounded
        dumped = json.dumps(data)
        assert "SECRET MESSAGE BODY" not in dumped
        assert "SECRET PAGE TITLE" not in dumped
        assert "PRIVATE-" not in dumped


# ---------------------------------------------------------------------------
# Phase 7.3.1 — Tab-Bound DOM Inspection & Identity Continuity Tests
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "label,mutation",
    [
        ("diff_tab_id", {"tab_id": 999}),
        ("diff_nonce", {"document_nonce": "nonce-replaced-xyz"}),
        ("missing_nonce", {"document_nonce": ""}),
        ("bad_origin", {"origin": "https://other.example"}),
        ("missing_selector_key", {"selectors": {"prompt_textarea": True}}),
        ("non_bool_selector", {"selectors": {"prompt_textarea": 1, "send_button": True, "message_author_role": True, "sidebar_links": True}}),
        ("negative_sidebar_count", {"sidebar_link_count": -1}),
        ("bool_sidebar_count", {"sidebar_link_count": True}),
    ],
)
def test_phase731_dom_continuity_and_schema_failures(label: str, mutation: dict[str, Any]) -> None:
    t = _FakeReadOnlyTransport()
    t._responses["ai_chat.inspect_dom"] = {**t._responses["ai_chat.inspect_dom"], **mutation}
    ok, report = _make_skill(t).chatgpt_readonly_check()
    assert ok is False, label
    assert "FAILED" in report, label
    assert "nonce-secret-should-not-print" not in report
    assert "nonce-replaced-xyz" not in report
    assert "conv-abc-123456" not in report


def test_phase731_sidebar_count_is_capped_at_50() -> None:
    t = _FakeReadOnlyTransport()
    t._responses["ai_chat.inspect_dom"]["sidebar_link_count"] = 123
    ok, report = _make_skill(t).chatgpt_readonly_check()
    assert ok is True
    assert "(count=50)" in report


def test_phase731_background_js_resolve_chatgpt_tab_via_node() -> None:
    bg_path = PROJECT_ROOT / "extensions" / "browser_bridge" / "background.js"
    harness = rf"""
const fs = require('fs');
const vm = require('vm');
let tabs = [];
const ctx = {{
  chrome: {{
    runtime: {{
      onStartup: {{ addListener() {{}} }},
      onInstalled: {{ addListener() {{}} }},
      connectNative() {{ return {{ onMessage: {{ addListener() {{}} }}, onDisconnect: {{ addListener() {{}} }}, postMessage() {{}} }}; }},
      lastError: null,
    }},
    tabs: {{
      async query() {{ return tabs; }},
      async create() {{ throw new Error('must not create tab'); }},
      async update() {{}},
    }},
    alarms: {{ create() {{}}, onAlarm: {{ addListener() {{}} }} }},
  }},
  setTimeout, clearTimeout, setInterval: () => 0, clearInterval: () => {{}}, Date, console,
}};
vm.createContext(ctx);
vm.runInContext(fs.readFileSync({json.dumps(str(bg_path))}, 'utf8'), ctx);

(async () => {{
  tabs = [
    {{ id: 11, url: 'https://chatgpt.com/c/aaa', incognito: false }},
    {{ id: 22, url: 'https://chatgpt.com/c/bbb', incognito: false }},
    {{ id: 33, url: 'https://chatgpt.com/c/inc', incognito: true }},
  ];
  const exact = await ctx.resolveChatGPTTab('ai_chat.inspect_dom', {{ app: 'chatgpt', tab_id: 22 }});
  const missing = await ctx.resolveChatGPTTab('ai_chat.inspect_dom', {{ app: 'chatgpt' }});
  const stale = await ctx.resolveChatGPTTab('ai_chat.inspect_dom', {{ app: 'chatgpt', tab_id: 99 }});
  const incog = await ctx.resolveChatGPTTab('ai_chat.inspect_dom', {{ app: 'chatgpt', tab_id: 33 }});
  tabs = [{{ id: 11, url: 'https://chatgpt.com/c/aaa', incognito: false }}];
  const noFallback = await ctx.resolveChatGPTTab('ai_chat.inspect_dom', {{ app: 'chatgpt', tab_id: 99 }});
  console.log(JSON.stringify({{ exact, missing, stale, incog, noFallback }}));
}})();
"""
    proc = subprocess.run(["node", "-e", harness], capture_output=True, text=True, check=True, timeout=10)
    data = json.loads(proc.stdout)

    assert data["exact"]["tab"]["id"] == 22
    assert data["missing"]["tab"] is None
    assert "requires an explicit positive expected_destination.tab_id" in data["missing"]["error"]
    assert data["stale"]["tab"] is None
    assert data["incog"]["tab"] is None
    assert data["incog"]["blindSpot"] is True
    assert data["noFallback"]["tab"] is None


# ---------------------------------------------------------------------------
# Phase 7.3.2 — Strictly Count-Only Conversation Diagnostics Tests
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "label,bad_list",
    [
        ("wrong_tab_id", {"ok": True, "origin": "https://chatgpt.com", "tab_id": 999, "conversation_count": 2}),
        ("wrong_origin", {"ok": True, "origin": "https://evil.example", "tab_id": 42, "conversation_count": 2}),
        ("missing_count", {"ok": True, "origin": "https://chatgpt.com", "tab_id": 42}),
        ("negative_count", {"ok": True, "origin": "https://chatgpt.com", "tab_id": 42, "conversation_count": -1}),
        ("bool_count", {"ok": True, "origin": "https://chatgpt.com", "tab_id": 42, "conversation_count": True}),
        ("float_count", {"ok": True, "origin": "https://chatgpt.com", "tab_id": 42, "conversation_count": 2.5}),
        ("str_count", {"ok": True, "origin": "https://chatgpt.com", "tab_id": 42, "conversation_count": "2"}),
        ("over_limit", {"ok": True, "origin": "https://chatgpt.com", "tab_id": 42, "conversation_count": 51}),
        ("has_conversations", {"ok": True, "origin": "https://chatgpt.com", "tab_id": 42, "conversation_count": 1, "conversations": []}),
        ("has_conversation_id", {"ok": True, "origin": "https://chatgpt.com", "tab_id": 42, "conversation_count": 1, "conversation_id": "conv-leak"}),
        ("has_title", {"ok": True, "origin": "https://chatgpt.com", "tab_id": 42, "conversation_count": 1, "title": "LEAK"}),
        ("has_nonce", {"ok": True, "origin": "https://chatgpt.com", "tab_id": 42, "conversation_count": 1, "document_nonce": "nonce-leak"}),
    ],
)
def test_phase732_count_only_rejects_bad_or_leaky_list_responses(label: str, bad_list: dict[str, Any]) -> None:
    t = _FakeReadOnlyTransport()
    t._responses["ai_chat.list_conversations"] = bad_list
    ok, report = _make_skill(t).chatgpt_readonly_check()
    assert ok is False, label
    assert "FAILED" in report, label
    assert "conv-leak" not in report
    assert "LEAK" not in report
    assert "nonce-leak" not in report
    assert not any(c == "ai_chat.inspect_dom" for c, _, _ in t.calls), label


def test_phase732_content_js_count_only_never_reads_text_content_via_node() -> None:
    script_path = PROJECT_ROOT / "extensions" / "browser_bridge" / "chatgpt_content.js"
    harness = rf"""
const fs = require('fs');
const vm = require('vm');
let listener = null;
function makeLink(href) {{
  return {{
    getAttribute(name) {{ return name === 'href' ? href : null; }},
    get textContent() {{ throw new Error('MUST NOT READ textContent in count_only mode'); }},
  }};
}}
const links = [
  makeLink('/c/secretConv0001'),
  makeLink('/c/secretConv0001'),  // duplicate
  makeLink('/c/secretConv0002?ref=sidebar'),
  makeLink('/invalid-short'),
];
const ctx = {{
  window: {{
    location: {{ origin: 'https://chatgpt.com', pathname: '/c/secretConv0001' }},
    getComputedStyle: () => ({{ display: 'block', visibility: 'visible' }}),
    HTMLTextAreaElement: function HTMLTextAreaElement() {{}},
  }},
  document: {{
    title: 'SECRET TITLE',
    querySelector() {{ return null; }},
    querySelectorAll(sel) {{
      if (sel === 'nav a[href*="/c/"]') return links;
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
listener({{ cmd: 'ai_chat.list_conversations', params: {{ app: 'chatgpt', query: '', count_only: true }} }}, null, (res) => {{
  console.log(JSON.stringify(res));
}});
"""
    proc = subprocess.run(["node", "-e", harness], capture_output=True, text=True, check=True, timeout=10)
    data = json.loads(proc.stdout)
    assert data == {"ok": True, "conversation_count": 2}
    dumped = json.dumps(data)
    assert "secretConv" not in dumped
    assert "SECRET TITLE" not in dumped
    assert "document_nonce" not in dumped


def test_phase732_background_js_count_only_attaches_only_tab_and_origin_via_node() -> None:
    bg_path = PROJECT_ROOT / "extensions" / "browser_bridge" / "background.js"
    harness = rf"""
const fs = require('fs');
const vm = require('vm');
let posted = null;
const ctx = {{
  chrome: {{
    runtime: {{
      onStartup: {{ addListener() {{}} }},
      onInstalled: {{ addListener() {{}} }},
      connectNative() {{
        return {{
          onMessage: {{ addListener() {{}} }},
          onDisconnect: {{ addListener() {{}} }},
          postMessage(m) {{ posted = m; }},
        }};
      }},
      lastError: null,
    }},
    tabs: {{
      async query() {{ return [{{ id: 42, url: 'https://chatgpt.com/c/aaa', incognito: false }}]; }},
      async sendMessage() {{ return {{ ok: true, conversation_count: 5 }}; }},
    }},
    alarms: {{ create() {{}}, onAlarm: {{ addListener() {{}} }} }},
  }},
  setTimeout, clearTimeout, setInterval: () => 0, clearInterval: () => {{}}, Date, console,
}};
vm.createContext(ctx);
vm.runInContext(fs.readFileSync({json.dumps(str(bg_path))}, 'utf8'), ctx);
(async () => {{
  await ctx.handleChatGPTCommand('req-1', 'ai_chat.list_conversations', {{ app: 'chatgpt', query: '', count_only: true, tab_id: 42 }});
  console.log(JSON.stringify(posted));
}})();
"""
    proc = subprocess.run(["node", "-e", harness], capture_output=True, text=True, check=True, timeout=10)
    data = json.loads(proc.stdout)
    assert data == {
        "id": "req-1",
        "ok": True,
        "conversation_count": 5,
        "tab_id": 42,
        "origin": "https://chatgpt.com",
    }


# ---------------------------------------------------------------------------
# Phase 7.3.3 — Minimize Active Conversation Identity Data Tests
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "label,bad_ident",
    [
        ("has_conversation_id", {"ok": True, "origin": "https://chatgpt.com", "tab_id": 42, "document_nonce": "n", "is_blank_new_chat": False, "conversation_id": "conv-leak"}),
        ("has_title", {"ok": True, "origin": "https://chatgpt.com", "tab_id": 42, "document_nonce": "n", "is_blank_new_chat": False, "title": "PRIVATE TITLE"}),
        ("has_url", {"ok": True, "origin": "https://chatgpt.com", "tab_id": 42, "document_nonce": "n", "is_blank_new_chat": False, "url": "https://chatgpt.com/c/leak"}),
        ("bool_int", {"ok": True, "origin": "https://chatgpt.com", "tab_id": 42, "document_nonce": "n", "is_blank_new_chat": 1}),
        ("bool_str", {"ok": True, "origin": "https://chatgpt.com", "tab_id": 42, "document_nonce": "n", "is_blank_new_chat": "false"}),
        ("bool_missing", {"ok": True, "origin": "https://chatgpt.com", "tab_id": 42, "document_nonce": "n"}),
    ],
)
def test_phase733_summary_only_rejects_unexpected_metadata_and_bad_bool(label: str, bad_ident: dict[str, Any]) -> None:
    t = _FakeReadOnlyTransport()
    t._responses["ai_chat.get_active_conversation"] = bad_ident
    ok, report = _make_skill(t).chatgpt_readonly_check()
    assert ok is False, label
    assert "FAILED" in report, label
    assert "conv-leak" not in report
    assert "PRIVATE TITLE" not in report
    assert not any(c in ("ai_chat.list_conversations", "ai_chat.inspect_dom") for c, _, _ in t.calls), label


def test_phase733_content_js_identity_summary_existing_and_blank_via_node() -> None:
    script_path = PROJECT_ROOT / "extensions" / "browser_bridge" / "chatgpt_content.js"
    harness = rf"""
const fs = require('fs');
const vm = require('vm');
function run(pathname) {{
  let listener = null;
  const composer = {{
    isConnected: true, disabled: false, tagName: 'TEXTAREA',
    getAttribute: () => null,
    getBoundingClientRect: () => ({{ width: 100, height: 40 }}),
  }};
  const ctx = {{
    window: {{
      location: {{ origin: 'https://chatgpt.com', pathname }},
      getComputedStyle: () => ({{ display: 'block', visibility: 'visible' }}),
      HTMLTextAreaElement: function HTMLTextAreaElement() {{}},
    }},
    document: {{
      get title() {{ throw new Error('MUST NOT READ document.title in summary mode'); }},
      querySelector(sel) {{
        if (sel.includes('nav a')) throw new Error('MUST NOT READ sidebar links in summary mode');
        if (sel.includes('prompt-textarea')) return composer;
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
    listener({{ cmd: 'ai_chat.get_active_conversation', params: {{ app: 'chatgpt', identity_summary_only: true }} }}, null, resolve);
  }});
}}
Promise.all([run('/c/secretConvId999'), run('/')]).then(([existing, blank]) => {{
  console.log(JSON.stringify({{ existing, blank }}));
}});
"""
    proc = subprocess.run(["node", "-e", harness], capture_output=True, text=True, check=True, timeout=10)
    data = json.loads(proc.stdout)
    expected_keys = {"ok", "origin", "document_nonce", "is_blank_new_chat"}
    assert set(data["existing"].keys()) == expected_keys
    assert data["existing"]["ok"] is True
    assert data["existing"]["origin"] == "https://chatgpt.com"
    assert data["existing"]["is_blank_new_chat"] is False
    assert bool(data["existing"]["document_nonce"])
    assert "secretConvId999" not in json.dumps(data["existing"])

    assert set(data["blank"].keys()) == expected_keys
    assert data["blank"]["ok"] is True
    assert data["blank"]["origin"] == "https://chatgpt.com"
    assert data["blank"]["is_blank_new_chat"] is True
    assert bool(data["blank"]["document_nonce"])





# ---------------------------------------------------------------------------
# Phase 7.3.4 — Exact Response Schema Enforcement Tests
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "label,cmd,mutation,next_forbidden",
    [
        ("ident_extra", "ai_chat.get_active_conversation", {"unexpected_meta": "SECRET_META"}, "ai_chat.list_conversations"),
        ("ident_missing", "ai_chat.get_active_conversation", {"__drop__": "document_nonce"}, "ai_chat.list_conversations"),
        ("list_extra", "ai_chat.list_conversations", {"arbitrary_field": "SECRET_META"}, "ai_chat.inspect_dom"),
        ("list_missing", "ai_chat.list_conversations", {"__drop__": "origin"}, "ai_chat.inspect_dom"),
        ("dom_extra", "ai_chat.inspect_dom", {"extra_dom": "SECRET_META"}, None),
        ("dom_missing", "ai_chat.inspect_dom", {"__drop__": "sidebar_link_count"}, None),
        (
            "dom_extra_selector",
            "ai_chat.inspect_dom",
            {
                "selectors": {
                    "prompt_textarea": True,
                    "send_button": True,
                    "message_author_role": True,
                    "sidebar_links": True,
                    "extra_selector": True,
                }
            },
            None,
        ),
    ],
)
def test_phase734_exact_response_schemas_enforced(
    label: str,
    cmd: str,
    mutation: dict[str, Any],
    next_forbidden: str | None,
) -> None:
    t = _FakeReadOnlyTransport()
    base = dict(t._responses[cmd])
    if "__drop__" in mutation:
        base.pop(mutation["__drop__"], None)
    else:
        base.update(mutation)
    t._responses[cmd] = base

    ok, report = _make_skill(t).chatgpt_readonly_check()
    assert ok is False, label
    assert "FAILED" in report, label
    assert "SECRET_META" not in report
    assert "nonce-secret-should-not-print" not in report
    if next_forbidden is not None:
        assert not any(c == next_forbidden for c, _, _ in t.calls), label


# ---------------------------------------------------------------------------
# Phase 7.3.5 — Native Messaging Response Envelope Normalization Tests
# ---------------------------------------------------------------------------

def test_phase735_loopback_bridge_strips_id_and_passes_exact_readonly_schemas(tmp_path) -> None:
    import socket
    import threading
    from skills.browser_bridge import LocalBrowserBridgeServer, _recv_tcp_frame, _send_tcp_frame

    token_file = tmp_path / "bridge_token.json"
    settings = BrowserBridgeSettings(enabled=True, port=0, token_file=str(token_file), request_timeout_sec=5.0)
    srv = LocalBrowserBridgeServer(settings)
    port = srv.start()
    stop_ev = threading.Event()
    meta = json.loads(token_file.read_text(encoding="utf-8"))

    def _fake_chrome() -> None:
        mb = int(meta["max_frame_bytes"])
        with socket.create_connection(("127.0.0.1", port), timeout=5.0) as sock:
            _send_tcp_frame(sock, {"type": "auth", "token": meta["token"]}, max_bytes=mb)
            ack = _recv_tcp_frame(sock, max_bytes=mb)
            assert ack and ack.get("type") == "auth_ok"
            sock.settimeout(0.5)
            while not stop_ev.is_set():
                try:
                    msg = _recv_tcp_frame(sock, max_bytes=mb)
                except socket.timeout:
                    continue
                if msg is None:
                    break
                rid = msg["id"]
                cmd = msg["cmd"]
                if cmd == "ping":
                    _send_tcp_frame(sock, {"id": rid, "ok": True, "pong": True}, max_bytes=mb)
                elif cmd == "ai_chat.get_active_conversation":
                    _send_tcp_frame(sock, {
                        "id": rid,
                        "ok": True,
                        "origin": "https://chatgpt.com",
                        "tab_id": 42,
                        "document_nonce": "nonce-loopback-1",
                        "is_blank_new_chat": False,
                    }, max_bytes=mb)
                elif cmd == "ai_chat.list_conversations":
                    _send_tcp_frame(sock, {
                        "id": rid,
                        "ok": True,
                        "origin": "https://chatgpt.com",
                        "tab_id": 42,
                        "conversation_count": 3,
                    }, max_bytes=mb)
                elif cmd == "ai_chat.inspect_dom":
                    _send_tcp_frame(sock, {
                        "id": rid,
                        "ok": True,
                        "origin": "https://chatgpt.com",
                        "tab_id": 42,
                        "document_nonce": "nonce-loopback-1",
                        "selectors": {
                            "prompt_textarea": True,
                            "send_button": True,
                            "message_author_role": True,
                            "sidebar_links": True,
                        },
                        "sidebar_link_count": 3,
                    }, max_bytes=mb)

    t = threading.Thread(target=_fake_chrome, daemon=True)
    t.start()
    try:
        # Wait for fake Chrome client to authenticate
        import time
        deadline = time.monotonic() + 3.0
        while not srv.is_connected and time.monotonic() < deadline:
            time.sleep(0.02)
        assert srv.is_connected

        # 1. Exact ping payload has NO transport `id`
        ping_resp = srv.send_command("ping", {}, timeout_sec=5.0)
        assert ping_resp == {"ok": True, "pong": True}
        assert "id" not in ping_resp

        # 2. Full read-only diagnostic passes exact schemas end-to-end through loopback server
        cfg = load_policies(PROJECT_ROOT / "config" / "policies.yaml")
        audit = AuditStore(":memory:")
        privacy = PrivacyGuard(cfg, context_provider=lambda: ForegroundContext("chrome.exe", "ChatGPT"))
        policy = PolicyEngine(cfg, audit, privacy)
        skill = BrowserBridgeSkill(policy=policy, settings=settings, transport=srv)
        ok, report = skill.chatgpt_readonly_check()
        assert ok is True, report
        assert "Conversation listing count: 3" in report
        assert "nonce-loopback-1" not in report
    finally:
        stop_ev.set()
        srv.stop()
        t.join(timeout=2.0)


def test_phase735_mismatched_response_id_fails_closed() -> None:
    import threading
    from skills.browser_bridge import LocalBrowserBridgeServer

    settings = BrowserBridgeSettings(enabled=True, port=0, request_timeout_sec=2.0)
    srv = LocalBrowserBridgeServer(settings)

    class _FakeConn:
        def sendall(self, _data: bytes) -> None:
            with srv._pending_lock:
                for _rid, (ev, box) in list(srv._pending.items()):
                    box.append({"id": "req_WRONG", "ok": True, "pong": True})
                    ev.set()

    with srv._client_lock:
        srv._client_sock = _FakeConn()  # type: ignore[assignment]
    try:
        resp = srv.send_command("ping", {}, timeout_sec=2.0)
        assert resp["ok"] is False
        assert "mismatch" in resp["error"].lower()
    finally:
        with srv._client_lock:
            srv._client_sock = None
