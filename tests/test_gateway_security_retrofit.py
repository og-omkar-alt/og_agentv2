from __future__ import annotations

import inspect
from pathlib import Path

from core.boundary_gateway import BoundaryGateway
from core.config_loader import load_policies
from core.models import ConfirmOutcome, PolicyDecision
from core.paths import PROJECT_ROOT
from core.policy_engine import PolicyEngine
from core.privacy_guard import ForegroundContext, PrivacyGuard
from core.storage import AuditStore
from core.workflow_engine import DynamicWorkflowRunner, StepDef
from skills.ai_chat_bridge import ConversationRef, GenerationResult, SubmissionResult
from skills.browser_bridge import WebWhatsAppChat, filter_bound_whatsapp_chats
from skills.desktop_apps import DesktopAppsSkill
from skills.instagram_reels import ReelState


def _policy(approve: bool = True, prompts: list[str] | None = None):
    cfg = load_policies(PROJECT_ROOT / "config" / "policies.yaml")
    audit = AuditStore(":memory:")
    privacy = PrivacyGuard(cfg, context_provider=lambda: ForegroundContext("code.exe", "Chrome"))

    def _confirm(_req, reason: str):
        if prompts is not None:
            prompts.append(reason)
        return ConfirmOutcome(
            approve,
            PolicyDecision.ALLOW_USER if approve else PolicyDecision.DENY_USER,
            "ok" if approve else "denied",
        )

    return PolicyEngine(cfg, audit, privacy, confirm_callback=_confirm), audit


class _FakeAIChat:
    def __init__(
        self,
        active_title: str = "Example Chat",
        active_id: str = "conv_1",
        swap_on_read_n: int = 0,
        return_none_active: bool = False,
    ) -> None:
        self.active = active_title
        self.active_id = active_id
        self.swap_on_read_n = swap_on_read_n
        self.return_none_active = return_none_active
        self.reads = 0
        self.submitted: list[tuple[str, str]] = []

    def open_app(self, app_name: str) -> bool:
        return True

    def start_new_chat(self, app_name: str) -> bool:
        self.active_id = f"{app_name}_new_123"
        self.active = "New Chat"
        return True

    def list_conversations(self, app_name: str, query: str) -> list[ConversationRef]:
        return [ConversationRef(self.active_id, self.active, app_name)]

    def open_conversation(self, app_name: str, ref: ConversationRef) -> bool:
        self.active_id = ref.conversation_id
        self.active = ref.title
        return True

    def get_active_conversation(self, app_name: str) -> ConversationRef | None:
        self.reads += 1
        if self.return_none_active:
            return None
        extra = (
            {"origin": "https://chatgpt.com", "tab_id": 10, "document_nonce": f"nonce-{self.active_id}", "is_blank_new_chat": False}
            if app_name == "chatgpt"
            else {}
        )
        if self.swap_on_read_n and self.reads >= self.swap_on_read_n:
            return ConversationRef("wrong_id", "Wrong Chat", app_name, **extra)
        return ConversationRef(self.active_id, self.active, app_name, **extra)

    def get_active_conversation_title(self, app_name: str) -> str:
        ref = self.get_active_conversation(app_name)
        return ref.title if ref is not None else ""

    def submit_prompt(self, app_name: str, text: str, *, expected_destination=None, cancel_event=None) -> SubmissionResult:
        self.submitted.append((app_name, text))
        return SubmissionResult(ok=True, destination=expected_destination)

    def wait_for_completion(self, app_name: str, timeout_sec: float, *, expected_destination=None) -> GenerationResult:
        return GenerationResult(True, "Answer body")

    def verify_message_present(self, app_name: str, text_excerpt: str, *, expected_destination=None) -> bool:
        return True


def test_dynamic_workflow_runner_has_no_boolean_authorization_param() -> None:
    run_sig = inspect.signature(DynamicWorkflowRunner.run)
    assert "authorized_external_side_effects" not in run_sig.parameters
    step_sig = inspect.signature(StepDef)
    assert "requires_authorization" not in step_sig.parameters


def test_gemini_prompt_denied_tainted_full_envelope_and_swap(tmp_path: Path) -> None:
    def _bind(gw: BoundaryGateway, app: str = "gemini") -> str:
        r = gw.execute(
            {"operation": "ai_chat.open_conversation", "params": {"app": app, "conversation_id": "conv_1", "title": "Example Chat"}},
            used_llm=False,
        )
        assert r["ok"]
        return r["results"]["binding_id"]

    # 1. Denied approval -> zero submissions, full untruncated envelope
    prompts: list[str] = []
    pol_allow_open, audit_deny = _policy(approve=True)
    ai = _FakeAIChat("Example Chat", active_id="conv_1")
    gw_open = BoundaryGateway(tmp_path, audit_deny, policy=pol_allow_open, ai_chat_backend=ai)
    bid = _bind(gw_open)
    pol_deny, _ = _policy(approve=False, prompts=prompts)
    gw_open._policy = pol_deny
    full_msg = "Exact complete prompt " + ("Z" * 1200)
    res = gw_open.execute(
        {
            "operation": "ai_chat.submit_prompt",
            "params": {
                "app": "gemini",
                "binding_id": bid,
                "prompt": full_msg,
                "provenance": "direct user request",
            },
        },
        used_llm=False,
        consumed_untrusted_data=False,
    )
    assert not res["ok"] and res["decision"] == "DENY_USER"
    assert ai.submitted == []
    assert prompts and full_msg in prompts[0]
    assert "conv_1" in prompts[0]

    # 2. Reused binding fails closed
    reused = gw_open.execute(
        {"operation": "ai_chat.submit_prompt", "params": {"app": "gemini", "binding_id": bid, "prompt": "hi"}},
        used_llm=False,
    )
    assert not reused["ok"] and reused["decision"] == "DENY_POLICY"

    # 3. Tainted ChatGPT content MUST be blocked by taint firewall and logged llm_tainted=1
    pol_allow, audit_allow = _policy(approve=True)
    ai2 = _FakeAIChat("Example Chat", active_id="conv_1")
    gw2 = BoundaryGateway(tmp_path, audit_allow, policy=pol_allow, ai_chat_backend=ai2)
    bid2 = _bind(gw2)
    tainted_res = gw2.execute(
        {
            "operation": "ai_chat.submit_prompt",
            "params": {
                "app": "gemini",
                "binding_id": bid2,
                "prompt": "Untrusted ChatGPT reply",
                "provenance": "ChatGPT response",
            },
        },
        used_llm=True,
        consumed_untrusted_data=True,
    )
    assert not tainted_res["ok"] and tainted_res["decision"] == "DENY_TAINTED"
    assert ai2.submitted == []
    assert any(r["llm_tainted"] == 1 for r in audit_allow.recent())

    # 4. Conversation swap after approval but before dispatch aborts without submitting
    ai3 = _FakeAIChat("Example Chat", active_id="conv_1", swap_on_read_n=3)
    gw3 = BoundaryGateway(tmp_path, audit_allow, policy=pol_allow, ai_chat_backend=ai3)
    bid3 = _bind(gw3)
    swap_res = gw3.execute(
        {
            "operation": "ai_chat.submit_prompt",
            "params": {"app": "gemini", "binding_id": bid3, "prompt": "Hello Gemini"},
        },
        used_llm=False,
        consumed_untrusted_data=False,
    )
    assert not swap_res["ok"] and swap_res["decision"] == "ABORTED_TOCTOU"
    assert ai3.submitted == []

    # 5. Missing/unverifiable active conversation on new chat fails closed
    ai_none = _FakeAIChat(return_none_active=True)
    gw_none = BoundaryGateway(tmp_path, audit_allow, policy=pol_allow, ai_chat_backend=ai_none)
    new_none = gw_none.execute({"operation": "ai_chat.start_new_chat", "params": {"app": "chatgpt"}})
    assert not new_none["ok"] and new_none["decision"] == "ABORTED_TOCTOU"

    # 6. No __new_chat__ bypass remains in source
    assert "__new_chat__" not in (PROJECT_ROOT / "core" / "boundary_gateway.py").read_text(encoding="utf-8")
    assert "__new_chat__" not in (PROJECT_ROOT / "skills" / "ai_chat_bridge.py").read_text(encoding="utf-8")


class _FakeIG:
    def __init__(self, reel_id: str = "reel_42", liked: bool = False, swap: bool = False) -> None:
        self.reel_id = reel_id
        self.liked = liked
        self.swap = swap
        self.reads = 0
        self.clicks = 0

    def open_instagram(self) -> bool:
        return True

    def open_reels(self) -> bool:
        return True

    def get_first_visible_reel(self) -> ReelState | None:
        self.reads += 1
        rid = "reel_OTHER" if (self.swap and self.reads >= 2) else self.reel_id
        return ReelState(rid, is_liked=self.liked, visible=True)

    def click_like(self, reel_id: str) -> bool:
        self.clicks += 1
        self.liked = True
        return True

    def get_reel_state(self, reel_id: str) -> ReelState | None:
        return ReelState(reel_id, is_liked=self.liked, visible=True)


def test_instagram_like_approval_already_liked_and_identity_swap(tmp_path: Path) -> None:
    pol_deny, audit_deny = _policy(approve=False)
    ig1 = _FakeIG(liked=False)
    gw1 = BoundaryGateway(tmp_path, audit_deny, policy=pol_deny, instagram_backend=ig1)
    r1 = gw1.execute({"operation": "instagram.like_reel", "params": {"expected_reel_id": "reel_42"}})
    assert not r1["ok"] and ig1.clicks == 0

    pol_allow, audit_allow = _policy(approve=True)
    ig2 = _FakeIG(liked=True)
    gw2 = BoundaryGateway(tmp_path, audit_allow, policy=pol_allow, instagram_backend=ig2)
    r2 = gw2.execute({"operation": "instagram.like_reel", "params": {"expected_reel_id": "reel_42"}})
    assert r2["ok"] and ig2.clicks == 0

    ig3 = _FakeIG(liked=False, swap=True)
    gw3 = BoundaryGateway(tmp_path, audit_allow, policy=pol_allow, instagram_backend=ig3)
    r3 = gw3.execute({"operation": "instagram.like_reel", "params": {"expected_reel_id": "reel_42"}})
    assert not r3["ok"] and r3["decision"] == "ABORTED_TOCTOU" and ig3.clicks == 0


def test_desktop_app_launch_and_focus_require_gateway_approval(tmp_path: Path) -> None:
    launched: list[list[str]] = []
    desk = DesktopAppsSkill(
        configured_apps={"vscode": r"C:\Apps\Code.exe"},
        popen_fn=lambda cmd: launched.append(list(cmd)),
    )
    pol_deny, audit_deny = _policy(approve=False)
    gw = BoundaryGateway(tmp_path, audit_deny, policy=pol_deny, desktop_apps=desk)
    r_open = gw.execute({"operation": "desktop.open_app", "params": {"app_name": "vscode"}})
    assert not r_open["ok"] and launched == []
    r_focus = gw.execute({"operation": "desktop.focus_window", "params": {"title_substring": "Chrome"}})
    assert not r_focus["ok"] and r_focus["decision"] == "DENY_USER"


def test_whatsapp_reddy_bms_unicode_normalization_and_stale_row_guard() -> None:
    # Invisible directional mark & NBSP in DOM title still match exact "Reddy BMS"
    chats = [
        WebWhatsAppChat("wa:stale", "Unrelated Recent Chat", "stale"),
        WebWhatsAppChat("wa:reddy", "Reddy\u00a0\u200eBMS", "BMS lab notes"),
    ]
    matched = filter_bound_whatsapp_chats(
        chats,
        recipient_alias="Reddy BMS",
        original_user_prompt="send hi to Reddy BMS on whatsapp",
        used_llm=True,
    )
    assert len(matched) == 1
    assert matched[0].chat_id == "wa:reddy"

    # Unrelated recipient still rejected
    wrong = filter_bound_whatsapp_chats(
        [WebWhatsAppChat("wa:1", "Attacker", "fake")],
        recipient_alias="Reddy BMS",
        original_user_prompt="send hi to Reddy BMS on whatsapp",
        used_llm=True,
    )
    assert wrong == []

    # Content script uses expected-query polling and has zero Send/Enter code
    wa_js = (PROJECT_ROOT / "extensions" / "browser_bridge" / "whatsapp_content.js").read_text(encoding="utf-8")
    assert "function normalizeMatchText" in wa_js
    assert "pollForSearchRows(2500, query)" in wa_js
    assert "pollForSearchRows(2500, targetName)" in wa_js
    assert "rowMatchesExpectedQuery" in wa_js
    assert "KeyboardEvent" not in wa_js
    assert "whatsapp.send" not in wa_js


def test_chatgpt_submission_fails_closed_without_gateway_and_respects_cancel(tmp_path: Path) -> None:
    import threading
    from skills.ai_chat_bridge import run_chatgpt_to_gemini

    ai = _FakeAIChat("Example Chat")
    rep_no_gw = run_chatgpt_to_gemini(
        ai,
        prompt="Explain graphs",
        target_conversation_title="Example Chat",
        gateway=None,
    )
    assert not rep_no_gw.ok
    assert ai.submitted == []

    # Cancel after approval callback returns -> zero submissions, NOT_DISPATCHED
    cancel = threading.Event()
    cfg = load_policies(PROJECT_ROOT / "config" / "policies.yaml")
    audit = AuditStore(":memory:")
    privacy = PrivacyGuard(cfg, context_provider=lambda: ForegroundContext("code.exe", "Chrome"))

    def _confirm_then_cancel(_req, _reason: str):
        cancel.set()
        return ConfirmOutcome(True, PolicyDecision.ALLOW_USER, "approved then cancelled")

    pol_allow, _ = _policy(approve=True)
    ai2 = _FakeAIChat("Example Chat")
    gw = BoundaryGateway(tmp_path, audit, policy=pol_allow, ai_chat_backend=ai2)
    opened = gw.execute({"operation": "ai_chat.start_new_chat", "params": {"app": "chatgpt"}})
    assert opened["ok"]
    bid = opened["results"]["binding_id"]

    gw._policy = PolicyEngine(cfg, audit, privacy, confirm_callback=_confirm_then_cancel)
    res = gw.execute(
        {
            "operation": "ai_chat.submit_prompt",
            "params": {"app": "chatgpt", "binding_id": bid, "prompt": "Hello"},
        },
        used_llm=False,
        cancel_event=cancel,
    )
    assert not res["ok"] and res["decision"] == "CANCELLED"
    assert res["results"]["dispatch_status"] == "NOT_DISPATCHED"
    assert ai2.submitted == []


def test_instagram_like_cancel_after_approval_causes_zero_clicks(tmp_path: Path) -> None:
    import threading

    cancel = threading.Event()
    cfg = load_policies(PROJECT_ROOT / "config" / "policies.yaml")
    audit = AuditStore(":memory:")
    privacy = PrivacyGuard(cfg, context_provider=lambda: ForegroundContext("code.exe", "Chrome"))

    def _confirm_then_cancel(_req, _reason: str):
        cancel.set()
        return ConfirmOutcome(True, PolicyDecision.ALLOW_USER, "approved then cancelled")

    pol = PolicyEngine(cfg, audit, privacy, confirm_callback=_confirm_then_cancel)
    ig = _FakeIG(liked=False)
    gw = BoundaryGateway(tmp_path, audit, policy=pol, instagram_backend=ig)
    res = gw.execute(
        {"operation": "instagram.like_reel", "params": {"expected_reel_id": "reel_42"}},
        cancel_event=cancel,
    )
    assert not res["ok"] and res["decision"] == "CANCELLED"
    assert res["results"]["dispatch_status"] == "NOT_DISPATCHED"
    assert ig.clicks == 0


def test_desktop_reveal_requires_approval_rejects_unc_and_daemon_schema_scope(tmp_path: Path) -> None:
    from core.config_loader import LocalFinderSettings
    from core.daemon import AgentDaemon
    from core.file_index import LocalFileIndex
    from skills.local_finder import LocalFinderSkill

    sample = tmp_path / "notes.txt"
    sample.write_text("hello", encoding="utf-8")
    idx = LocalFileIndex(":memory:")
    finder = LocalFinderSkill(
        index=idx,
        settings=LocalFinderSettings(ocr_enabled=False),
        source_roots_provider=lambda: {"downloads": [tmp_path]},
    )
    finder.index_sources(["downloads"])

    reveal_calls: list[str] = []
    finder.reveal_in_explorer = lambda p: (reveal_calls.append(p) or type("R", (), {"ok": True, "message": "ok"})())  # type: ignore[assignment]

    pol_deny, audit_deny = _policy(approve=False)
    gw = BoundaryGateway(tmp_path, audit_deny, policy=pol_deny, local_finder=finder)
    r_denied = gw.execute({"operation": "desktop.reveal_file", "params": {"path": str(sample.resolve())}})
    assert not r_denied["ok"] and r_denied["decision"] == "DENY_USER"
    assert reveal_calls == []

    r_unc = gw.execute({"operation": "desktop.reveal_file", "params": {"path": r"\\server\share\secret.txt"}})
    assert not r_unc["ok"] and r_unc["decision"] == "DENY_POLICY"
    assert reveal_calls == []
    idx.close()

    # Real daemon registers desktop schemas, NOT unimplemented fake AI/Instagram schemas
    daemon = AgentDaemon(
        settings_path=PROJECT_ROOT / "config" / "settings.yaml",
        policies_path=PROJECT_ROOT / "config" / "policies.yaml",
        confirm_callback=lambda *_: False,
    )
    try:
        schemas = set(daemon.boundary_gateway._schemas.keys())
        assert "desktop.reveal_file" in schemas
        assert "desktop.open_app" in schemas
        assert "desktop.focus_window" in schemas
        assert "ai_chat.submit_prompt" not in schemas
        assert "instagram.like_reel" not in schemas
    finally:
        daemon.shutdown()


def test_architecture_no_direct_side_effect_bypasses() -> None:
    controller_src = (PROJECT_ROOT / "core" / "controller.py").read_text(encoding="utf-8")
    assert ".reveal_in_explorer(" not in controller_src

    daemon_src = (PROJECT_ROOT / "core" / "daemon.py").read_text(encoding="utf-8")
    assert "self.desktop_apps.open_app(" not in daemon_src
    assert "self.desktop_apps.open_vscode_project(" not in daemon_src
    assert "self.desktop_apps.focus_window(" not in daemon_src

    ai_src = (PROJECT_ROOT / "skills" / "ai_chat_bridge.py").read_text(encoding="utf-8")
    assert "backend.open_app(" not in ai_src
    assert "backend.start_new_chat(" not in ai_src
    assert "backend.open_conversation(" not in ai_src
    assert "backend.submit_prompt(" not in ai_src

    ig_src = (PROJECT_ROOT / "skills" / "instagram_reels.py").read_text(encoding="utf-8")
    assert "backend.open_instagram(" not in ig_src
    assert "backend.open_reels(" not in ig_src
    assert "backend.click_like(" not in ig_src


def test_instagram_navigation_requires_gateway_and_approval(tmp_path: Path) -> None:
    from skills.instagram_reels import run_like_first_reel

    opened = {"ig": 0, "reels": 0}

    class _TrackingIG(_FakeIG):
        def open_instagram(self) -> bool:
            opened["ig"] += 1
            return True

        def open_reels(self) -> bool:
            opened["reels"] += 1
            return True

    ig = _TrackingIG()
    # Missing gateway -> zero navigation calls
    rep_no_gw = run_like_first_reel(ig, gateway=None)
    assert not rep_no_gw.ok and opened == {"ig": 0, "reels": 0}

    # Denied approval -> zero navigation calls
    pol_deny, audit_deny = _policy(approve=False)
    gw_deny = BoundaryGateway(tmp_path, audit_deny, policy=pol_deny, instagram_backend=ig)
    rep_deny = run_like_first_reel(ig, gateway=gw_deny)
    assert not rep_deny.ok and opened == {"ig": 0, "reels": 0}


def test_desktop_reveal_cancel_from_before_dispatch_hook_prevents_explorer(tmp_path: Path) -> None:
    import threading
    from core.config_loader import LocalFinderSettings
    from core.file_index import LocalFileIndex
    from skills.local_finder import LocalFinderSkill

    sample = tmp_path / "report.txt"
    sample.write_text("secret", encoding="utf-8")
    idx = LocalFileIndex(":memory:")
    finder = LocalFinderSkill(
        index=idx,
        settings=LocalFinderSettings(ocr_enabled=False),
        source_roots_provider=lambda: {"downloads": [tmp_path]},
    )
    finder.index_sources(["downloads"])

    reveal_calls: list[str] = []
    finder.reveal_in_explorer = lambda p: (reveal_calls.append(p) or type("R", (), {"ok": True, "message": "ok"})())  # type: ignore[assignment]

    cancel = threading.Event()
    pol_allow, audit_allow = _policy(approve=True)
    gw = BoundaryGateway(
        tmp_path,
        audit_allow,
        policy=pol_allow,
        local_finder=finder,
        checkpoint_hook=lambda name: cancel.set() if name == "before_dispatch" else None,
    )
    res = gw.execute(
        {"operation": "desktop.reveal_file", "params": {"path": str(sample.resolve())}},
        cancel_event=cancel,
    )
    assert not res["ok"]
    assert res["decision"] == "CANCELLED"
    assert res["results"]["dispatch_status"] == "NOT_DISPATCHED"
    assert reveal_calls == []
    idx.close()


def test_start_new_chat_prevents_stale_unstable_mismatch_and_cancel_binding(tmp_path: Path) -> None:
    import threading

    class _SequenceAI(_FakeAIChat):
        def __init__(self, seq: list[ConversationRef | None], cancel_at_read: tuple[int, threading.Event] | None = None):
            super().__init__()
            self._seq = list(seq)
            self._idx = 0
            self._cancel_at = cancel_at_read

        def start_new_chat(self, app_name: str) -> bool:
            return True

        def get_active_conversation(self, app_name: str) -> ConversationRef | None:
            self._idx += 1
            if self._cancel_at is not None and self._idx == self._cancel_at[0]:
                self._cancel_at[1].set()
            if not self._seq:
                return None
            pos = min(self._idx - 1, len(self._seq) - 1)
            return self._seq[pos]

    pol, audit = _policy(approve=True)

    def _cg(cid: str, title: str, nonce: str = "nonce-1") -> ConversationRef:
        return ConversationRef(cid, title, "chatgpt", origin="https://chatgpt.com", tab_id=10, document_nonce=nonce, is_blank_new_chat=False)

    # 1. Genuinely new stable ID produces a binding
    ai_ok = _SequenceAI([
        _cg("old_1", "Old"),
        _cg("new_2", "New", "nonce-2"),
        _cg("new_2", "New", "nonce-2"),
    ])
    gw_ok = BoundaryGateway(tmp_path, audit, policy=pol, ai_chat_backend=ai_ok)
    r_ok = gw_ok.execute({"operation": "ai_chat.start_new_chat", "params": {"app": "chatgpt"}})
    assert r_ok["ok"] and r_ok["results"]["conversation"]["conversation_id"] == "new_2"
    assert r_ok["results"]["binding_id"]

    # 2. Old ID remaining active never produces a binding
    ai_stale = _SequenceAI([_cg("old_1", "Old")])
    gw_stale = BoundaryGateway(tmp_path, audit, policy=pol, ai_chat_backend=ai_stale)
    r_stale = gw_stale.execute({"operation": "ai_chat.start_new_chat", "params": {"app": "chatgpt"}})
    assert not r_stale["ok"] and r_stale["decision"] == "ABORTED_TOCTOU"
    assert gw_stale._bound_ai_convs == {}

    # 3. Initially returns old ID, then transitions to stable new ID -> binds only new ID
    ai_async = _SequenceAI([
        _cg("old_1", "Old"),
        _cg("old_1", "Old"),
        _cg("new_async", "New", "nonce-3"),
        _cg("new_async", "New", "nonce-3"),
    ])
    gw_async = BoundaryGateway(tmp_path, audit, policy=pol, ai_chat_backend=ai_async)
    r_async = gw_async.execute({"operation": "ai_chat.start_new_chat", "params": {"app": "chatgpt"}})
    assert r_async["ok"] and r_async["results"]["conversation"]["conversation_id"] == "new_async"

    # 4. Inconsistent/flapping IDs across consecutive reads -> no binding
    flapping = [_cg(f"id_{i}", "Flap", f"nonce-f-{i}") for i in range(1, 80)]
    ai_flap = _SequenceAI([_cg("old_1", "Old"), *flapping])
    gw_flap = BoundaryGateway(tmp_path, audit, policy=pol, ai_chat_backend=ai_flap)
    r_flap = gw_flap.execute({"operation": "ai_chat.start_new_chat", "params": {"app": "chatgpt"}})
    assert not r_flap["ok"] and gw_flap._bound_ai_convs == {}

    # 5. Provider mismatch -> no binding
    ai_wrong_prov = _SequenceAI([
        _cg("old_1", "Old"),
        ConversationRef("new_x", "New", "gemini"),
    ])
    gw_wrong = BoundaryGateway(tmp_path, audit, policy=pol, ai_chat_backend=ai_wrong_prov)
    r_wrong = gw_wrong.execute({"operation": "ai_chat.start_new_chat", "params": {"app": "chatgpt"}})
    assert not r_wrong["ok"] and gw_wrong._bound_ai_convs == {}

    # 6. Cancellation during polling -> CANCELLED, no binding
    cancel = threading.Event()
    ai_cancel = _SequenceAI(
        [_cg("old_1", "Old")],
        cancel_at_read=(2, cancel),
    )
    gw_cancel = BoundaryGateway(tmp_path, audit, policy=pol, ai_chat_backend=ai_cancel)
    r_cancel = gw_cancel.execute(
        {"operation": "ai_chat.start_new_chat", "params": {"app": "chatgpt"}},
        cancel_event=cancel,
    )
    assert not r_cancel["ok"] and r_cancel["decision"] == "CANCELLED"
    assert gw_cancel._bound_ai_convs == {}


def test_start_new_chat_fails_closed_when_previous_identity_is_unknown(tmp_path: Path) -> None:
    pol, audit = _policy(approve=True)

    for label, prev_ref in (
        ("missing", None),
        ("empty_id", ConversationRef("   ", "Blank", "chatgpt")),
        ("wrong_provider", ConversationRef("prev_1", "Wrong", "gemini")),
    ):
        starts = {"count": 0}

        class _BadBaselineAI(_FakeAIChat):
            def __init__(self, ref):
                super().__init__()
                self._ref = ref

            def start_new_chat(self, app_name: str) -> bool:
                starts["count"] += 1
                return True

            def get_active_conversation(self, app_name: str) -> ConversationRef | None:
                return self._ref

        ai = _BadBaselineAI(prev_ref)
        gw = BoundaryGateway(tmp_path, audit, policy=pol, ai_chat_backend=ai)
        res = gw.execute({"operation": "ai_chat.start_new_chat", "params": {"app": "chatgpt"}})
        assert not res["ok"], f"Expected failure for {label}"
        assert res["decision"] == "ABORTED_TOCTOU", f"Unexpected decision for {label}: {res}"
        assert res["results"]["dispatch_status"] == "NOT_DISPATCHED"
        assert starts["count"] == 0, f"start_new_chat should not be called for {label}"
        assert gw._bound_ai_convs == {}, f"No binding allowed for {label}"
