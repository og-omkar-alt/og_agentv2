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
from skills.ai_chat_bridge import ConversationRef, GenerationResult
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
    def __init__(self, active_title: str = "Example Chat", swap_on_second_read: bool = False) -> None:
        self.active = active_title
        self.swap_on_second_read = swap_on_second_read
        self.reads = 0
        self.submitted: list[tuple[str, str]] = []

    def open_app(self, app_name: str) -> bool:
        return True

    def start_new_chat(self, app_name: str) -> bool:
        return True

    def list_conversations(self, app_name: str, query: str) -> list[ConversationRef]:
        return [ConversationRef("c1", self.active, app_name)]

    def open_conversation(self, app_name: str, ref: ConversationRef) -> bool:
        self.active = ref.title
        return True

    def get_active_conversation_title(self, app_name: str) -> str:
        self.reads += 1
        if self.swap_on_second_read and self.reads >= 2:
            return "Wrong Chat"
        return self.active

    def submit_prompt(self, app_name: str, text: str) -> bool:
        self.submitted.append((app_name, text))
        return True

    def wait_for_completion(self, app_name: str, timeout_sec: float) -> GenerationResult:
        return GenerationResult(True, "Answer body")

    def verify_message_present(self, app_name: str, text_excerpt: str) -> bool:
        return True


def test_dynamic_workflow_runner_has_no_boolean_authorization_param() -> None:
    run_sig = inspect.signature(DynamicWorkflowRunner.run)
    assert "authorized_external_side_effects" not in run_sig.parameters
    step_sig = inspect.signature(StepDef)
    assert "requires_authorization" not in step_sig.parameters


def test_gemini_prompt_denied_tainted_full_envelope_and_swap(tmp_path: Path) -> None:
    # 1. Denied approval -> zero submissions
    prompts: list[str] = []
    pol_deny, audit_deny = _policy(approve=False, prompts=prompts)
    ai = _FakeAIChat("Example Chat")
    gw = BoundaryGateway(tmp_path, audit_deny, policy=pol_deny, ai_chat_backend=ai)
    full_msg = "Exact complete prompt " + ("Z" * 1200)
    res = gw.execute(
        {
            "operation": "ai_chat.submit_prompt",
            "params": {
                "app": "gemini",
                "expected_conversation": "Example Chat",
                "prompt": full_msg,
                "provenance": "direct user request",
            },
        },
        used_llm=False,
        consumed_untrusted_data=False,
    )
    assert not res["ok"] and res["decision"] == "DENY_USER"
    assert ai.submitted == []
    # Approval envelope must contain the COMPLETE exact message (zero truncation)
    assert prompts and full_msg in prompts[0]

    # 2. Tainted ChatGPT content MUST be blocked by taint firewall and logged llm_tainted=1
    pol_allow, audit_allow = _policy(approve=True)
    ai2 = _FakeAIChat("Example Chat")
    gw2 = BoundaryGateway(tmp_path, audit_allow, policy=pol_allow, ai_chat_backend=ai2)
    tainted_res = gw2.execute(
        {
            "operation": "ai_chat.submit_prompt",
            "params": {
                "app": "gemini",
                "expected_conversation": "Example Chat",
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

    # 3. Conversation swap before dispatch aborts without submitting
    ai3 = _FakeAIChat("Example Chat", swap_on_second_read=True)
    gw3 = BoundaryGateway(tmp_path, audit_allow, policy=pol_allow, ai_chat_backend=ai3)
    swap_res = gw3.execute(
        {
            "operation": "ai_chat.submit_prompt",
            "params": {
                "app": "gemini",
                "expected_conversation": "Example Chat",
                "prompt": "Hello Gemini",
            },
        },
        used_llm=False,
        consumed_untrusted_data=False,
    )
    assert not swap_res["ok"] and swap_res["decision"] == "ABORTED_TOCTOU"
    assert ai3.submitted == []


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
