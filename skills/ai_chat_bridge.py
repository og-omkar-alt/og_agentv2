"""Reusable ChatGPT / Gemini browser-adapter workflow builder.

Uses an injected `AIChatBackend` protocol so automated tests run with mocked
browser sessions and real Chromium extension handlers plug in cleanly later.
"""
from __future__ import annotations

from dataclasses import dataclass
import threading
from typing import Protocol

from core.workflow_engine import (
    DynamicWorkflowRunner,
    StepDef,
    StepOutcome,
    TaskReport,
    WorkflowVariables,
)


@dataclass(frozen=True)
class ConversationRef:
    conversation_id: str
    title: str
    app: str
    origin: str = ""
    tab_id: int | None = None
    document_nonce: str = ""
    is_blank_new_chat: bool = False

    def destination_label(self) -> str:
        if self.is_blank_new_chat:
            return f"blank-new-chat (tab={self.tab_id}, doc={self.document_nonce[:8]})"
        return self.conversation_id

    def to_expected_destination(self) -> dict[str, object]:
        return {
            "app": self.app,
            "origin": self.origin,
            "tab_id": self.tab_id,
            "document_nonce": self.document_nonce,
            "conversation_id": self.conversation_id,
            "is_blank_new_chat": bool(self.is_blank_new_chat),
        }


@dataclass(frozen=True)
class GenerationResult:
    completed: bool
    response_text: str
    error: str = ""


@dataclass(frozen=True)
class SubmissionResult:
    ok: bool
    destination: ConversationRef | None = None
    error: str = ""

    def __bool__(self) -> bool:
        return self.ok


class AIChatBackend(Protocol):
    def open_app(self, app_name: str) -> bool: ...
    def start_new_chat(self, app_name: str) -> bool: ...
    def list_conversations(self, app_name: str, query: str) -> list[ConversationRef]: ...
    def open_conversation(self, app_name: str, ref: ConversationRef) -> bool: ...
    def get_active_conversation(self, app_name: str) -> ConversationRef | None: ...
    def get_active_conversation_title(self, app_name: str) -> str: ...
    def submit_prompt(
        self,
        app_name: str,
        text: str,
        *,
        expected_destination: ConversationRef | None = None,
        cancel_event: threading.Event | None = None,
    ) -> bool | SubmissionResult: ...
    def wait_for_completion(
        self,
        app_name: str,
        timeout_sec: float,
        *,
        expected_destination: ConversationRef | None = None,
    ) -> GenerationResult: ...
    def verify_message_present(
        self,
        app_name: str,
        text_excerpt: str,
        *,
        expected_destination: ConversationRef | None = None,
    ) -> bool: ...


def build_chatgpt_to_gemini_steps(
    backend: AIChatBackend,
    *,
    prompt: str,
    target_conversation_title: str,
    send_to_gemini: bool = True,
    runner: DynamicWorkflowRunner | None = None,
    generation_timeout_sec: float = 120.0,
    gateway=None,
) -> list[StepDef]:
    """Build ordered, verified steps for transferring a ChatGPT response to an existing Gemini chat."""
    guard = runner.duplicate_guard if runner is not None else None

    def _open_chatgpt(_v: WorkflowVariables, cancel: threading.Event) -> StepOutcome:
        if cancel.is_set():
            return StepOutcome(ok=False, summary="", error="Cancelled before opening ChatGPT.")
        if gateway is None:
            return StepOutcome(ok=False, summary="", error="Blocked: ai_chat.open_app requires BoundaryGateway authorization.")
        gw_res = gateway.execute({"operation": "ai_chat.open_app", "params": {"app": "chatgpt"}}, used_llm=False, cancel_event=cancel)
        ok = bool(gw_res.get("ok"))
        msg = gw_res.get("results", {}).get("message", "") if isinstance(gw_res.get("results"), dict) else str(gw_res.get("results"))
        return StepOutcome(ok=ok, summary="ChatGPT opened" if ok else "", verified=ok,
                           error="" if ok else (msg or "Failed to open ChatGPT."), recoverable=False)

    def _new_chat(v: WorkflowVariables, cancel: threading.Event) -> StepOutcome:
        if cancel.is_set():
            return StepOutcome(ok=False, summary="", error="Cancelled before starting new ChatGPT chat.")
        if gateway is None:
            return StepOutcome(ok=False, summary="", error="Blocked: ai_chat.start_new_chat requires BoundaryGateway authorization.")
        gw_res = gateway.execute({"operation": "ai_chat.start_new_chat", "params": {"app": "chatgpt"}}, used_llm=False, cancel_event=cancel)
        res_dict = gw_res.get("results", {}) if isinstance(gw_res.get("results"), dict) else {}
        ok = bool(gw_res.get("ok"))
        bid = str(res_dict.get("binding_id") or "")
        msg = str(res_dict.get("message") or "")
        if not ok or not bid:
            return StepOutcome(ok=False, summary="", error=msg or "Could not verify new ChatGPT conversation identity.", recoverable=False)
        v.extras["chatgpt_binding_id"] = bid
        return StepOutcome(ok=True, summary=msg or "Started new ChatGPT chat", verified=True)

    def _submit_chatgpt(v: WorkflowVariables, cancel: threading.Event) -> StepOutcome:
        if not prompt.strip():
            return StepOutcome(ok=False, summary="", error="Prompt cannot be empty.")
        if cancel.is_set():
            return StepOutcome(ok=False, summary="", error="Cancelled before submitting prompt to ChatGPT.")
        if gateway is None:
            return StepOutcome(ok=False, summary="", error="Blocked: ai_chat.submit_prompt requires BoundaryGateway authorization.")
        bid = str(v.extras.get("chatgpt_binding_id") or "")
        if not bid:
            return StepOutcome(ok=False, summary="", error="Missing gateway conversation binding for ChatGPT submission.")
        gw_res = gateway.execute(
            {
                "operation": "ai_chat.submit_prompt",
                "params": {
                    "app": "chatgpt",
                    "binding_id": bid,
                    "prompt": prompt,
                    "provenance": "Direct user prompt for ChatGPT.",
                },
            },
            used_llm=False,
            consumed_untrusted_data=False,
            cancel_event=cancel,
        )
        ok = bool(gw_res.get("ok"))
        res_dict = gw_res.get("results", {}) if isinstance(gw_res.get("results"), dict) else {}
        msg = str(res_dict.get("message") or "")
        dest_data = res_dict.get("destination")
        outputs = {"chatgpt_destination": dict(dest_data)} if ok and isinstance(dest_data, dict) else {}
        return StepOutcome(ok=ok, summary="Prompt submitted to ChatGPT" if ok else "", verified=ok,
                           outputs=outputs,
                           error="" if ok else (msg or "Failed to submit prompt to ChatGPT."), recoverable=False)

    def _wait_chatgpt(v: WorkflowVariables, cancel: threading.Event) -> StepOutcome:
        if cancel.is_set():
            return StepOutcome(ok=False, summary="", error="Cancelled before reading ChatGPT response.")
        dest_raw = v.extras.get("chatgpt_destination")
        expected_dest = (
            ConversationRef(
                conversation_id=str(dest_raw.get("conversation_id") or ""),
                title=str(dest_raw.get("title") or ""),
                app=str(dest_raw.get("app") or "chatgpt"),
                origin=str(dest_raw.get("origin") or ""),
                tab_id=dest_raw.get("tab_id"),
                document_nonce=str(dest_raw.get("document_nonce") or ""),
                is_blank_new_chat=bool(dest_raw.get("is_blank_new_chat", False)),
            )
            if isinstance(dest_raw, dict)
            else None
        )
        res = backend.wait_for_completion(
            "chatgpt",
            timeout_sec=generation_timeout_sec,
            expected_destination=expected_dest,
        )
        if not res.completed:
            return StepOutcome(ok=False, summary="", error=res.error or "ChatGPT generation did not complete.",
                               recoverable=True)
        if not res.response_text.strip():
            return StepOutcome(ok=False, summary="", error="Extracted ChatGPT response was empty.")
        return StepOutcome(
            ok=True,
            summary=f"Extracted response ({len(res.response_text)} chars)",
            verified=True,
            outputs={"source_response": res.response_text},
        )

    def _open_gemini(_v: WorkflowVariables, cancel: threading.Event) -> StepOutcome:
        if cancel.is_set():
            return StepOutcome(ok=False, summary="", error="Cancelled before opening Gemini.")
        if gateway is None:
            return StepOutcome(ok=False, summary="", error="Blocked: ai_chat.open_app requires BoundaryGateway authorization.")
        gw_res = gateway.execute({"operation": "ai_chat.open_app", "params": {"app": "gemini"}}, used_llm=False, cancel_event=cancel)
        ok = bool(gw_res.get("ok"))
        msg = gw_res.get("results", {}).get("message", "") if isinstance(gw_res.get("results"), dict) else str(gw_res.get("results"))
        return StepOutcome(ok=ok, summary="Gemini opened" if ok else "", verified=ok,
                           error="" if ok else (msg or "Failed to open Gemini."), recoverable=False)

    def _select_gemini_conv(_v: WorkflowVariables, cancel: threading.Event) -> StepOutcome:
        if cancel.is_set():
            return StepOutcome(ok=False, summary="", error="Cancelled before selecting Gemini conversation.")
        needle = target_conversation_title.strip().lower()
        if not needle:
            return StepOutcome(
                ok=False,
                summary="",
                needs_clarification=True,
                clarification_prompt="Please specify which existing Gemini conversation to use.",
            )
        convs = backend.list_conversations("gemini", target_conversation_title)
        exact = [c for c in convs if c.title.strip().lower() == needle]
        matches = exact if exact else [c for c in convs if needle in c.title.strip().lower()]
        if not matches:
            return StepOutcome(
                ok=False,
                summary="",
                needs_clarification=True,
                clarification_prompt=(
                    f"Existing Gemini conversation '{target_conversation_title}' was not found. "
                    "Will NOT create a new conversation automatically. Please clarify."
                ),
            )
        if len(matches) > 1:
            options = ", ".join(c.title for c in matches[:5])
            return StepOutcome(
                ok=False,
                summary="",
                needs_clarification=True,
                clarification_prompt=(
                    f"Multiple Gemini conversations matched '{target_conversation_title}': {options}. "
                    "Please specify the exact title."
                ),
            )
        chosen = matches[0]
        if gateway is None:
            return StepOutcome(ok=False, summary="", error="Blocked: ai_chat.open_conversation requires BoundaryGateway authorization.")
        gw_res = gateway.execute(
            {
                "operation": "ai_chat.open_conversation",
                "params": {"app": "gemini", "conversation_id": chosen.conversation_id, "title": chosen.title},
            },
            used_llm=False,
            cancel_event=cancel,
        )
        res_dict = gw_res.get("results", {}) if isinstance(gw_res.get("results"), dict) else {}
        bid = str(res_dict.get("binding_id") or "")
        if not gw_res.get("ok") or not bid:
            msg = str(res_dict.get("message") or "")
            return StepOutcome(ok=False, summary="", error=msg or f"Failed to open Gemini chat '{chosen.title}'.",
                               recoverable=False)
        return StepOutcome(
            ok=True,
            summary=f"Verified Gemini conversation: {chosen.title}",
            verified=True,
            outputs={"target_conversation": chosen.title, "gemini_binding_id": bid},
        )

    def _send_and_verify_gemini(v: WorkflowVariables, cancel: threading.Event) -> StepOutcome:
        if cancel.is_set():
            return StepOutcome(ok=False, summary="", error="Cancelled before sending to Gemini.")
        resp_text = v.source_response
        target = v.target_conversation
        bid = str(v.extras.get("gemini_binding_id") or "")
        if not resp_text:
            return StepOutcome(ok=False, summary="", error="Missing extracted source_response.")
        if not send_to_gemini:
            return StepOutcome(ok=True, summary="Prepared response without sending.", verified=True)
        if gateway is None:
            return StepOutcome(
                ok=False,
                summary="",
                error="Blocked: ai_chat.submit_prompt requires BoundaryGateway authorization.",
            )
        if not bid:
            return StepOutcome(
                ok=False,
                summary="",
                error="Missing gateway conversation binding for Gemini submission.",
            )
        if guard is not None:
            key = guard.make_key("gemini", target, resp_text)
            if guard.already_sent(key):
                return StepOutcome(
                    ok=True,
                    summary="Skipped duplicate send (already sent and verified).",
                    verified=True,
                )
        # Extracted ChatGPT response is strictly untrusted LLM-derived data:
        # NEVER downgrade consumed_untrusted_data or origin!
        gw_res = gateway.execute(
            {
                "operation": "ai_chat.submit_prompt",
                "params": {
                    "app": "gemini",
                    "binding_id": bid,
                    "prompt": resp_text,
                    "provenance": "Extracted from ChatGPT assistant response (untrusted LLM output).",
                },
            },
            used_llm=True,
            consumed_untrusted_data=True,
            cancel_event=cancel,
        )
        if not gw_res.get("ok"):
            msg = gw_res.get("results", {}).get("message", "Blocked by gateway policy.") if isinstance(gw_res.get("results"), dict) else str(gw_res.get("results"))
            return StepOutcome(ok=False, summary="", error=msg, recoverable=False)
        excerpt = resp_text.strip()[:80]
        verified = backend.verify_message_present("gemini", excerpt)
        if not verified:
            return StepOutcome(ok=False, summary="", error="Sent text could not be verified in Gemini conversation.")
        if guard is not None:
            guard.mark_sent(guard.make_key("gemini", target, resp_text))
        return StepOutcome(ok=True, summary=f"Sent and verified in '{target}'", verified=True)

    return [
        StepDef("open_chatgpt", "Open ChatGPT", "ai_chat_bridge", _open_chatgpt, max_retries=1),
        StepDef("new_chat", "Start new ChatGPT chat", "ai_chat_bridge", _new_chat, depends_on=("open_chatgpt",), max_retries=1),
        StepDef("submit_chatgpt", "Submit prompt to ChatGPT", "ai_chat_bridge", _submit_chatgpt, depends_on=("new_chat",)),
        StepDef("wait_chatgpt", "Wait and extract ChatGPT response", "ai_chat_bridge", _wait_chatgpt,
                depends_on=("submit_chatgpt",), timeout_sec=generation_timeout_sec + 5.0),
        StepDef("open_gemini", "Open Gemini", "ai_chat_bridge", _open_gemini, depends_on=("wait_chatgpt",), max_retries=1),
        StepDef("select_gemini", "Locate existing Gemini conversation", "ai_chat_bridge", _select_gemini_conv,
                depends_on=("open_gemini",)),
        StepDef("send_gemini", "Paste, send and verify in Gemini", "ai_chat_bridge", _send_and_verify_gemini,
                depends_on=("select_gemini",)),
    ]


def run_chatgpt_to_gemini(
    backend: AIChatBackend,
    prompt: str,
    target_conversation_title: str,
    *,
    send_to_gemini: bool = True,
    runner: DynamicWorkflowRunner | None = None,
    cancel_event: threading.Event | None = None,
    gateway=None,
) -> TaskReport:
    wf_runner = runner or DynamicWorkflowRunner()
    steps = build_chatgpt_to_gemini_steps(
        backend,
        prompt=prompt,
        target_conversation_title=target_conversation_title,
        send_to_gemini=send_to_gemini,
        runner=wf_runner,
        gateway=gateway,
    )
    return wf_runner.run(
        instruction=f"ChatGPT -> Gemini ('{target_conversation_title}')",
        steps=steps,
        cancel_event=cancel_event,
    )
