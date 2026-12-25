"""Gateway-owned adapter for the existing privacy-scrubbed browser bridge."""
from __future__ import annotations

import inspect
from dataclasses import dataclass
from enum import Enum
from typing import Any, Callable


class DraftDispatchStatus(str, Enum):
    COMPLETED = "COMPLETED"
    UNCERTAIN = "UNCERTAIN"
    NOT_DISPATCHED = "NOT_DISPATCHED"


class DraftDispatchError(RuntimeError):
    """Structured exception carrying explicit dispatch status across driver/gateway."""

    def __init__(self, message: str, dispatch_status: DraftDispatchStatus = DraftDispatchStatus.UNCERTAIN) -> None:
        super().__init__(message)
        self.dispatch_status = dispatch_status

from core.models import ActionOrigin, ActionRequest, EffectType, ExecutionTier, PolicyDecision
from skills.browser_bridge import BrowserBridgeResult, BrowserBridgeSkill, WebWhatsAppChat, filter_bound_whatsapp_chats, verify_alias_in_user_prompt


@dataclass(frozen=True)
class BoundChat:
    alias: str
    chat: WebWhatsAppChat
    original_prompt: str


def _accepts_cancel_event(fn: Callable[..., Any]) -> bool:
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return False
    for param in sig.parameters.values():
        if param.kind == inspect.Parameter.VAR_KEYWORD:
            return True
        if param.name == "cancel_event" and param.kind in (
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
            inspect.Parameter.KEYWORD_ONLY,
        ):
            return True
    return False


class BrowserGatewayDriver:
    """No planner-facing method performs more than one browser effect."""

    def __init__(self, bridge: BrowserBridgeSkill):
        self._bridge = bridge

    def search_chats(self, alias: str, original_prompt: str, used_llm: bool,
                     cancel_event=None) -> tuple[BrowserBridgeResult, BoundChat | None]:
        if used_llm and not verify_alias_in_user_prompt(alias, original_prompt):
            return BrowserBridgeResult(False, PolicyDecision.DENY_POLICY.value,
                f"Blocked by Strict Parameter Binding: recipient '{alias}' did not appear in your original prompt."), None
        if cancel_event is not None and cancel_event.is_set():
            return BrowserBridgeResult(False, PolicyDecision.ABORTED_TOCTOU.value,
                "Cancelled before WhatsApp chat lookup."), None
        res = self._bridge.search_whatsapp_chats(
            alias, origin=ActionOrigin.LLM_PLANNER if used_llm else ActionOrigin.USER_DIRECT,
            tier=ExecutionTier.TIER_3_LOCAL_LLM if used_llm else ExecutionTier.TIER_1_UIA_DOM,
            cancel_event=cancel_event,
        )
        if not res.ok:
            return res, None
        matches = filter_bound_whatsapp_chats(list(res.chats), alias, original_prompt, used_llm)
        if not matches:
            return BrowserBridgeResult(False, PolicyDecision.DENY_POLICY.value,
                f"No WhatsApp Web chat matched trusted recipient '{alias}'.", chats=res.chats), None
        if len(matches) > 1:
            callback = self._bridge._disambiguate_cb
            if callback is None:
                return BrowserBridgeResult(False, PolicyDecision.DENY_USER.value,
                    f"Multiple WhatsApp chats matched '{alias}'; disambiguation required.", chats=tuple(matches)), None
            chosen = callback(alias, list(matches))
            if chosen is None:
                return BrowserBridgeResult(False, PolicyDecision.DENY_USER.value,
                    f"Cancelled: no chat selected for '{alias}'.", chats=tuple(matches)), None
            if not any(x.chat_id == chosen.chat_id and x.display_name == chosen.display_name for x in matches):
                return BrowserBridgeResult(False, PolicyDecision.DENY_POLICY.value,
                    "Selected chat was not in the bound candidate set.", chats=tuple(matches)), None
        else:
            chosen = matches[0]
        return BrowserBridgeResult(True, res.decision, f"Bound chat: {chosen.display_name}.", chats=(chosen,)), BoundChat(alias, chosen, original_prompt)

    def search_gmail(self, query: str, limit: int = 5, used_llm: bool = True) -> BrowserBridgeResult:
        return self._bridge.search_gmail_web(query, origin=ActionOrigin.LLM_PLANNER if used_llm else ActionOrigin.USER_DIRECT,
            tier=ExecutionTier.TIER_3_LOCAL_LLM if used_llm else ExecutionTier.TIER_1_UIA_DOM, limit=limit)

    def fill_draft(self, bound: BoundChat, message: str, provenance: str,
                   consumed_untrusted_data: bool, used_llm: bool = True,
                   before_dispatch: Callable[[], None] | None = None,
                   cancel_event=None) -> BrowserBridgeResult:
        # Re-search the bound alias immediately before confirmation. Never select a
        # different result here; changed/ambiguous state aborts this confirmation.
        origin = ActionOrigin.LLM_PLANNER if used_llm else ActionOrigin.USER_DIRECT
        tier = ExecutionTier.TIER_3_LOCAL_LLM if used_llm else ExecutionTier.TIER_1_UIA_DOM
        if cancel_event is not None and cancel_event.is_set():
            return BrowserBridgeResult(False, PolicyDecision.ABORTED_TOCTOU.value,
                "Cancelled before WhatsApp destination revalidation.", chats=(bound.chat,),
                dispatch_status=DraftDispatchStatus.NOT_DISPATCHED.value)
        fresh = self._bridge.search_whatsapp_chats(
            bound.alias, origin=origin, tier=tier, cancel_event=cancel_event
        )
        if cancel_event is not None and cancel_event.is_set():
            return BrowserBridgeResult(False, PolicyDecision.ABORTED_TOCTOU.value,
                "Cancelled during WhatsApp destination revalidation.", chats=fresh.chats,
                dispatch_status=DraftDispatchStatus.NOT_DISPATCHED.value)
        fresh_named = [c for c in fresh.chats
                       if c.display_name.casefold() == bound.chat.display_name.casefold()]
        same_binding = next((c for c in fresh_named if c.chat_id == bound.chat.chat_id), None)
        # WhatsApp's preview and list position can change while the user is
        # reviewing the confirmation. A unique exact-name result is still the
        # same unambiguous destination; duplicate names require the old binding.
        if not fresh.ok or (same_binding is None and len(fresh_named) != 1):
            return BrowserBridgeResult(False, PolicyDecision.ABORTED_TOCTOU.value,
                "Destination changed after lookup. Aborted; search and confirm again.", chats=fresh.chats,
                dispatch_status=DraftDispatchStatus.NOT_DISPATCHED.value)
        chat = same_binding or fresh_named[0]
        snippet = chat.last_message_snippet or "(no preview)"
        envelope = (
            "External WhatsApp draft; this fills the compose box and never sends.\n"
            f"Channel: WhatsApp Web\nRecipient: {chat.display_name}\n"
            f"Disambiguation context (last message): {snippet}\n"
            f"Provenance: {provenance}\nExact draft:\n{message}"
        )
        req = ActionRequest("web_whatsapp", "fill_draft", tier, EffectType.EXTERNAL_SEND,
            origin=origin, consumed_untrusted_data=consumed_untrusted_data,
            target_summary=envelope)
        pol = self._bridge._policy.evaluate(req)
        review_id = self._bridge._policy._audit.log_external_review(
            "WhatsApp Web", chat.display_name, envelope, pol.decision.value,
            "approved-confirmation-complete" if pol.allowed else "blocked-or-denied",
        )
        if not pol.allowed:
            return BrowserBridgeResult(False, pol.decision.value, f"[{pol.decision.value}] {pol.reason}", chats=(chat,),
                dispatch_status=DraftDispatchStatus.NOT_DISPATCHED.value)
        # The extension independently re-reads the active header and aborts on a
        # mismatch immediately before filling. It has no Send/Enter code path.
        if before_dispatch is not None:
            try:
                before_dispatch()
            except Exception as exc:
                self._bridge._policy._audit.update_external_review_state(
                    review_id, "ABORTED", "blocked-before-draft-dispatch"
                )
                return BrowserBridgeResult(
                    False,
                    PolicyDecision.DENY_POLICY.value,
                    str(exc),
                    chats=(chat,),
                    dispatch_status=DraftDispatchStatus.NOT_DISPATCHED.value,
                )
        if cancel_event is not None and cancel_event.is_set():
            self._bridge._policy._audit.update_external_review_state(
                review_id, "CANCELLED", "cancelled-before-draft-fill"
            )
            return BrowserBridgeResult(
                False,
                PolicyDecision.ABORTED_TOCTOU.value,
                "Cancelled before transmitting WhatsApp draft command.",
                chats=(chat,),
                dispatch_status=DraftDispatchStatus.NOT_DISPATCHED.value,
            )
        draft_params = {
            "chat_id": chat.chat_id,
            "search_alias": bound.alias,
            "expected_display_name": chat.display_name,
            "expected_snippet": chat.last_message_snippet,
            "message": message,
        }
        try:
            if _accepts_cancel_event(self._bridge._transport.send_command):
                response = self._bridge._transport.send_command(
                    "whatsapp.fill_draft",
                    draft_params,
                    timeout_sec=self._bridge._settings.request_timeout_sec,
                    cancel_event=cancel_event,
                )
            else:
                response = self._bridge._transport.send_command(
                    "whatsapp.fill_draft",
                    draft_params,
                    timeout_sec=self._bridge._settings.request_timeout_sec,
                )
        except Exception as exc:
            self._bridge._policy._audit.update_external_review_state(review_id, "UNCERTAIN", "exception-during-dispatch")
            raise DraftDispatchError(str(exc), dispatch_status=DraftDispatchStatus.UNCERTAIN) from exc
        if response.get("not_dispatched"):
            if response.get("cancelled"):
                self._bridge._policy._audit.update_external_review_state(
                    review_id, "CANCELLED", "cancelled-before-draft-fill"
                )
            else:
                self._bridge._policy._audit.update_external_review_state(
                    review_id, "ABORTED", "not-dispatched-before-draft-fill"
                )
            return BrowserBridgeResult(
                False,
                PolicyDecision.ABORTED_TOCTOU.value,
                response.get("error", "Draft was not dispatched."),
                chats=(chat,),
                dispatch_status=DraftDispatchStatus.NOT_DISPATCHED.value,
            )
        if response.get("cancelled") or response.get("uncertain") or response.get("timed_out"):
            self._bridge._policy._audit.update_external_review_state(review_id, "UNCERTAIN", "cancelled-or-timeout-in-flight")
            return BrowserBridgeResult(
                False,
                PolicyDecision.ABORTED_TOCTOU.value,
                f"Outcome uncertain. Please inspect WhatsApp Web. ({response.get('error', 'interrupted while awaiting browser response')})",
                chats=(chat,),
                dispatch_status=DraftDispatchStatus.UNCERTAIN.value,
            )
        if response.get("blind_spot") or response.get("incognito"):
            self._bridge._policy._audit.update_external_review_state(review_id, PolicyDecision.DENY_PRIVACY_BLIND_SPOT.value, "aborted-privacy-guard")
            return BrowserBridgeResult(False, PolicyDecision.DENY_PRIVACY_BLIND_SPOT.value,
                "[DENY_PRIVACY_BLIND_SPOT] Browser privacy guard blocked the fill.", chats=(chat,), blind_spot=True,
                dispatch_status=DraftDispatchStatus.NOT_DISPATCHED.value)
        if not response.get("ok"):
            self._bridge._policy._audit.update_external_review_state(review_id, "UNCERTAIN", "ambiguous-dispatch-failure")
            return BrowserBridgeResult(False, PolicyDecision.ABORTED_TOCTOU.value,
                f"Draft fill aborted: {response.get('error', 'bridge failure')}", chats=(chat,),
                dispatch_status=DraftDispatchStatus.UNCERTAIN.value)
        self._bridge._policy._audit.update_external_review_state(review_id, pol.decision.value, "draft-filled-not-sent")
        return BrowserBridgeResult(True, pol.decision.value,
            f"Filled draft for {chat.display_name}. Review it in WhatsApp Web; it was not sent.", chats=(chat,),
            dispatch_status=DraftDispatchStatus.COMPLETED.value)
