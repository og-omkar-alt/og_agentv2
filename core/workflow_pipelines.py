"""Reusable multi-app workflow builders composing existing skills with full verification."""
from __future__ import annotations

from dataclasses import dataclass
import inspect
import threading
from typing import Any, Callable

from core.browser_gateway_driver import DraftDispatchStatus
from core.workflow_engine import (
    DynamicWorkflowRunner,
    ReservationState,
    StepDef,
    StepOutcome,
    TaskReport,
    WorkflowVariables,
)
from skills.browser_bridge import WebWhatsAppChat, filter_bound_whatsapp_chats
from skills.youtube_search import YouTubeSearchSkill, YouTubeVideo, validate_youtube_watch_url


@dataclass(frozen=True)
class DraftCallResult:
    """Explicit structured result carrying dispatch state without error-text inference."""

    ok: bool
    info: str
    verified: bool
    dispatch_status: DraftDispatchStatus


def _accepts_cancel_event(fn: Callable[..., Any]) -> bool:
    """Pre-invocation signature check (avoids unsafe TypeError retry after side effects)."""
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


def build_youtube_to_whatsapp_steps(
    *,
    youtube: YouTubeSearchSkill,
    topic: str,
    contact_name: str,
    search_chats_fn: Callable[[str], tuple[bool, list[WebWhatsAppChat], str]],
    fill_draft_fn: Callable[[WebWhatsAppChat, str, str], tuple[bool, str, bool]],
    channel: str | None = None,
    title_keywords: list[str] | None = None,
    position: int | None = None,
    message_prefix: str = "",
    original_user_prompt: str = "",
    used_llm: bool = False,
    runner: DynamicWorkflowRunner | None = None,
    browser_timeout_sec: float = 35.0,
    confirm_timeout_sec: float = 45.0,
) -> list[StepDef]:
    """Build ordered, verified steps for transferring a YouTube link to WhatsApp (draft-only)."""
    guard = runner.duplicate_guard if runner is not None else None
    found_videos: list[YouTubeVideo] = []
    chosen_chat_box: list[WebWhatsAppChat] = []
    compose_timeout_sec = max(float(browser_timeout_sec) + float(confirm_timeout_sec) + 10.0, 90.0)

    def _search_yt(_v: WorkflowVariables, cancel: threading.Event) -> StepOutcome:
        if cancel.is_set():
            return StepOutcome(ok=False, summary="", error="Cancelled before YouTube search.")
        try:
            vids = youtube.search(topic, limit=5)
        except Exception as exc:
            return StepOutcome(ok=False, summary="", error=f"YouTube search failed: {exc}", recoverable=True)
        if cancel.is_set():
            return StepOutcome(ok=False, summary="", error="Cancelled during YouTube search.")
        if not vids:
            return StepOutcome(ok=False, summary="", error=f"No YouTube videos found for '{topic}'.")
        found_videos.clear()
        found_videos.extend(vids)
        return StepOutcome(ok=True, summary=f"YouTube searched ({len(vids)} results)", verified=True)

    def _identify_video(v: WorkflowVariables, cancel: threading.Event) -> StepOutcome:
        if cancel.is_set():
            return StepOutcome(ok=False, summary="", error="Cancelled before video selection.")
        chosen, candidates, msg = youtube.select_video(
            found_videos,
            channel=channel,
            title_keywords=title_keywords,
            position=position,
        )
        if chosen is None:
            opts = "\n".join(f"{i}. {c.title} ({c.channel})" for i, c in enumerate(candidates[:5], 1))
            return StepOutcome(
                ok=False,
                summary=msg,
                needs_clarification=True,
                clarification_prompt=f"{msg}\n{opts}" if opts else msg,
            )
        return StepOutcome(
            ok=True,
            summary=f"Video identified: {chosen.title}",
            verified=True,
            outputs={"video_title": chosen.title, "video_url": chosen.url},
        )

    def _verify_url(v: WorkflowVariables, cancel: threading.Event) -> StepOutcome:
        if cancel.is_set():
            return StepOutcome(ok=False, summary="", error="Cancelled before URL verification.")
        try:
            safe_url = validate_youtube_watch_url(v.video_url)
        except ValueError as exc:
            return StepOutcome(ok=False, summary="", error=str(exc))
        v.set("video_url", safe_url)
        return StepOutcome(ok=True, summary=f"Canonical video URL captured: {safe_url}", verified=True)

    def _open_and_search_wa(_v: WorkflowVariables, cancel: threading.Event) -> StepOutcome:
        if cancel.is_set():
            return StepOutcome(ok=False, summary="", error="Cancelled before WhatsApp lookup.")
        if _accepts_cancel_event(search_chats_fn):
            ok, chats, err = search_chats_fn(contact_name, cancel_event=cancel)  # type: ignore[call-arg]
        else:
            ok, chats, err = search_chats_fn(contact_name)
        if cancel.is_set():
            return StepOutcome(ok=False, summary="", error="Cancelled during WhatsApp lookup.")
        if not ok:
            return StepOutcome(ok=False, summary="", error=err or "WhatsApp Web search failed.", recoverable=True)
        bound = filter_bound_whatsapp_chats(
            chats,
            recipient_alias=contact_name,
            original_user_prompt=original_user_prompt or contact_name,
            used_llm=used_llm,
        )
        if not bound:
            return StepOutcome(
                ok=False,
                summary="",
                needs_clarification=True,
                clarification_prompt=f"No WhatsApp chat matched '{contact_name}'. Please verify the exact contact name.",
            )
        if len(bound) > 1:
            opts = "\n".join(f"{i}. {c.display_name}" for i, c in enumerate(bound[:5], 1))
            return StepOutcome(
                ok=False,
                summary="",
                needs_clarification=True,
                clarification_prompt=f"Multiple WhatsApp chats matched '{contact_name}'. Choose one:\n{opts}",
            )
        chosen_chat_box.clear()
        chosen_chat_box.append(bound[0])
        return StepOutcome(
            ok=True,
            summary=f"WhatsApp opened and contact verified: {bound[0].display_name}",
            verified=True,
            outputs={"contact_name": bound[0].display_name},
        )

    def _verify_contact(v: WorkflowVariables, cancel: threading.Event) -> StepOutcome:
        if cancel.is_set():
            return StepOutcome(ok=False, summary="", error="Cancelled before contact verification.")
        if not chosen_chat_box or chosen_chat_box[0].display_name != v.contact_name:
            return StepOutcome(ok=False, summary="", error="Contact binding lost before compose step.")
        return StepOutcome(ok=True, summary=f"Contact verified: {v.contact_name}", verified=True)

    def _fill_and_verify(v: WorkflowVariables, cancel: threading.Event) -> StepOutcome:
        if cancel.is_set():
            return StepOutcome(ok=False, summary="", error="Cancelled before composing WhatsApp draft.")
        chat = chosen_chat_box[0]
        msg_text = f"{message_prefix.strip()} {v.video_url}".strip() if message_prefix.strip() else v.video_url
        key = ""
        if guard is not None:
            key = guard.make_key("whatsapp", chat.display_name, msg_text)
            reserved, existing_state = guard.reserve_with_state(key)
            if not reserved:
                if existing_state == ReservationState.COMMITTED:
                    return StepOutcome(
                        ok=True,
                        summary="Skipped duplicate draft: identical draft was previously verified.",
                        verified=True,
                    )
                return StepOutcome(
                    ok=False,
                    summary="",
                    error=(
                        "An earlier identical draft operation is still unresolved (IN_FLIGHT). "
                        "Refusing to retry or report success."
                    ),
                    recoverable=False,
                )
        if cancel.is_set():
            if guard is not None and key:
                guard.release(key)
            return StepOutcome(ok=False, summary="", error="Cancelled before composing WhatsApp draft.")
        try:
            if _accepts_cancel_event(fill_draft_fn):
                raw_res = fill_draft_fn(chat, msg_text, contact_name, cancel_event=cancel)  # type: ignore[call-arg]
            else:
                raw_res = fill_draft_fn(chat, msg_text, contact_name)
        except Exception as exc:
            # Uncertain outcome: keep reservation to prevent duplicate draft on retry.
            return StepOutcome(
                ok=False,
                summary="",
                error=f"Outcome uncertain. Please inspect WhatsApp Web. ({exc})",
                recoverable=False,
            )

        if isinstance(raw_res, DraftCallResult):
            ok, info, verified, d_status = raw_res.ok, raw_res.info, raw_res.verified, raw_res.dispatch_status
            if d_status == DraftDispatchStatus.NOT_DISPATCHED:
                if guard is not None and key:
                    guard.release(key)
                return StepOutcome(
                    ok=False,
                    summary="",
                    error=info or "Draft was not dispatched.",
                    recoverable=False,
                )
            if d_status == DraftDispatchStatus.UNCERTAIN or not ok or not verified:
                # Retain IN_FLIGHT for any UNCERTAIN or unverified dispatch.
                err_msg = info or "Draft outcome could not be verified."
                if "outcome uncertain. please inspect whatsapp web." not in err_msg.lower():
                    err_msg = f"Outcome uncertain. Please inspect WhatsApp Web. ({err_msg})"
                return StepOutcome(ok=False, summary="", error=err_msg, recoverable=False)
            if guard is not None and key:
                guard.commit(key)
            if cancel.is_set():
                return StepOutcome(
                    ok=False,
                    summary="",
                    error="Outcome uncertain. Please inspect WhatsApp Web. (Draft completed after cancellation was requested.)",
                    recoverable=False,
                )
            return StepOutcome(ok=True, summary=info or "Draft composed and verified.", verified=True)

        # Legacy 3-tuple fallback for simple unit-test callbacks (never infers NOT_DISPATCHED from text).
        ok, info, verified = raw_res
        if not ok:
            low_info = (info or "").lower()
            uncertain = any(
                tok in low_info for tok in ("timed out", "timeout", "aborted", "uncertain", "cancelled")
            )
            if guard is not None and key and not uncertain:
                guard.release(key)
            err_msg = info or "Failed to compose WhatsApp message."
            if uncertain and "outcome uncertain. please inspect whatsapp web." not in low_info:
                err_msg = f"Outcome uncertain. Please inspect WhatsApp Web. ({err_msg})"
            return StepOutcome(ok=False, summary="", error=err_msg, recoverable=False)
        if not verified:
            return StepOutcome(
                ok=False,
                summary="",
                error="Outcome uncertain. Please inspect WhatsApp Web. (Composer/message could not be verified.)",
                recoverable=False,
            )
        if guard is not None and key:
            guard.commit(key)
        if cancel.is_set():
            return StepOutcome(
                ok=False,
                summary="",
                error="Outcome uncertain. Please inspect WhatsApp Web. (Draft completed after cancellation was requested.)",
                recoverable=False,
            )
        return StepOutcome(ok=True, summary=info or "Draft composed and verified.", verified=True)

    return [
        StepDef("yt_search", "YouTube opened and searched", "youtube_search", _search_yt, max_retries=1, timeout_sec=15.0),
        StepDef("yt_select", "Video identified", "youtube_search", _identify_video, depends_on=("yt_search",), timeout_sec=5.0),
        StepDef("yt_url", "Video URL captured", "youtube_search", _verify_url, depends_on=("yt_select",), timeout_sec=5.0),
        StepDef("wa_open", "WhatsApp opened", "browser_bridge", _open_and_search_wa, depends_on=("yt_url",), max_retries=0, timeout_sec=max(float(browser_timeout_sec) + 5.0, 40.0)),
        StepDef("wa_contact", "Contact verified", "browser_bridge", _verify_contact, depends_on=("wa_open",), timeout_sec=5.0),
        StepDef("wa_compose", "Message composed and verified", "browser_bridge", _fill_and_verify,
                depends_on=("wa_contact",), requires_authorization=True, timeout_sec=compose_timeout_sec),
    ]


def run_youtube_to_whatsapp(
    *,
    youtube: YouTubeSearchSkill,
    topic: str,
    contact_name: str,
    search_chats_fn: Callable[[str], tuple[bool, list[WebWhatsAppChat], str]],
    fill_draft_fn: Callable[[WebWhatsAppChat, str, str], tuple[bool, str, bool]],
    channel: str | None = None,
    title_keywords: list[str] | None = None,
    position: int | None = None,
    message_prefix: str = "",
    original_user_prompt: str = "",
    used_llm: bool = False,
    authorized: bool = False,
    runner: DynamicWorkflowRunner | None = None,
    cancel_event: threading.Event | None = None,
    browser_timeout_sec: float = 35.0,
    confirm_timeout_sec: float = 45.0,
) -> TaskReport:
    wf_runner = runner or DynamicWorkflowRunner()
    steps = build_youtube_to_whatsapp_steps(
        youtube=youtube,
        topic=topic,
        contact_name=contact_name,
        search_chats_fn=search_chats_fn,
        fill_draft_fn=fill_draft_fn,
        channel=channel,
        title_keywords=title_keywords,
        position=position,
        message_prefix=message_prefix,
        original_user_prompt=original_user_prompt,
        used_llm=used_llm,
        runner=wf_runner,
        browser_timeout_sec=browser_timeout_sec,
        confirm_timeout_sec=confirm_timeout_sec,
    )
    return wf_runner.run(
        instruction=f"Search YouTube for '{topic}' and send link to '{contact_name}' on WhatsApp",
        steps=steps,
        cancel_event=cancel_event,
        authorized_external_side_effects=authorized,
    )
