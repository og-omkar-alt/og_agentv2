"""Reusable multi-app workflow builders composing existing skills with full verification."""
from __future__ import annotations

import threading
from typing import Any, Callable

from core.workflow_engine import (
    DynamicWorkflowRunner,
    StepDef,
    StepOutcome,
    TaskReport,
    WorkflowVariables,
)
from skills.browser_bridge import WebWhatsAppChat, filter_bound_whatsapp_chats
from skills.youtube_search import YouTubeSearchSkill, YouTubeVideo, validate_youtube_watch_url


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
) -> list[StepDef]:
    """Build verified 6-step YouTube -> WhatsApp workflow (draft-only safe by default)."""
    guard = runner.duplicate_guard if runner is not None else None
    found_videos: list[YouTubeVideo] = []
    chosen_chat_box: list[WebWhatsAppChat] = []

    def _search_yt(_v: WorkflowVariables, _c: threading.Event) -> StepOutcome:
        try:
            vids = youtube.search(topic, limit=5)
        except Exception as exc:
            return StepOutcome(ok=False, summary="", error=f"YouTube search failed: {exc}", recoverable=True)
        if not vids:
            return StepOutcome(ok=False, summary="", error=f"No YouTube videos found for '{topic}'.")
        found_videos.clear()
        found_videos.extend(vids)
        return StepOutcome(ok=True, summary=f"YouTube searched ({len(vids)} results)", verified=True)

    def _identify_video(v: WorkflowVariables, _c: threading.Event) -> StepOutcome:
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

    def _verify_url(v: WorkflowVariables, _c: threading.Event) -> StepOutcome:
        try:
            safe_url = validate_youtube_watch_url(v.video_url)
        except ValueError as exc:
            return StepOutcome(ok=False, summary="", error=str(exc))
        v.set("video_url", safe_url)
        return StepOutcome(ok=True, summary=f"Canonical video URL captured: {safe_url}", verified=True)

    def _open_and_search_wa(_v: WorkflowVariables, _c: threading.Event) -> StepOutcome:
        ok, chats, err = search_chats_fn(contact_name)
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

    def _verify_contact(v: WorkflowVariables, _c: threading.Event) -> StepOutcome:
        if not chosen_chat_box or chosen_chat_box[0].display_name != v.contact_name:
            return StepOutcome(ok=False, summary="", error="Contact binding lost before compose step.")
        return StepOutcome(ok=True, summary=f"Contact verified: {v.contact_name}", verified=True)

    def _fill_and_verify(v: WorkflowVariables, _c: threading.Event) -> StepOutcome:
        chat = chosen_chat_box[0]
        msg_text = f"{message_prefix.strip()} {v.video_url}".strip() if message_prefix.strip() else v.video_url
        if guard is not None:
            key = guard.make_key("whatsapp", chat.display_name, msg_text)
            if guard.already_sent(key):
                return StepOutcome(
                    ok=True,
                    summary="Skipped duplicate send (already drafted/sent).",
                    verified=True,
                )
        ok, info, verified = fill_draft_fn(chat, msg_text, contact_name)
        if not ok:
            return StepOutcome(ok=False, summary="", error=info or "Failed to compose WhatsApp message.")
        if not verified:
            return StepOutcome(ok=False, summary="", error="Composer/message could not be verified.")
        if guard is not None:
            guard.mark_sent(guard.make_key("whatsapp", chat.display_name, msg_text))
        return StepOutcome(ok=True, summary=info or "Draft composed and verified.", verified=True)

    return [
        StepDef("yt_search", "YouTube opened and searched", "youtube_search", _search_yt, max_retries=1),
        StepDef("yt_select", "Video identified", "youtube_search", _identify_video, depends_on=("yt_search",)),
        StepDef("yt_url", "Video URL captured", "youtube_search", _verify_url, depends_on=("yt_select",)),
        StepDef("wa_open", "WhatsApp opened", "browser_bridge", _open_and_search_wa, depends_on=("yt_url",), max_retries=1),
        StepDef("wa_contact", "Contact verified", "browser_bridge", _verify_contact, depends_on=("wa_open",)),
        StepDef("wa_compose", "Message composed and verified", "browser_bridge", _fill_and_verify,
                depends_on=("wa_contact",), requires_authorization=True),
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
    )
    return wf_runner.run(
        instruction=f"Search YouTube for '{topic}' and send link to '{contact_name}' on WhatsApp",
        steps=steps,
        cancel_event=cancel_event,
        authorized_external_side_effects=authorized,
    )
