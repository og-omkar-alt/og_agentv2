"""Scoped Chrome MV3 BrowserTransport adapter for ChatGPT (Phase 6).

Strictly limited to ``chatgpt`` at ``https://chatgpt.com``.
Does NOT implement Gemini or Instagram, and performs NO authorization decisions
of its own — all side effects must be invoked through ``BoundaryGateway``.
"""
from __future__ import annotations

import threading
from typing import Any

from skills.ai_chat_bridge import ConversationRef, GenerationResult
from skills.browser_bridge import BrowserTransport

CHATGPT_ORIGIN = "https://chatgpt.com"


class BrowserChatGPTBackend:
    """AIChatBackend implementation over the authenticated Native Messaging bridge."""

    def __init__(self, transport: BrowserTransport, *, default_timeout_sec: float = 15.0) -> None:
        self._transport = transport
        self._default_timeout_sec = max(1.0, min(float(default_timeout_sec), 30.0))

    @staticmethod
    def _require_chatgpt(app_name: str) -> None:
        if str(app_name or "").strip().lower() != "chatgpt":
            raise ValueError(f"BrowserChatGPTBackend only supports 'chatgpt', got {app_name!r}.")

    @staticmethod
    def _parse_conversation_ref(raw: Any) -> ConversationRef | None:
        if not isinstance(raw, dict) or raw.get("ok") is False:
            return None
        origin = str(raw.get("origin") or "").strip()
        if origin != CHATGPT_ORIGIN:
            return None
        tab_id = raw.get("tab_id")
        if not isinstance(tab_id, int) or isinstance(tab_id, bool) or tab_id <= 0:
            return None
        nonce = str(raw.get("document_nonce") or "").strip()
        if not nonce:
            return None
        is_blank = bool(raw.get("is_blank_new_chat", False))
        cid = str(raw.get("conversation_id") or "").strip()
        if is_blank and cid:
            return None
        if not is_blank and not cid:
            return None
        title = str(raw.get("title") or ("New chat" if is_blank else cid)).strip()[:160]
        return ConversationRef(
            conversation_id=cid,
            title=title,
            app="chatgpt",
            origin=origin,
            tab_id=tab_id,
            document_nonce=nonce,
            is_blank_new_chat=is_blank,
        )

    def _send(
        self,
        cmd: str,
        params: dict[str, Any] | None = None,
        *,
        timeout_sec: float | None = None,
        cancel_event: threading.Event | None = None,
    ) -> dict[str, Any]:
        if cancel_event is not None and cancel_event.is_set():
            return {"ok": False, "cancelled": True, "not_dispatched": True, "error": f"Cancelled before {cmd}."}
        if not self._transport.is_connected:
            return {"ok": False, "not_dispatched": True, "error": "Browser bridge extension is not connected."}
        resp = self._transport.send_command(
            cmd,
            dict(params or {}),
            timeout_sec=timeout_sec if timeout_sec is not None else self._default_timeout_sec,
            cancel_event=cancel_event,
        )
        return dict(resp) if isinstance(resp, dict) else {"ok": False, "error": "Malformed bridge response."}

    def open_app(self, app_name: str) -> bool:
        self._require_chatgpt(app_name)
        resp = self._send("ai_chat.open_app", {"app": "chatgpt"})
        return bool(resp.get("ok") and self._parse_conversation_ref(resp) is not None)

    def start_new_chat(self, app_name: str) -> bool:
        self._require_chatgpt(app_name)
        resp = self._send("ai_chat.start_new_chat", {"app": "chatgpt"})
        ref = self._parse_conversation_ref(resp)
        return bool(resp.get("ok") and ref is not None and ref.is_blank_new_chat)

    def list_conversations(self, app_name: str, query: str) -> list[ConversationRef]:
        self._require_chatgpt(app_name)
        resp = self._send("ai_chat.list_conversations", {"app": "chatgpt", "query": str(query or "")[:160]})
        if not resp.get("ok"):
            return []
        out: list[ConversationRef] = []
        for item in resp.get("conversations") or []:
            ref = self._parse_conversation_ref(item)
            if ref is not None and not ref.is_blank_new_chat:
                out.append(ref)
        return out

    def open_conversation(self, app_name: str, ref: ConversationRef) -> bool:
        self._require_chatgpt(app_name)
        if not ref.conversation_id:
            return False
        params: dict[str, Any] = {"app": "chatgpt", "conversation_id": ref.conversation_id}
        if ref.tab_id is not None:
            params["tab_id"] = ref.tab_id
        resp = self._send("ai_chat.open_conversation", params)
        parsed = self._parse_conversation_ref(resp)
        return bool(resp.get("ok") and parsed is not None and parsed.conversation_id == ref.conversation_id)

    def get_active_conversation(self, app_name: str) -> ConversationRef | None:
        self._require_chatgpt(app_name)
        resp = self._send("ai_chat.get_active_conversation", {"app": "chatgpt"})
        if not resp.get("ok"):
            return None
        return self._parse_conversation_ref(resp)

    def get_active_conversation_title(self, app_name: str) -> str:
        ref = self.get_active_conversation(app_name)
        return ref.title if ref is not None else ""

    def submit_prompt(
        self,
        app_name: str,
        text: str,
        *,
        expected_destination: ConversationRef | None = None,
        cancel_event: threading.Event | None = None,
    ) -> bool:
        self._require_chatgpt(app_name)
        if expected_destination is None:
            raise ValueError("submit_prompt requires an explicit expected_destination binding.")
        if expected_destination.origin != CHATGPT_ORIGIN:
            raise ValueError(f"Expected destination origin mismatch: {expected_destination.origin!r}")
        if not isinstance(expected_destination.tab_id, int) or expected_destination.tab_id <= 0:
            raise ValueError("Expected destination must include a valid Chrome tab_id.")
        if not expected_destination.document_nonce:
            raise ValueError("Expected destination must include a document_nonce.")
        if not text.strip():
            return False
        resp = self._send(
            "ai_chat.submit_prompt",
            {
                "app": "chatgpt",
                "text": text,
                "expected_destination": expected_destination.to_expected_destination(),
            },
            cancel_event=cancel_event,
        )
        return bool(resp.get("ok") and resp.get("submitted") and resp.get("verified"))

    def wait_for_completion(self, app_name: str, timeout_sec: float = 25.0) -> GenerationResult:
        self._require_chatgpt(app_name)
        bounded = max(1.0, min(float(timeout_sec), 25.0))
        resp = self._send(
            "ai_chat.wait_for_completion",
            {"app": "chatgpt", "timeout_sec": bounded},
            timeout_sec=bounded + 5.0,
        )
        if not resp.get("ok") or not resp.get("completed"):
            return GenerationResult(
                completed=False,
                response_text=str(resp.get("response_text") or ""),
                error=str(resp.get("error") or "ChatGPT generation did not complete."),
            )
        return GenerationResult(
            completed=True,
            response_text=str(resp.get("response_text") or ""),
            error="",
        )

    def verify_message_present(self, app_name: str, text_excerpt: str) -> bool:
        self._require_chatgpt(app_name)
        excerpt = str(text_excerpt or "").strip()
        if not excerpt:
            return False
        resp = self._send("ai_chat.verify_message_present", {"app": "chatgpt", "text_excerpt": excerpt})
        return bool(resp.get("ok") and resp.get("present"))
