from __future__ import annotations

from dataclasses import dataclass
import hmac
import inspect
import json
import os
from pathlib import Path
import re
import secrets
import socket
import struct
import threading
import time
from typing import Any, Callable, Protocol

from core.config_loader import BrowserBridgeSettings
from core.models import (
    ActionOrigin,
    ActionRequest,
    EffectType,
    ExecutionTier,
    PolicyDecision,
)
from core.pii_scrubber import scrub_for_index
from core.policy_engine import PolicyEngine, redact_audit_summary
from skills.mail_reader import MailMessage

ALLOWED_BRIDGE_COMMANDS = frozenset(
    {
        "ping",
        "whatsapp.search_chats",
        "whatsapp.fill_draft",
        "whatsapp.list_group_media",
        "whatsapp.download_group_media_item",
        "whatsapp.download_group_media",
        "whatsapp.attach_file_draft",
        "gmail.search",
        "ai_chat.get_active_conversation",
        "ai_chat.list_conversations",
        "ai_chat.open_app",
        "ai_chat.start_new_chat",
        "ai_chat.open_conversation",
        "ai_chat.submit_prompt",
        "ai_chat.wait_for_completion",
        "ai_chat.verify_message_present",
        "ai_chat.inspect_dom",
    }
)
FORBIDDEN_SEND_COMMANDS = frozenset(
    {
        "whatsapp.send",
        "whatsapp.click_send",
        "gmail.send",
        "gmail.compose",
        "gmail.delete",
        "eval",
        "exec",
    }
)

MAX_DRAFT_MESSAGE_CHARS = 1000
MAX_ATTACH_BYTES = 15 * 1024 * 1024
ATTACH_CHUNK_B64_CHARS = 524288  # multiple of 4 (~512 KB ASCII, safely under 1 MB Native Messaging cap)
_INCOMPLETE_DOWNLOAD_EXTS = frozenset({".crdownload", ".tmp", ".part"})
_CTRL_CHARS_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]+")
_WS_RE = re.compile(r"\s+")

# DOM-level Privacy Blind Spot patterns (OTP, Banking, Auth codes, Password resets)
_DOM_OTP_KEYWORD_RE = re.compile(
    r"(?i)\b(?:"
    r"otp|one[\s-]*time[\s-]*(?:password|passcode|pin|code)|"
    r"verification\s+code|login\s+code|security\s+code|auth(?:entication)?\s+code|"
    r"2fa\s+code|mfa\s+code|mpin|tpin|upi\s+pin|atm\s+pin|cvv|"
    r"netbanking|internet\s+banking|password\s+reset|reset\s+your\s+password|"
    r"secret\s+recovery\s+phrase|seed\s+phrase"
    r")\b"
)
_DOM_BANK_SENDER_RE = re.compile(
    r"(?i)(?:hdfcbank|icicibank|sbi\.co\.in|onlinesbi|axisbank|kotak|yesbank|indusind|"
    r"paytm|phonepe|gpay|razorpay|npci|income\s*tax|uidai|digilocker|epfo)"
)
_DOM_NUMERIC_OTP_RE = re.compile(r"(?<!\d)\d{4,8}(?!\d)")


@dataclass(frozen=True)
class WebWhatsAppChat:
    """Normalized, privacy-scrubbed candidate chat returned from WhatsApp Web DOM."""

    chat_id: str
    display_name: str
    last_message_snippet: str
    is_sensitive: bool = False


@dataclass(frozen=True)
class BrowserBridgeResult:
    ok: bool
    decision: str
    message: str
    chats: tuple[WebWhatsAppChat, ...] = ()
    mail_messages: tuple[MailMessage, ...] = ()
    blind_spot: bool = False
    dispatch_status: str = ""


class BrowserTransport(Protocol):
    """Transport abstraction (real authenticated loopback Native Messaging server or test stub)."""

    @property
    def is_connected(self) -> bool: ...

    def send_command(
        self,
        cmd: str,
        params: dict[str, Any],
        timeout_sec: float | None = None,
        cancel_event: threading.Event | None = None,
    ) -> dict[str, Any]: ...


import unicodedata

_INVISIBLE_UNICODE_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060\ufeff]+")


def _normalize_match_text(raw: Any, max_len: int = 200) -> str:
    txt = unicodedata.normalize("NFKC", str(raw or ""))
    txt = _INVISIBLE_UNICODE_RE.sub("", txt).replace("\u00a0", " ")
    txt = _CTRL_CHARS_RE.sub(" ", txt)
    return _WS_RE.sub(" ", txt).strip()[:max_len]


def _clean_dom_text(raw: Any, max_len: int = 200) -> str:
    return _normalize_match_text(raw, max_len=max_len)


def is_dom_privacy_blind_spot(text: str, sender: str = "") -> tuple[bool, str]:
    """Check scraped DOM text for banking OTPs, PINs, auth codes, or gov-ID/card PII."""
    combined = f"{sender}\n{text}"
    if _DOM_OTP_KEYWORD_RE.search(combined):
        return True, "otp_or_banking_auth_keyword"
    if _DOM_BANK_SENDER_RE.search(combined) and _DOM_NUMERIC_OTP_RE.search(combined):
        return True, "banking_numeric_code"
    scrubbed = scrub_for_index(combined, is_ocr=False)
    if scrubbed.is_sensitive_doc:
        return True, "gov_id_or_payment_card"
    return False, ""


_GMAIL_WEB_URL_RE = re.compile(
    r"^https://mail\.google\.com/mail/u/\d+/#[A-Za-z0-9_./%+:-]{1,300}$"
)


def validate_gmail_web_url(url: str) -> str:
    """Strictly validate a Gmail Web thread/search URL (https, mail.google.com only)."""
    cleaned = str(url or "").strip()
    if not cleaned or not _GMAIL_WEB_URL_RE.match(cleaned):
        return ""
    return cleaned


def scrub_dom_gmail_thread(raw_item: dict[str, Any], dom_blind_enabled: bool = True) -> MailMessage:
    """Scrub an untrusted Gmail Web DOM thread row before UI/LLM exposure."""
    uid = _clean_dom_text(raw_item.get("uid") or raw_item.get("id") or "dom", max_len=64)
    subject = _clean_dom_text(raw_item.get("subject") or "(No subject)", max_len=140)
    sender = _clean_dom_text(raw_item.get("sender") or "Unknown sender", max_len=100)
    date_str = _clean_dom_text(raw_item.get("date") or "", max_len=60)
    snippet = _clean_dom_text(raw_item.get("snippet") or "", max_len=260)
    account = _clean_dom_text(raw_item.get("account") or "", max_len=80)
    safe_url = validate_gmail_web_url(str(raw_item.get("url") or ""))

    if dom_blind_enabled:
        blind, _reason = is_dom_privacy_blind_spot(f"{subject}\n{snippet}", sender=sender)
        if blind:
            return MailMessage(
                uid=uid,
                subject="[Privacy blind spot: OTP/banking/PII email]",
                sender=redact_audit_summary(sender),
                date=date_str,
                snippet="[Privacy blind spot: OTP/banking/PII redacted]",
                is_sensitive=True,
                url="",
                account=account,
            )

    scrubbed = scrub_for_index(f"{subject}\n{snippet}", is_ocr=False)
    if scrubbed.is_sensitive_doc:
        return MailMessage(
            uid=uid,
            subject=redact_audit_summary(subject),
            sender=redact_audit_summary(sender),
            date=date_str,
            snippet="[Sensitive PII redacted from email preview]",
            is_sensitive=True,
            url="",
            account=account,
        )

    return MailMessage(
        uid=uid,
        subject=redact_audit_summary(subject),
        sender=redact_audit_summary(sender),
        date=date_str,
        snippet=redact_audit_summary(snippet)[:260],
        is_sensitive=False,
        url=safe_url,
        account=account,
    )


def scrub_dom_whatsapp_chat(raw_item: dict[str, Any], dom_blind_enabled: bool = True) -> WebWhatsAppChat | None:
    """Scrub an untrusted WhatsApp Web chat search result row."""
    display_name = _clean_dom_text(raw_item.get("display_name") or raw_item.get("name"), max_len=80)
    if not display_name:
        return None
    chat_id = _clean_dom_text(raw_item.get("chat_id") or display_name, max_len=120)
    raw_snip = _clean_dom_text(raw_item.get("last_message_snippet") or raw_item.get("snippet") or "", max_len=160)

    if dom_blind_enabled:
        blind, _reason = is_dom_privacy_blind_spot(raw_snip, sender=display_name)
        if blind:
            return WebWhatsAppChat(
                chat_id=chat_id,
                display_name=redact_audit_summary(display_name),
                last_message_snippet="[Privacy blind spot: OTP/banking/PII redacted]",
                is_sensitive=True,
            )

    scrubbed = scrub_for_index(raw_snip, is_ocr=False)
    if scrubbed.is_sensitive_doc:
        return WebWhatsAppChat(
            chat_id=chat_id,
            display_name=redact_audit_summary(display_name),
            last_message_snippet="[Sensitive PII redacted]",
            is_sensitive=True,
        )

    return WebWhatsAppChat(
        chat_id=chat_id,
        display_name=redact_audit_summary(display_name),
        last_message_snippet=redact_audit_summary(raw_snip)[:140],
        is_sensitive=False,
    )


def _clean_group_query(raw: str) -> str:
    """Clean control chars/whitespace only (LLM extracts clean group name)."""
    return _clean_dom_text(raw, max_len=80)


def verify_alias_in_user_prompt(recipient_alias: str, user_prompt: str) -> bool:
    """Strict Parameter Binding: the target alias MUST appear word-bounded in the trusted user prompt."""
    alias = _normalize_match_text(recipient_alias, max_len=60).lower()
    prompt_low = _normalize_match_text(user_prompt or "", max_len=4000).lower()
    if len(alias) < 2 or not prompt_low:
        return False
    return re.search(rf"(?<!\w){re.escape(alias)}(?!\w)", prompt_low) is not None


def filter_bound_whatsapp_chats(
    chats: list[WebWhatsAppChat],
    recipient_alias: str,
    original_user_prompt: str,
    used_llm: bool,
) -> list[WebWhatsAppChat]:
    """Deterministically bind DOM search results to the user's typed recipient name.

    Prevents the LLM or DOM injection from substituting an unrelated chat name.
    """
    alias_clean = _normalize_match_text(recipient_alias, max_len=60).lower()
    if not alias_clean:
        return []
    if used_llm and not verify_alias_in_user_prompt(alias_clean, original_user_prompt):
        return []

    alias_pat = re.compile(rf"(?<![A-Za-z0-9]){re.escape(alias_clean)}(?![A-Za-z0-9])", re.IGNORECASE)
    matched: list[WebWhatsAppChat] = []
    for chat in chats:
        dn = _normalize_match_text(chat.display_name, max_len=80)
        dn_low = dn.lower()
        if dn_low == alias_clean or alias_pat.search(dn):
            matched.append(chat)
    return matched


def _send_tcp_frame(sock: socket.socket, payload: dict[str, Any], max_bytes: int) -> None:
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    if len(raw) > max_bytes:
        raise ValueError(f"Frame exceeds {max_bytes} bytes.")
    sock.sendall(struct.pack(">I", len(raw)) + raw)


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            return b""
        buf.extend(chunk)
    return bytes(buf)


def _recv_tcp_frame(sock: socket.socket, max_bytes: int) -> dict[str, Any] | None:
    hdr = _recv_exact(sock, 4)
    if not hdr:
        return None
    (length,) = struct.unpack(">I", hdr)
    if length == 0 or length > max_bytes:
        raise ValueError(f"Blocked oversized TCP bridge frame ({length} > {max_bytes}).")
    body = _recv_exact(sock, length)
    if len(body) != length:
        return None
    obj = json.loads(body.decode("utf-8"))
    if not isinstance(obj, dict):
        raise ValueError("Bridge frame must be a JSON object.")
    return obj


class LocalBrowserBridgeServer:
    """Loopback-only authenticated TCP server bridged to Chrome Native Messaging host."""

    def __init__(self, settings: BrowserBridgeSettings) -> None:
        if settings.bind_host != "127.0.0.1":
            raise ValueError(
                f"Refused non-loopback BrowserBridge bind_host '{settings.bind_host}' (must be 127.0.0.1)."
            )
        self._settings = settings
        self._token = secrets.token_hex(32)
        self._token_path = Path(settings.token_file)
        self._sock: socket.socket | None = None
        self._bound_port: int = 0
        self._accept_thread: threading.Thread | None = None
        self._stop_event = threading.Event()

        self._client_lock = threading.Lock()
        self._client_sock: socket.socket | None = None
        self._client_send_lock = threading.Lock()
        self._pending_lock = threading.Lock()
        self._pending: dict[str, tuple[threading.Event, list[dict[str, Any]]]] = {}
        self._req_counter = 0

    @property
    def port(self) -> int:
        return self._bound_port

    @property
    def token(self) -> str:
        return self._token

    @property
    def is_running(self) -> bool:
        return self._sock is not None and not self._stop_event.is_set()

    @property
    def is_connected(self) -> bool:
        with self._client_lock:
            return self._client_sock is not None

    def start(self) -> int:
        if self.is_running:
            return self._bound_port
        self._stop_event.clear()
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            srv.bind(("127.0.0.1", self._settings.port))
        except OSError:
            # Fall back to an ephemeral loopback port if preferred port is occupied
            srv.bind(("127.0.0.1", 0))
        srv.listen(2)
        srv.settimeout(0.5)
        self._sock = srv
        self._bound_port = int(srv.getsockname()[1])
        self._write_token_file()

        t = threading.Thread(target=self._accept_loop, name="browser-bridge-srv", daemon=True)
        self._accept_thread = t
        t.start()
        return self._bound_port

    def _write_token_file(self) -> None:
        self._token_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self._token_path.with_suffix(".tmp")
        payload = {
            "host": "127.0.0.1",
            "port": self._bound_port,
            "token": self._token,
            "pid": os.getpid(),
            "max_frame_bytes": self._settings.max_frame_bytes,
        }
        tmp.write_text(json.dumps(payload), encoding="utf-8")
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, self._token_path)

    def _remove_token_file(self) -> None:
        try:
            if self._token_path.exists():
                self._token_path.unlink()
        except OSError:
            pass

    def _accept_loop(self) -> None:
        while not self._stop_event.is_set() and self._sock is not None:
            try:
                conn, addr = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break

            if addr[0] != "127.0.0.1":
                conn.close()
                continue

            threading.Thread(
                target=self._handle_client,
                args=(conn,),
                name="browser-bridge-client",
                daemon=True,
            ).start()

    def _handle_client(self, conn: socket.socket) -> None:
        conn.settimeout(3.0)
        try:
            auth = _recv_tcp_frame(conn, max_bytes=self._settings.max_frame_bytes)
            if not auth or auth.get("type") != "auth":
                conn.close()
                return
            supplied = str(auth.get("token") or "")
            if not hmac.compare_digest(supplied, self._token):
                _send_tcp_frame(
                    conn,
                    {"type": "auth_error", "error": "Invalid bridge token"},
                    max_bytes=self._settings.max_frame_bytes,
                )
                conn.close()
                return

            _send_tcp_frame(conn, {"type": "auth_ok"}, max_bytes=self._settings.max_frame_bytes)
            conn.settimeout(1.0)

            with self._client_lock:
                old = self._client_sock
                self._client_sock = conn
            if old is not None and old is not conn:
                try:
                    old.close()
                except Exception:
                    pass

            while not self._stop_event.is_set():
                try:
                    msg = _recv_tcp_frame(conn, max_bytes=self._settings.max_frame_bytes)
                except socket.timeout:
                    continue
                if msg is None:
                    break
                if msg.get("type") == "keepalive":
                    continue
                req_id = str(msg.get("id") or "")
                if req_id:
                    with self._pending_lock:
                        entry = self._pending.get(req_id)
                    if entry is not None:
                        ev, box = entry
                        box.append(msg)
                        ev.set()
        except Exception:
            pass
        finally:
            with self._client_lock:
                if self._client_sock is conn:
                    self._client_sock = None
            try:
                conn.close()
            except Exception:
                pass
            # Unblock any waiters cleanly
            with self._pending_lock:
                for ev, box in self._pending.values():
                    if not box:
                        box.append({"ok": False, "error": "Browser bridge disconnected."})
                    ev.set()

    def send_command(
        self,
        cmd: str,
        params: dict[str, Any],
        timeout_sec: float | None = None,
        cancel_event: threading.Event | None = None,
    ) -> dict[str, Any]:
        if cmd in FORBIDDEN_SEND_COMMANDS or cmd not in ALLOWED_BRIDGE_COMMANDS:
            raise ValueError(f"Blocked forbidden browser bridge command: '{cmd}'")
        if cancel_event is not None and cancel_event.is_set():
            return {
                "ok": False,
                "cancelled": True,
                "not_dispatched": True,
                "error": "Cancelled before sending browser command.",
            }
        with self._client_lock:
            conn = self._client_sock
        if conn is None:
            return {
                "ok": False,
                "not_dispatched": True,
                "error": "Browser extension is not connected.",
            }

        wait_sec = timeout_sec if timeout_sec is not None else self._settings.request_timeout_sec
        with self._pending_lock:
            self._req_counter += 1
            req_id = f"req_{self._req_counter}"
            ev = threading.Event()
            box: list[dict[str, Any]] = []
            self._pending[req_id] = (ev, box)

        try:
            with self._client_send_lock:
                if cancel_event is not None and cancel_event.is_set():
                    return {
                        "ok": False,
                        "cancelled": True,
                        "not_dispatched": True,
                        "error": "Cancelled before sending browser command.",
                    }
                _send_tcp_frame(
                    conn,
                    {"id": req_id, "cmd": cmd, "params": params},
                    max_bytes=self._settings.max_frame_bytes,
                )
            deadline = time.monotonic() + max(0.05, float(wait_sec))
            while not ev.is_set():
                if cancel_event is not None and cancel_event.is_set():
                    return {
                        "ok": False,
                        "cancelled": True,
                        "uncertain": True,
                        "error": (
                            "Cancellation requested while awaiting browser response; "
                            "in-flight browser command outcome is uncertain."
                        ),
                    }
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return {
                        "ok": False,
                        "timed_out": True,
                        "uncertain": True,
                        "error": f"Browser bridge timed out after {wait_sec:.0f}s.",
                    }
                ev.wait(timeout=min(0.05, remaining))
            if not box:
                return {"ok": False, "error": "Empty browser bridge response."}
            raw_resp = box[0]
            if not isinstance(raw_resp, dict):
                return {"ok": False, "error": "Invalid browser bridge response envelope."}
            if "id" in raw_resp:
                if raw_resp.get("id") != req_id:
                    return {"ok": False, "error": "Browser bridge response ID mismatch."}
                return {k: v for k, v in raw_resp.items() if k != "id"}
            return dict(raw_resp)
        except Exception as exc:
            return {"ok": False, "error": f"Browser bridge IPC failed: {exc}"}
        finally:
            with self._pending_lock:
                self._pending.pop(req_id, None)

    def stop(self) -> None:
        self._stop_event.set()
        with self._client_lock:
            c = self._client_sock
            self._client_sock = None
        if c is not None:
            try:
                c.close()
            except Exception:
                pass
        if self._sock is not None:
            try:
                self._sock.close()
            except Exception:
                pass
            self._sock = None
        self._remove_token_file()
        if self._accept_thread is not None and self._accept_thread.is_alive():
            self._accept_thread.join(timeout=1.0)


class BrowserBridgeSkill:
    """Zero-setup Chrome Bridge for Draft-Only WhatsApp Web and Read-Only Gmail Web.

    Hard invariants:
    - Every command is routed through PolicyEngine (zero bypass).
    - WhatsApp Web NEVER auto-clicks Send or presses Enter (fill_draft stops at text box).
    - Gmail Web is strictly read-only (zero compose/send/delete).
    - DOM content is scrubbed for banking OTPs, PINs, and gov-ID/card PII before UI/LLM.
    - Recipient disambiguation is performed by the human user, never the LLM.
    """

    name = "browser_bridge"

    def __init__(
        self,
        policy: PolicyEngine,
        settings: BrowserBridgeSettings | None = None,
        transport: BrowserTransport | None = None,
        disambiguate_callback: Callable[[str, list[WebWhatsAppChat]], WebWhatsAppChat | None] | None = None,
    ) -> None:
        self._policy = policy
        self._settings = settings or BrowserBridgeSettings()
        self._owned_server: LocalBrowserBridgeServer | None = None
        if transport is not None:
            self._transport: BrowserTransport = transport
        else:
            self._owned_server = LocalBrowserBridgeServer(self._settings)
            self._transport = self._owned_server
        self._disambiguate_cb = disambiguate_callback

    @property
    def is_enabled(self) -> bool:
        return self._settings.enabled

    @property
    def is_connected(self) -> bool:
        return bool(self._settings.enabled and self._transport.is_connected)

    def set_disambiguate_callback(
        self,
        cb: Callable[[str, list[WebWhatsAppChat]], WebWhatsAppChat | None] | None,
    ) -> None:
        self._disambiguate_cb = cb

    def start(self) -> int:
        if not self._settings.enabled or self._owned_server is None:
            return 0
        return self._owned_server.start()

    def stop(self) -> None:
        if self._owned_server is not None:
            self._owned_server.stop()

    def ping(self, timeout_sec: float = 5.0) -> tuple[bool, str]:
        """Send a read-only Native Messaging ping over the existing transport."""
        if not self._settings.enabled:
            return False, "Browser bridge is disabled."
        if not self._transport.is_connected:
            return False, "Browser bridge extension is not connected."
        bounded = max(1.0, min(float(timeout_sec), 5.0))
        try:
            resp = self._transport.send_command("ping", {}, timeout_sec=bounded)
        except Exception as exc:
            msg = redact_audit_summary(str(exc))[:160] or "Transport error."
            return False, msg
        if isinstance(resp, dict) and resp.get("ok") is True and resp.get("pong") is True:
            return True, "PONG"
        raw_err = resp.get("error") if isinstance(resp, dict) else "Invalid ping response."
        safe_err = redact_audit_summary(str(raw_err or "Invalid ping response."))[:160]
        return False, safe_err

    def chatgpt_readonly_check(self, timeout_sec: float = 10.0) -> tuple[bool, str]:
        """Run strictly read-only ChatGPT identity, listing count, and DOM selector checks."""
        bounded = max(1.0, min(float(timeout_sec), 10.0))
        connected = self.is_connected
        lines = [
            f"Native Messaging connected: {connected}",
        ]
        if not self._settings.enabled:
            lines.append("Status: FAILED — Browser bridge is disabled.")
            return False, "\n".join(lines)
        if not connected:
            lines.append("Status: FAILED — Browser bridge extension is not connected.")
            return False, "\n".join(lines)

        def _safe_send(cmd: str, params: dict[str, Any]) -> tuple[dict[str, Any] | None, str]:
            try:
                r = self._transport.send_command(cmd, params, timeout_sec=bounded)
            except Exception as exc:
                return None, redact_audit_summary(str(exc))[:160] or "Transport error."
            if not isinstance(r, dict) or r.get("ok") is not True:
                err = r.get("error") if isinstance(r, dict) else "Invalid bridge response."
                return None, redact_audit_summary(str(err or "Command failed."))[:160]
            return r, ""

        # A. Minimal active conversation identity summary (exact schema, no conversation_id or title)
        ident, err_a = _safe_send(
            "ai_chat.get_active_conversation",
            {"app": "chatgpt", "identity_summary_only": True},
        )
        if ident is None:
            lines.append(f"Active ChatGPT tab: FAILED — {err_a}")
            return False, "\n".join(lines)

        expected_ident_keys = {"ok", "origin", "document_nonce", "is_blank_new_chat", "tab_id"}
        if set(ident.keys()) != expected_ident_keys:
            lines.append("Active ChatGPT tab: FAILED — Unexpected or missing fields in identity summary response.")
            return False, "\n".join(lines)

        origin = str(ident.get("origin") or "").strip()
        tab_id = ident.get("tab_id")
        doc_nonce = str(ident.get("document_nonce") or "").strip()
        nonce_present = bool(doc_nonce)
        is_blank_raw = ident.get("is_blank_new_chat")
        is_blank_ok = type(is_blank_raw) is bool
        origin_ok = origin == "https://chatgpt.com"
        tab_ok = isinstance(tab_id, int) and not isinstance(tab_id, bool) and tab_id > 0

        lines.extend([
            "Active ChatGPT tab: FOUND",
            f"Origin valid (https://chatgpt.com): {origin_ok}",
            f"Tab ID valid: {tab_ok} ({tab_id if tab_ok else 'invalid'})",
            f"Document nonce present: {nonce_present}",
            f"Conversation state: {('blank-new-chat' if is_blank_raw else 'existing-conversation') if is_blank_ok else 'invalid'}",
        ])
        if not (origin_ok and tab_ok and nonce_present and is_blank_ok):
            lines.append("Status: FAILED — Incomplete or invalid ChatGPT destination identity.")
            return False, "\n".join(lines)

        # B. Strictly count-only conversation listing (exact schema, pinned to captured tab_id)
        listed, err_b = _safe_send(
            "ai_chat.list_conversations",
            {"app": "chatgpt", "query": "", "count_only": True, "tab_id": tab_id},
        )
        if listed is None:
            lines.append(f"Conversation listing: FAILED — {err_b}")
            return False, "\n".join(lines)
        expected_list_keys = {"ok", "origin", "tab_id", "conversation_count"}
        if set(listed.keys()) != expected_list_keys:
            lines.append("Conversation listing: FAILED — Unexpected or missing fields in count-only response.")
            return False, "\n".join(lines)
        if str(listed.get("origin") or "").strip() != "https://chatgpt.com":
            lines.append("Conversation listing: FAILED — Origin mismatch.")
            return False, "\n".join(lines)
        listed_tab_id = listed.get("tab_id")
        if not (isinstance(listed_tab_id, int) and not isinstance(listed_tab_id, bool) and listed_tab_id == tab_id):
            lines.append("Conversation listing: FAILED — Tab ID mismatch during listing.")
            return False, "\n".join(lines)
        conv_count = listed.get("conversation_count")
        if not (isinstance(conv_count, int) and not isinstance(conv_count, bool) and 0 <= conv_count <= 50):
            lines.append("Conversation listing: FAILED — Invalid conversation count.")
            return False, "\n".join(lines)
        lines.append(f"Conversation listing count: {conv_count}")

        # C. Read-only DOM selector availability (exact schema, pinned to captured tab_id)
        dom, err_c = _safe_send("ai_chat.inspect_dom", {"app": "chatgpt", "tab_id": tab_id})
        if dom is None:
            lines.append(f"DOM inspection: FAILED — {err_c}")
            return False, "\n".join(lines)
        expected_dom_keys = {"ok", "origin", "document_nonce", "tab_id", "selectors", "sidebar_link_count"}
        if set(dom.keys()) != expected_dom_keys:
            lines.append("DOM inspection: FAILED — Unexpected or missing fields in DOM inspection response.")
            return False, "\n".join(lines)
        if str(dom.get("origin") or "").strip() != "https://chatgpt.com":
            lines.append("DOM inspection: FAILED — Origin mismatch.")
            return False, "\n".join(lines)
        dom_tab_id = dom.get("tab_id")
        if not (isinstance(dom_tab_id, int) and not isinstance(dom_tab_id, bool) and dom_tab_id == tab_id):
            lines.append("DOM inspection: FAILED — Tab ID mismatch during inspection.")
            return False, "\n".join(lines)
        dom_nonce = str(dom.get("document_nonce") or "").strip()
        if not dom_nonce or dom_nonce != doc_nonce:
            lines.append("DOM inspection: FAILED — Document nonce missing or changed during inspection.")
            return False, "\n".join(lines)
        selectors = dom.get("selectors")
        required_keys = {"prompt_textarea", "send_button", "message_author_role", "sidebar_links"}
        if (
            not isinstance(selectors, dict)
            or set(selectors.keys()) != required_keys
            or not all(type(selectors[k]) is bool for k in required_keys)
        ):
            lines.append("DOM inspection: FAILED — Invalid, missing, or unexpected selector availability flags.")
            return False, "\n".join(lines)
        sidebar_count = dom.get("sidebar_link_count")
        if not (isinstance(sidebar_count, int) and not isinstance(sidebar_count, bool) and sidebar_count >= 0):
            lines.append("DOM inspection: FAILED — Invalid sidebar link count.")
            return False, "\n".join(lines)
        lines.extend([
            "DOM selectors:",
            f"  #prompt-textarea: {selectors['prompt_textarea']}",
            f"  button[data-testid=\"send-button\"]: {selectors['send_button']}",
            f"  [data-message-author-role]: {selectors['message_author_role']}",
            f"  nav a[href*=\"/c/\"]: {selectors['sidebar_links']} (count={min(sidebar_count, 50)})",
            "Status: OK (read-only verification passed; zero prompts submitted)",
        ])
        return True, "\n".join(lines)

    def search_gmail_web(
        self,
        query: str,
        limit: int = 5,
        origin: ActionOrigin = ActionOrigin.USER_DIRECT,
        tier: ExecutionTier = ExecutionTier.TIER_1_UIA_DOM,
        consumed_untrusted_data: bool = False,
    ) -> BrowserBridgeResult:
        cleaned_q = _clean_dom_text(query, max_len=140)
        if not cleaned_q:
            return BrowserBridgeResult(False, PolicyDecision.DENY_POLICY.value, "Mail query cannot be empty.")

        # Block LLM-originated searches explicitly fishing for OTPs/PINs/netbanking
        if self._settings.dom_privacy_blind_enabled and origin == ActionOrigin.LLM_PLANNER:
            blind_q, _ = is_dom_privacy_blind_spot(cleaned_q)
            if blind_q:
                return BrowserBridgeResult(
                    ok=False,
                    decision=PolicyDecision.DENY_PRIVACY_BLIND_SPOT.value,
                    message="[DENY_PRIVACY_BLIND_SPOT] Blocked LLM mail query targeting OTP/banking/PII.",
                    blind_spot=True,
                )

        req = ActionRequest(
            skill="web_gmail",
            action="search",
            tier=tier,
            effect=EffectType.READ_ONLY_WEB,
            origin=origin,
            consumed_untrusted_data=consumed_untrusted_data,
            target_summary=f"Read-only Gmail Web search: {cleaned_q}",
            metadata={"web_host": "mail.google.com"},
        )
        pol = self._policy.evaluate(req)
        if not pol.allowed:
            return BrowserBridgeResult(False, pol.decision.value, f"[{pol.decision.value}] {pol.reason}")

        if not self.is_connected:
            return BrowserBridgeResult(
                False,
                PolicyDecision.DENY_POLICY.value,
                "Chrome Browser Bridge is not connected.",
            )

        capped = max(1, min(int(limit), 8))
        resp = self._transport.send_command(
            "gmail.search",
            {"query": cleaned_q, "limit": capped},
            timeout_sec=self._settings.request_timeout_sec,
        )
        if resp.get("blind_spot") or resp.get("incognito"):
            return BrowserBridgeResult(
                ok=False,
                decision=PolicyDecision.DENY_PRIVACY_BLIND_SPOT.value,
                message=f"[DENY_PRIVACY_BLIND_SPOT] {resp.get('error', 'Incognito/privacy tab blocked.')}",
                blind_spot=True,
            )
        if not resp.get("ok"):
            return BrowserBridgeResult(
                False,
                pol.decision.value,
                f"Gmail Web search failed: {resp.get('error', 'unknown error')}",
            )

        raw_threads = resp.get("threads")
        if not isinstance(raw_threads, list):
            raw_threads = []
        scrubbed = [
            scrub_dom_gmail_thread(item, dom_blind_enabled=self._settings.dom_privacy_blind_enabled)
            for item in raw_threads[:capped]
            if isinstance(item, dict)
        ]
        return BrowserBridgeResult(
            ok=True,
            decision=pol.decision.value,
            message=f"Found {len(scrubbed)} Gmail Web thread(s) for '{cleaned_q}'.",
            mail_messages=tuple(scrubbed),
        )

    def open_gmail_url(
        self,
        url: str,
        origin: ActionOrigin = ActionOrigin.USER_DIRECT,
        tier: ExecutionTier = ExecutionTier.TIER_0_OS_API,
    ) -> BrowserBridgeResult:
        """Open a strictly validated Gmail Web thread/search URL in the user's browser."""
        safe_url = validate_gmail_web_url(url)
        if not safe_url:
            return BrowserBridgeResult(
                ok=False,
                decision=PolicyDecision.DENY_POLICY.value,
                message="Blocked invalid or non-Gmail URL.",
            )
        req = ActionRequest(
            skill="web_gmail",
            action="open",
            tier=tier,
            effect=EffectType.READ_ONLY_WEB,
            origin=origin,
            consumed_untrusted_data=False,
            target_summary=f"Open Gmail Web thread: {safe_url[:140]}",
            metadata={"web_host": "mail.google.com"},
        )
        pol = self._policy.evaluate(req)
        if not pol.allowed:
            return BrowserBridgeResult(
                ok=False,
                decision=pol.decision.value,
                message=f"[{pol.decision.value}] {pol.reason}",
            )
        import webbrowser

        webbrowser.open(safe_url)
        return BrowserBridgeResult(
            ok=True,
            decision=pol.decision.value,
            message="Opened Gmail thread in browser.",
        )

    def search_whatsapp_chats(
        self,
        recipient_alias: str,
        limit: int = 6,
        origin: ActionOrigin = ActionOrigin.USER_DIRECT,
        tier: ExecutionTier = ExecutionTier.TIER_1_UIA_DOM,
        consumed_untrusted_data: bool = False,
        cancel_event: threading.Event | None = None,
    ) -> BrowserBridgeResult:
        cleaned_alias = _clean_dom_text(recipient_alias, max_len=60)
        if not cleaned_alias:
            return BrowserBridgeResult(False, PolicyDecision.DENY_POLICY.value, "Recipient name cannot be empty.")
        if cancel_event is not None and cancel_event.is_set():
            return BrowserBridgeResult(False, PolicyDecision.ABORTED_TOCTOU.value, "Cancelled before WhatsApp lookup.")

        req = ActionRequest(
            skill="web_whatsapp",
            action="search_chats",
            tier=tier,
            effect=EffectType.READ_ONLY_WEB,
            origin=origin,
            consumed_untrusted_data=consumed_untrusted_data,
            target_summary=f"WhatsApp Web chat lookup: {cleaned_alias}",
            metadata={"web_host": "web.whatsapp.com"},
        )
        pol = self._policy.evaluate(req)
        if not pol.allowed:
            return BrowserBridgeResult(False, pol.decision.value, f"[{pol.decision.value}] {pol.reason}")

        if not self.is_connected:
            return BrowserBridgeResult(
                False,
                PolicyDecision.DENY_POLICY.value,
                "Chrome Browser Bridge is not connected.",
            )

        capped = max(1, min(int(limit), 8))
        send_fn = self._transport.send_command
        accepts_cancel = False
        try:
            sig = inspect.signature(send_fn)
            accepts_cancel = any(
                p.kind == inspect.Parameter.VAR_KEYWORD or p.name == "cancel_event"
                for p in sig.parameters.values()
            )
        except (TypeError, ValueError):
            accepts_cancel = False
        if accepts_cancel:
            resp = send_fn(
                "whatsapp.search_chats",
                {"query": cleaned_alias, "limit": capped},
                timeout_sec=self._settings.request_timeout_sec,
                cancel_event=cancel_event,
            )
        else:
            resp = send_fn(
                "whatsapp.search_chats",
                {"query": cleaned_alias, "limit": capped},
                timeout_sec=self._settings.request_timeout_sec,
            )
        if resp.get("cancelled"):
            return BrowserBridgeResult(
                False,
                PolicyDecision.ABORTED_TOCTOU.value,
                resp.get("error", "Cancelled during WhatsApp lookup."),
            )
        if resp.get("blind_spot") or resp.get("incognito"):
            return BrowserBridgeResult(
                ok=False,
                decision=PolicyDecision.DENY_PRIVACY_BLIND_SPOT.value,
                message=f"[DENY_PRIVACY_BLIND_SPOT] {resp.get('error', 'Incognito/privacy tab blocked.')}",
                blind_spot=True,
            )
        if not resp.get("ok"):
            return BrowserBridgeResult(
                False,
                pol.decision.value,
                f"WhatsApp Web search failed: {resp.get('error', 'unknown error')}",
            )

        raw_chats = resp.get("chats")
        if not isinstance(raw_chats, list):
            raw_chats = []
        scrubbed: list[WebWhatsAppChat] = []
        for item in raw_chats[:capped]:
            if isinstance(item, dict):
                c = scrub_dom_whatsapp_chat(item, dom_blind_enabled=self._settings.dom_privacy_blind_enabled)
                if c is not None:
                    scrubbed.append(c)
        return BrowserBridgeResult(
            ok=True,
            decision=pol.decision.value,
            message=f"Found {len(scrubbed)} WhatsApp Web chat(s) for '{cleaned_alias}'.",
            chats=tuple(scrubbed),
        )

    def draft_whatsapp_web(
        self,
        recipient_alias: str,
        message: str,
        original_user_prompt: str,
        used_llm: bool = True,
        consumed_untrusted_data: bool = False,
    ) -> BrowserBridgeResult:
        """Legacy direct entry is intentionally disabled; use BoundaryGateway."""
        return BrowserBridgeResult(
            False,
            PolicyDecision.DENY_POLICY.value,
            "Direct browser draft calls are disabled; use the schema-registered BoundaryGateway.",
        )

    def _poll_new_download(
        self,
        downloads_dir: Path,
        before_names: set[str],
        timeout_sec: float = 15.0,
        expected_filename: str = "",
        expected_ext: str = "",
    ) -> Path | None:
        exp_fn_low = expected_filename.strip().lower()
        exp_ext_low = expected_ext.strip().lower()
        if exp_ext_low and not exp_ext_low.startswith("."):
            exp_ext_low = f".{exp_ext_low}"
        deadline = time.monotonic() + max(0.5, float(timeout_sec))
        while time.monotonic() < deadline:
            try:
                candidates: list[Path] = []
                for p in downloads_dir.iterdir():
                    if not p.is_file():
                        continue
                    if p.name in before_names:
                        continue
                    ext = p.suffix.lower()
                    if ext in _INCOMPLETE_DOWNLOAD_EXTS:
                        continue
                    if exp_ext_low and ext != exp_ext_low:
                        continue
                    if p.stat().st_size > 0:
                        candidates.append(p)
                if candidates:
                    if exp_fn_low:
                        exact = [c for c in candidates if c.name.lower() == exp_fn_low]
                        if exact:
                            return exact[0]
                    candidates.sort(key=lambda x: x.stat().st_mtime_ns, reverse=True)
                    return candidates[0]
            except OSError:
                pass
            time.sleep(0.25)
        return None

    def find_or_download_and_attach_whatsapp(
        self,
        query: str,
        recipient_alias: str,
        source_group: str | None,
        original_user_prompt: str,
        local_finder: Any,
        downloads_dir: Path | None = None,
        download_timeout_sec: float = 15.0,
        used_llm: bool = True,
        sender_filter: str | None = None,
        file_type: str | None = None,
        selector_fn: Callable[[str, list[dict[str, Any]]], str | None] | None = None,
    ) -> BrowserBridgeResult:
        """Unified flow: List Candidates (local + WA group) -> Constrained LLM Select -> ASK -> Draft Attach."""
        import base64
        from datetime import datetime
        import mimetypes

        cleaned_q = _clean_dom_text(query, max_len=140)
        clean_alias = _clean_dom_text(recipient_alias, max_len=60)
        clean_group = _clean_group_query(source_group or "")
        clean_file_type = _clean_dom_text(file_type or "", max_len=20).lower().lstrip(".")
        origin = ActionOrigin.LLM_PLANNER if used_llm else ActionOrigin.USER_DIRECT
        tier = ExecutionTier.TIER_3_LOCAL_LLM if used_llm else ExecutionTier.TIER_1_UIA_DOM

        if not clean_alias:
            return BrowserBridgeResult(False, PolicyDecision.DENY_POLICY.value, "Recipient name cannot be empty.")

        # Strict Parameter Binding: destination recipient (and source group, if used) MUST appear in user prompt
        if used_llm and not verify_alias_in_user_prompt(clean_alias, original_user_prompt):
            return BrowserBridgeResult(
                False,
                PolicyDecision.DENY_POLICY.value,
                f"Blocked by Strict Parameter Binding: recipient '{clean_alias}' did not appear in your original prompt.",
            )
        if used_llm and clean_group:
            prompt_low = (original_user_prompt or "").lower()
            group_tokens = [t.lower() for t in re.findall(r"[A-Za-z0-9]+", clean_group) if len(t) >= 2]
            if not group_tokens or not all(
                re.search(rf"(?<![A-Za-z0-9]){re.escape(tok)}(?![A-Za-z0-9])", prompt_low)
                for tok in group_tokens
            ):
                return BrowserBridgeResult(
                    False,
                    PolicyDecision.DENY_POLICY.value,
                    f"Blocked by Strict Parameter Binding: source group '{clean_group}' did not appear in your original prompt.",
                )

        # 1. Gather local candidates (sanitized metadata only; exclude is_sensitive & > 15 MB)
        target_sources = ["downloads", "local_files", "whatsapp"]
        local_candidates: dict[str, dict[str, Any]] = {}
        sanitized_candidates: list[dict[str, Any]] = []
        blocked_sensitive_name: str | None = None
        blocked_oversize_msg: str | None = None

        if local_finder is not None:
            if int(local_finder.status().get("indexed_total", 0)) == 0:
                local_finder.index_sources(target_sources)
            raw_hits = (
                local_finder.search(
                    query=cleaned_q,
                    enabled_sources=target_sources,
                    limit=10,
                    ext=clean_file_type or None,
                )
                if (cleaned_q or clean_file_type)
                else []
            )
            for idx, h in enumerate(raw_hits):
                hp = Path(h.path)
                if not hp.is_file():
                    continue
                if bool(h.is_sensitive):
                    if blocked_sensitive_name is None:
                        blocked_sensitive_name = hp.name
                    continue
                fsize = hp.stat().st_size
                if fsize > MAX_ATTACH_BYTES:
                    if blocked_oversize_msg is None:
                        blocked_oversize_msg = f"Blocked: '{hp.name}' is {fsize / (1024 * 1024):.1f} MB (max 15 MB)."
                    continue
                cid = f"local:{idx}"
                date_str = ""
                if getattr(h, "mtime_ns", 0):
                    try:
                        date_str = datetime.fromtimestamp(h.mtime_ns / 1_000_000_000).strftime("%Y-%m-%d")
                    except Exception:
                        date_str = ""
                local_candidates[cid] = {
                    "id": cid,
                    "source": "local",
                    "path": hp,
                    "filename": hp.name,
                    "ext": hp.suffix.lower(),
                    "is_sensitive": False,
                }
                sanitized_candidates.append(
                    {
                        "id": cid,
                        "source": "local",
                        "filename": hp.name,
                        "ext": hp.suffix.lower(),
                        "sender": "",
                        "date": date_str,
                    }
                )

        # 2. If source_group is specified, list live group media candidates via WhatsApp Web
        wa_candidates: dict[str, dict[str, Any]] = {}
        chosen_group: WebWhatsAppChat | None = None
        if clean_group:
            if not self.is_connected:
                if not sanitized_candidates:
                    return BrowserBridgeResult(
                        False,
                        PolicyDecision.DENY_POLICY.value,
                        "Chrome Browser Bridge is offline (Chrome: OFF). Click Reload in chrome://extensions and retry.",
                    )
            else:
                list_req = ActionRequest(
                    skill="web_whatsapp",
                    action="download_group_media",
                    tier=tier,
                    effect=EffectType.READ_ONLY_WEB,
                    origin=origin,
                    consumed_untrusted_data=False,
                    target_summary=f"List media in WhatsApp group '{clean_group}': {cleaned_q}",
                    metadata={"web_host": "web.whatsapp.com"},
                )
                list_pol = self._policy.evaluate(list_req)
                if not list_pol.allowed:
                    return BrowserBridgeResult(False, list_pol.decision.value, f"[{list_pol.decision.value}] {list_pol.reason}")

                grp_search = self.search_whatsapp_chats(
                    recipient_alias=clean_group,
                    limit=6,
                    origin=origin,
                    tier=tier,
                    consumed_untrusted_data=False,
                )
                if not grp_search.ok:
                    return grp_search

                grp_matched = filter_bound_whatsapp_chats(
                    list(grp_search.chats),
                    recipient_alias=clean_group,
                    original_user_prompt=original_user_prompt,
                    used_llm=used_llm,
                )
                if not grp_matched:
                    return BrowserBridgeResult(
                        False,
                        PolicyDecision.DENY_POLICY.value,
                        f"No WhatsApp Web group matched '{clean_group}'.",
                        chats=grp_search.chats,
                    )
                if len(grp_matched) == 1:
                    chosen_group = grp_matched[0]
                else:
                    if self._disambiguate_cb is None:
                        return BrowserBridgeResult(
                            False,
                            PolicyDecision.DENY_USER.value,
                            f"Multiple WhatsApp groups matched '{clean_group}'. Disambiguation required.",
                            chats=tuple(grp_matched),
                        )
                    picked_grp = self._disambiguate_cb(clean_group, grp_matched)
                    if picked_grp is None:
                        return BrowserBridgeResult(
                            False,
                            PolicyDecision.DENY_USER.value,
                            f"Cancelled: user did not pick a group for '{clean_group}'.",
                            chats=tuple(grp_matched),
                        )
                    if not any(
                        c.chat_id == picked_grp.chat_id and c.display_name == picked_grp.display_name
                        for c in grp_matched
                    ):
                        return BrowserBridgeResult(
                            False,
                            PolicyDecision.DENY_POLICY.value,
                            "Blocked: selected group not in bound candidate list.",
                            chats=tuple(grp_matched),
                        )
                    chosen_group = picked_grp

                list_resp = self._transport.send_command(
                    "whatsapp.list_group_media",
                    {
                        "group_name": chosen_group.display_name,
                        "search_hint": clean_file_type or cleaned_q[:40],
                    },
                    timeout_sec=self._settings.request_timeout_sec,
                )
                if list_resp.get("blind_spot") or list_resp.get("incognito"):
                    return BrowserBridgeResult(
                        False,
                        PolicyDecision.DENY_PRIVACY_BLIND_SPOT.value,
                        f"[DENY_PRIVACY_BLIND_SPOT] {list_resp.get('error', 'Privacy blind spot detected.')}",
                        blind_spot=True,
                    )
                if list_resp.get("ok") and isinstance(list_resp.get("items"), list):
                    for item in list_resp["items"][:15]:
                        if not isinstance(item, dict):
                            continue
                        item_id = _clean_dom_text(item.get("item_id") or "", max_len=120)
                        fn = _clean_dom_text(item.get("filename") or "", max_len=140)
                        if not item_id or not fn:
                            continue
                        ext_val = _clean_dom_text(item.get("ext") or Path(fn).suffix, max_len=16).lower()
                        sender_val = _clean_dom_text(item.get("sender") or "", max_len=60)
                        date_val = _clean_dom_text(item.get("timestamp") or "", max_len=40)
                        cid = f"wa:{item_id}"
                        if cid in wa_candidates:
                            continue
                        wa_candidates[cid] = {
                            "id": cid,
                            "item_id": item_id,
                            "filename": fn,
                            "ext": ext_val,
                            "sender": sender_val,
                            "date": date_val,
                            "group_name": chosen_group.display_name,
                        }
                        sanitized_candidates.append(
                            {
                                "id": cid,
                                "source": "whatsapp_group",
                                "filename": fn,
                                "ext": ext_val,
                                "sender": sender_val,
                                "date": date_val,
                            }
                        )

        if not sanitized_candidates:
            if blocked_sensitive_name:
                return BrowserBridgeResult(
                    False,
                    PolicyDecision.DENY_POLICY.value,
                    f"Blocked: refusing to attach sensitive/pointer-only file '{blocked_sensitive_name}'.",
                )
            if blocked_oversize_msg:
                return BrowserBridgeResult(
                    False,
                    PolicyDecision.DENY_POLICY.value,
                    blocked_oversize_msg,
                )
            return BrowserBridgeResult(
                False,
                PolicyDecision.DENY_POLICY.value,
                "No file matched your request.",
            )

        # 3. Constrained LLM Selection (validated deterministically against candidate IDs)
        valid_ids = {c["id"] for c in sanitized_candidates}
        selected_id: str | None
        if selector_fn is not None:
            raw_choice = selector_fn(original_user_prompt, sanitized_candidates)
            if not raw_choice or not isinstance(raw_choice, str) or raw_choice not in valid_ids:
                return BrowserBridgeResult(
                    False,
                    PolicyDecision.DENY_POLICY.value,
                    "No file matched your request.",
                )
            selected_id = raw_choice
        else:
            # Deterministic non-LLM fallback when caller invokes method directly without selector
            selected_id = next(iter(local_candidates.keys()), None)
            if selected_id is None:
                return BrowserBridgeResult(
                    False,
                    PolicyDecision.DENY_POLICY.value,
                    "No file matched your request.",
                )

        selected_path: Path | None = None
        selected_is_sensitive = False
        if selected_id in local_candidates:
            selected_path = local_candidates[selected_id]["path"]
            selected_is_sensitive = bool(local_candidates[selected_id]["is_sensitive"])
        elif selected_id in wa_candidates:
            wa_item = wa_candidates[selected_id]
            dl_dir = downloads_dir if downloads_dir is not None else (Path.home() / "Downloads")
            try:
                before_names = {p.name for p in dl_dir.iterdir()} if dl_dir.exists() else set()
            except OSError:
                before_names = set()

            dl_resp = self._transport.send_command(
                "whatsapp.download_group_media_item",
                {
                    "group_name": wa_item["group_name"],
                    "item_id": wa_item["item_id"],
                    "expected_filename": wa_item["filename"],
                },
                timeout_sec=self._settings.request_timeout_sec,
            )
            if dl_resp.get("blind_spot") or dl_resp.get("incognito"):
                return BrowserBridgeResult(
                    False,
                    PolicyDecision.DENY_PRIVACY_BLIND_SPOT.value,
                    f"[DENY_PRIVACY_BLIND_SPOT] {dl_resp.get('error', 'Privacy blind spot detected.')}",
                    blind_spot=True,
                )
            if not dl_resp.get("ok"):
                return BrowserBridgeResult(
                    False,
                    PolicyDecision.DENY_POLICY.value,
                    f"Group download failed: {dl_resp.get('error', 'selected item unavailable')}",
                )

            new_file = self._poll_new_download(
                dl_dir,
                before_names,
                timeout_sec=download_timeout_sec,
                expected_filename=wa_item["filename"],
                expected_ext=wa_item["ext"],
            )
            if new_file is None:
                return BrowserBridgeResult(
                    False,
                    PolicyDecision.DENY_POLICY.value,
                    f"Download clicked for '{wa_item['filename']}', but no matching file finished in Downloads within {int(download_timeout_sec)}s.",
                )
            selected_path = new_file
            if local_finder is not None:
                try:
                    local_finder.index_sources(["downloads"])
                    new_hits = local_finder.search(query=new_file.stem, enabled_sources=["downloads"], limit=5)
                    for nh in new_hits:
                        if Path(nh.path).resolve() == new_file.resolve():
                            selected_is_sensitive = bool(nh.is_sensitive)
                            break
                except Exception:
                    pass
        else:
            return BrowserBridgeResult(
                False,
                PolicyDecision.DENY_POLICY.value,
                "No file matched your request.",
            )

        if selected_path is None or not selected_path.is_file():
            return BrowserBridgeResult(
                False,
                PolicyDecision.DENY_POLICY.value,
                f"Matched file is missing on disk: {selected_path}",
            )

        # 4. Hard security blocks: sensitive/pointer-only and > 15 MB ceiling
        if selected_is_sensitive:
            return BrowserBridgeResult(
                False,
                PolicyDecision.DENY_POLICY.value,
                f"Blocked: refusing to attach sensitive/pointer-only file '{selected_path.name}'.",
            )
        file_size = selected_path.stat().st_size
        if file_size > MAX_ATTACH_BYTES:
            return BrowserBridgeResult(
                False,
                PolicyDecision.DENY_POLICY.value,
                f"Blocked: '{selected_path.name}' is {file_size / (1024 * 1024):.1f} MB (max 15 MB).",
            )

        # 5. Resolve destination recipient via search + binding + human disambiguation
        if not self.is_connected:
            return BrowserBridgeResult(
                False,
                PolicyDecision.DENY_POLICY.value,
                "Chrome Browser Bridge is offline (Chrome: OFF). Click Reload in chrome://extensions and retry.",
            )
        search_res = self.search_whatsapp_chats(
            recipient_alias=clean_alias,
            limit=6,
            origin=origin,
            tier=tier,
            consumed_untrusted_data=False,
        )
        if not search_res.ok:
            return search_res

        matched = filter_bound_whatsapp_chats(
            list(search_res.chats),
            recipient_alias=clean_alias,
            original_user_prompt=original_user_prompt,
            used_llm=used_llm,
        )
        if not matched:
            return BrowserBridgeResult(
                False,
                PolicyDecision.DENY_POLICY.value,
                f"No WhatsApp Web chat matched trusted recipient '{clean_alias}'.",
                chats=search_res.chats,
            )

        if len(matched) == 1:
            chosen = matched[0]
        else:
            if self._disambiguate_cb is None:
                return BrowserBridgeResult(
                    False,
                    PolicyDecision.DENY_USER.value,
                    f"Multiple WhatsApp chats matched '{clean_alias}'. Disambiguation required.",
                    chats=tuple(matched),
                )
            picked = self._disambiguate_cb(clean_alias, matched)
            if picked is None:
                return BrowserBridgeResult(
                    False,
                    PolicyDecision.DENY_USER.value,
                    f"Cancelled: user did not pick a chat for '{clean_alias}'.",
                    chats=tuple(matched),
                )
            if not any(c.chat_id == picked.chat_id and c.display_name == picked.display_name for c in matched):
                return BrowserBridgeResult(
                    False,
                    PolicyDecision.DENY_POLICY.value,
                    "Blocked: selected chat not in bound candidate list.",
                    chats=tuple(matched),
                )
            chosen = picked

        # 6. Mandatory PolicyEngine EXTERNAL_SEND ASK gate
        size_kb = max(1, (file_size + 1023) // 1024)
        attach_req = ActionRequest(
            skill="web_whatsapp",
            action="attach_file_draft",
            tier=tier,
            effect=EffectType.EXTERNAL_SEND,
            origin=origin,
            consumed_untrusted_data=False,
            target_summary=(
                f"WhatsApp FILE DRAFT (you click Send) | "
                f"Chat: {chosen.display_name} | "
                f"File: {selected_path.name} ({size_kb} KB)"
            ),
        )
        pol = self._policy.evaluate(attach_req)
        if not pol.allowed:
            return BrowserBridgeResult(
                False,
                pol.decision.value,
                f"[{pol.decision.value}] {pol.reason}",
                chats=(chosen,),
            )

        # 7. Base64-encode full file ONCE and slice into 524288-char (multiple-of-4) chunks
        raw_bytes = selected_path.read_bytes()
        full_b64 = base64.b64encode(raw_bytes).decode("ascii")
        mime_type = mimetypes.guess_type(selected_path.name)[0] or "application/octet-stream"
        total_chunks = max(1, (len(full_b64) + ATTACH_CHUNK_B64_CHARS - 1) // ATTACH_CHUNK_B64_CHARS)
        transfer_id = secrets.token_hex(8)
        last_resp: dict[str, Any] = {"ok": False, "error": "no chunks sent"}
        for idx in range(total_chunks):
            b64_chunk = full_b64[idx * ATTACH_CHUNK_B64_CHARS : (idx + 1) * ATTACH_CHUNK_B64_CHARS]
            last_resp = self._transport.send_command(
                "whatsapp.attach_file_draft",
                {
                    "chat_id": chosen.chat_id,
                    "expected_display_name": chosen.display_name,
                    "filename": selected_path.name,
                    "mime_type": mime_type,
                    "base64_data": b64_chunk,
                    "transfer_id": transfer_id,
                    "chunk_index": idx,
                    "total_chunks": total_chunks,
                },
                timeout_sec=self._settings.request_timeout_sec,
            )
            if not last_resp.get("ok"):
                break

        if last_resp.get("blind_spot") or last_resp.get("incognito"):
            return BrowserBridgeResult(
                False,
                PolicyDecision.DENY_PRIVACY_BLIND_SPOT.value,
                f"[DENY_PRIVACY_BLIND_SPOT] {last_resp.get('error', 'Privacy blind spot detected.')}",
                chats=(chosen,),
                blind_spot=True,
            )
        if not last_resp.get("ok"):
            return BrowserBridgeResult(
                False,
                pol.decision.value,
                f"WhatsApp Web attach_file_draft failed: {last_resp.get('error', 'unknown error')}",
                chats=(chosen,),
            )

        return BrowserBridgeResult(
            ok=True,
            decision=pol.decision.value,
            message=(
                f"Attached '{selected_path.name}' ({size_kb} KB) to WhatsApp Web draft for "
                f"'{chosen.display_name}'. Review and click Send manually."
            ),
            chats=(chosen,),
        )

    def status(self) -> dict[str, Any]:
        return {
            "enabled": self._settings.enabled,
            "connected": self.is_connected,
            "port": self._owned_server.port if self._owned_server is not None else 0,
            "native_host_name": self._settings.native_host_name,
            "dom_privacy_blind_enabled": self._settings.dom_privacy_blind_enabled,
        }
