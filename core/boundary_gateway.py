"""Slice-1 gateway. Planned operations enter drivers only through execute()."""
from __future__ import annotations

from dataclasses import dataclass
import inspect
import json
from pathlib import Path
import subprocess
import sys
import time
from typing import Callable, Mapping
from urllib.parse import urlparse

from core.models import AuditRecord
from core.storage import AuditStore
from core.browser_gateway_driver import BoundChat, BrowserGatewayDriver, DraftDispatchError, DraftDispatchStatus
from core.memory_store import MemoryStore
from core.models import ActionOrigin, ActionRequest, EffectType, ExecutionTier


@dataclass(frozen=True)
class ParameterRule:
    name: str
    kind: str
    required: bool = True
    max_length: int = 512
    minimum: int | None = None
    maximum: int | None = None


@dataclass(frozen=True)
class OperationSchema:
    name: str
    effects: tuple[str, ...]
    parameters: tuple[ParameterRule, ...]
    driver: str

    @classmethod
    def load(cls, raw: Mapping[str, object]) -> "OperationSchema":
        if set(raw) != {"name", "effects", "parameters", "driver"}:
            raise ValueError("schema has missing or extra fields")
        effects = raw["effects"]
        if not isinstance(effects, (list, tuple)) or len(effects) != 1 or not all(isinstance(x, str) and x in {"read_only_local", "read_only_web", "external_send", "file_write", "os_state", "ui_input"} for x in effects):
            raise ValueError("operation must declare exactly one effect class")
        params = raw["parameters"]
        if not isinstance(params, (list, tuple)):
            raise ValueError("parameters must be a static list")
        rules = []
        names: set[str] = set()
        for item in params:
            if not isinstance(item, Mapping) or set(item) - {"name", "kind", "required", "max_length", "minimum", "maximum"}:
                raise ValueError("invalid parameter rule")
            if not isinstance(item.get("name"), str) or item.get("kind") not in ("string", "integer"):
                raise ValueError("invalid parameter rule")
            if not item["name"] or item["name"] in names:
                raise ValueError("parameter names must be unique and non-empty")
            names.add(item["name"])
            if "required" in item and type(item["required"]) is not bool:
                raise ValueError("required must be boolean")
            if "max_length" in item and (type(item["max_length"]) is not int or item["max_length"] < 1):
                raise ValueError("max_length must be a positive integer")
            if any(k in item and type(item[k]) is not int for k in ("minimum", "maximum")):
                raise ValueError("integer bounds must be integers")
            if item.get("minimum") is not None and item.get("maximum") is not None and item["minimum"] > item["maximum"]:
                raise ValueError("invalid integer bounds")
            rules.append(ParameterRule(item["name"], item["kind"], bool(item.get("required", True)),
                                       int(item.get("max_length", 512)), item.get("minimum"), item.get("maximum")))
        if not isinstance(raw["name"], str) or not raw["name"] or not isinstance(raw["driver"], str) or not raw["driver"]:
            raise ValueError("invalid schema identity")
        return cls(raw["name"], tuple(effects), tuple(rules), raw["driver"])

    def validate(self, params: object) -> dict[str, object]:
        if not isinstance(params, dict):
            raise ValueError("parameters must be an object")
        allowed = {r.name for r in self.parameters}
        if set(params) - allowed:
            raise ValueError("extra parameters are forbidden")
        out: dict[str, object] = {}
        for rule in self.parameters:
            if rule.name not in params:
                if rule.required:
                    raise ValueError(f"missing parameter: {rule.name}")
                continue
            value = params[rule.name]
            if rule.kind == "string" and (not isinstance(value, str) or len(value) > rule.max_length):
                raise ValueError(f"invalid {rule.name}")
            if rule.kind == "integer" and (not isinstance(value, int) or isinstance(value, bool)):
                raise ValueError(f"invalid {rule.name}")
            if rule.kind == "integer" and ((rule.minimum is not None and value < rule.minimum) or (rule.maximum is not None and value > rule.maximum)):
                raise ValueError(f"out-of-range {rule.name}")
            out[rule.name] = value
        return out


FILE_SEARCH_SCHEMA = OperationSchema.load({
    "name": "find_local_file", "effects": ["read_only_local"], "driver": "local_file",
    "parameters": [{"name": "query", "kind": "string", "max_length": 256}, {"name": "limit", "kind": "integer", "minimum": 1, "maximum": 20}],
})
GMAIL_SEARCH_SCHEMA = OperationSchema.load({
    "name": "web_gmail.search", "effects": ["read_only_web"], "driver": "browser_bridge",
    "parameters": [{"name": "query", "kind": "string", "max_length": 140}, {"name": "limit", "kind": "integer", "minimum": 1, "maximum": 10}],
})
MEMORY_WRITE_SCHEMA = OperationSchema.load({
    "name": "memory.approve_entry", "effects": ["file_write"], "driver": "memory",
    "parameters": [{"name": "text", "kind": "string", "max_length": 500}],
})


@dataclass(frozen=True)
class Intent:
    operation: str
    params: dict[str, object]


class KillSwitch:
    def __init__(self) -> None:
        self.enabled = True


class _LocalFileDriver:
    """Private read-only file search capability; only BoundaryGateway references it."""
    def __init__(self, root: str | Path):
        self.root = Path(root).resolve()

    def search(self, query: str, limit: int) -> list[dict[str, str]]:
        q = query.casefold()
        hits = []
        for path in self.root.rglob("*"):
            if len(hits) >= max(1, min(limit, 20)):
                break
            try:
                if path.is_file() and q in path.name.casefold():
                    hits.append({"name": path.name, "path": str(path), "preview": ""})
                elif path.is_file() and path.stat().st_size <= 256_000 and path.suffix.lower() in {".txt", ".md", ".py", ".json", ".yaml", ".yml"}:
                    body = path.read_text(encoding="utf-8", errors="replace")
                    if q in body.casefold():
                        line = next((x.strip() for x in body.splitlines() if q in x.casefold()), "")
                        hits.append({"name": path.name, "path": str(path), "preview": line[:240]})
            except (OSError, PermissionError):
                continue
        return hits


class BoundaryGateway:
    """The sole planned-intent entry point and the only owner of driver objects."""
    def __init__(self, root: str | Path, audit: AuditStore, kill_switch: KillSwitch | None = None,
                 checkpoint_hook: Callable[[str], None] | None = None, planner_timeout: float = 70.0,
                 browser_driver: BrowserGatewayDriver | None = None, policy=None,
                 memory_path: str | Path | None = None,
                 planner_endpoint: str = "http://127.0.0.1:11434", planner_model: str = "qwen3:4b",
                 local_finder=None, ai_chat_backend=None, instagram_backend=None, desktop_apps=None):
        self._root = Path(root).resolve()
        self._audit = audit
        self._kill = kill_switch or KillSwitch()
        self._hook = checkpoint_hook
        self._planner_timeout = planner_timeout
        endpoint = urlparse(planner_endpoint)
        if endpoint.scheme != "http" or endpoint.hostname not in {"127.0.0.1", "localhost", "::1"}:
            raise ValueError("planner endpoint must be loopback HTTP")
        self._planner_endpoint = planner_endpoint.rstrip("/")
        self._planner_model = planner_model
        self._schemas = {FILE_SEARCH_SCHEMA.name: FILE_SEARCH_SCHEMA}
        self._schemas[MEMORY_WRITE_SCHEMA.name] = MEMORY_WRITE_SCHEMA
        self._browser = browser_driver
        self._bound: dict[str, BoundChat] = {}
        self._bound_created: dict[str, float] = {}
        self._bound_ai_convs: dict[str, tuple[Any, float]] = {}
        self._policy = policy
        self._memory = MemoryStore(memory_path or (self._root / ".agent_memory.json"))
        self._local_finder = local_finder
        self._ai_chat = ai_chat_backend
        self._instagram = instagram_backend
        self._desktop = desktop_apps
        if browser_driver is not None:
            self._schemas.update({
                "web_whatsapp.search_chats": OperationSchema.load({"name": "web_whatsapp.search_chats", "effects": ["read_only_web"], "driver": "browser_bridge", "parameters": [{"name": "alias", "kind": "string", "max_length": 60}]}),
                "web_whatsapp.fill_draft": OperationSchema.load({"name": "web_whatsapp.fill_draft", "effects": ["external_send"], "driver": "browser_bridge", "parameters": [{"name": "bound_id", "kind": "string", "max_length": 64}, {"name": "message", "kind": "string", "max_length": 1000}]}),
                "web_gmail.search": GMAIL_SEARCH_SCHEMA,
            })
        if ai_chat_backend is not None:
            self._schemas.update({
                "ai_chat.list_conversations": OperationSchema.load({"name": "ai_chat.list_conversations", "effects": ["read_only_web"], "driver": "ai_chat", "parameters": [{"name": "app", "kind": "string", "max_length": 32}, {"name": "query", "kind": "string", "max_length": 160}]}),
                "ai_chat.open_app": OperationSchema.load({"name": "ai_chat.open_app", "effects": ["os_state"], "driver": "ai_chat", "parameters": [{"name": "app", "kind": "string", "max_length": 32}]}),
                "ai_chat.start_new_chat": OperationSchema.load({"name": "ai_chat.start_new_chat", "effects": ["ui_input"], "driver": "ai_chat", "parameters": [{"name": "app", "kind": "string", "max_length": 32}]}),
                "ai_chat.open_conversation": OperationSchema.load({"name": "ai_chat.open_conversation", "effects": ["ui_input"], "driver": "ai_chat", "parameters": [{"name": "app", "kind": "string", "max_length": 32}, {"name": "conversation_id", "kind": "string", "max_length": 160}, {"name": "title", "kind": "string", "max_length": 160}]}),
                "ai_chat.submit_prompt": OperationSchema.load({"name": "ai_chat.submit_prompt", "effects": ["external_send"], "driver": "ai_chat", "parameters": [{"name": "app", "kind": "string", "max_length": 32}, {"name": "binding_id", "kind": "string", "max_length": 64}, {"name": "prompt", "kind": "string", "max_length": 16000}, {"name": "provenance", "kind": "string", "max_length": 240, "required": False}]}),
            })
        if instagram_backend is not None:
            self._schemas.update({
                "instagram.open_app": OperationSchema.load({"name": "instagram.open_app", "effects": ["os_state"], "driver": "instagram", "parameters": []}),
                "instagram.open_reels": OperationSchema.load({"name": "instagram.open_reels", "effects": ["ui_input"], "driver": "instagram", "parameters": []}),
                "instagram.inspect_reel": OperationSchema.load({"name": "instagram.inspect_reel", "effects": ["read_only_web"], "driver": "instagram", "parameters": []}),
                "instagram.like_reel": OperationSchema.load({"name": "instagram.like_reel", "effects": ["ui_input"], "driver": "instagram", "parameters": [{"name": "expected_reel_id", "kind": "string", "max_length": 120}, {"name": "context", "kind": "string", "max_length": 400, "required": False}]}),
            })
        if desktop_apps is not None:
            self._schemas.update({
                "desktop.list_windows": OperationSchema.load({"name": "desktop.list_windows", "effects": ["read_only_local"], "driver": "desktop", "parameters": []}),
                "desktop.open_app": OperationSchema.load({"name": "desktop.open_app", "effects": ["os_state"], "driver": "desktop", "parameters": [{"name": "app_name", "kind": "string", "max_length": 120}, {"name": "arg", "kind": "string", "max_length": 512, "required": False}]}),
                "desktop.open_file": OperationSchema.load({"name": "desktop.open_file", "effects": ["os_state"], "driver": "desktop", "parameters": [{"name": "path", "kind": "string", "max_length": 512}]}),
                "desktop.open_folder": OperationSchema.load({"name": "desktop.open_folder", "effects": ["os_state"], "driver": "desktop", "parameters": [{"name": "path", "kind": "string", "max_length": 512}]}),
                "desktop.focus_window": OperationSchema.load({"name": "desktop.focus_window", "effects": ["ui_input"], "driver": "desktop", "parameters": [{"name": "title_substring", "kind": "string", "max_length": 200}]}),
            })
        if local_finder is not None:
            self._schemas["desktop.reveal_file"] = OperationSchema.load({"name": "desktop.reveal_file", "effects": ["os_state"], "driver": "desktop_reveal", "parameters": [{"name": "path", "kind": "string", "max_length": 512}]})
        self.__file_driver = _LocalFileDriver(self._root)

    @staticmethod
    def _is_valid_ai_ref(ref: Any, app_name: str) -> bool:
        if ref is None or str(getattr(ref, "app", "")).strip().lower() != app_name:
            return False
        cid = str(getattr(ref, "conversation_id", "")).strip()
        is_blank = bool(getattr(ref, "is_blank_new_chat", False))
        origin = str(getattr(ref, "origin", "")).strip()
        tab_id = getattr(ref, "tab_id", None)
        nonce = str(getattr(ref, "document_nonce", "")).strip()
        has_full_browser_id = (
            bool(origin)
            and isinstance(tab_id, int)
            and not isinstance(tab_id, bool)
            and tab_id > 0
            and bool(nonce)
        )
        if app_name == "chatgpt":
            if origin != "https://chatgpt.com" or not has_full_browser_id:
                return False
            return (not cid) if is_blank else bool(cid)
        if is_blank:
            return (not cid) and has_full_browser_id
        return bool(cid)

    @classmethod
    def _ai_ref_matches(cls, expected: Any, actual: Any, app_name: str) -> bool:
        if not cls._is_valid_ai_ref(expected, app_name) or not cls._is_valid_ai_ref(actual, app_name):
            return False
        exp_blank = bool(getattr(expected, "is_blank_new_chat", False))
        act_blank = bool(getattr(actual, "is_blank_new_chat", False))
        if exp_blank != act_blank:
            return False
        if exp_blank:
            return (
                str(getattr(expected, "origin", "")).strip() == str(getattr(actual, "origin", "")).strip()
                and getattr(expected, "tab_id", None) == getattr(actual, "tab_id", None)
                and str(getattr(expected, "document_nonce", "")).strip() == str(getattr(actual, "document_nonce", "")).strip()
            )
        if str(getattr(expected, "conversation_id", "")).strip() != str(getattr(actual, "conversation_id", "")).strip():
            return False
        exp_origin = str(getattr(expected, "origin", "")).strip()
        if exp_origin and str(getattr(actual, "origin", "")).strip() != exp_origin:
            return False
        exp_tab = getattr(expected, "tab_id", None)
        if exp_tab is not None and getattr(actual, "tab_id", None) != exp_tab:
            return False
        exp_nonce = str(getattr(expected, "document_nonce", "")).strip()
        if exp_nonce and str(getattr(actual, "document_nonce", "")).strip() != exp_nonce:
            return False
        return True

    @classmethod
    def _ai_ref_identity_key(cls, ref: Any) -> tuple[Any, ...]:
        if bool(getattr(ref, "is_blank_new_chat", False)):
            return (
                "blank",
                str(getattr(ref, "origin", "")).strip(),
                getattr(ref, "tab_id", None),
                str(getattr(ref, "document_nonce", "")).strip(),
            )
        return (
            "conv",
            str(getattr(ref, "conversation_id", "")).strip(),
            str(getattr(ref, "origin", "")).strip(),
            getattr(ref, "tab_id", None),
            str(getattr(ref, "document_nonce", "")).strip(),
        )

    @classmethod
    def _is_new_ai_transition(cls, prev_ref: Any, cand_ref: Any, app_name: str) -> bool:
        if not cls._is_valid_ai_ref(prev_ref, app_name) or not cls._is_valid_ai_ref(cand_ref, app_name):
            return False
        prev_blank = bool(getattr(prev_ref, "is_blank_new_chat", False))
        cand_blank = bool(getattr(cand_ref, "is_blank_new_chat", False))
        if prev_blank:
            # Blank baseline must NEVER silently transition to an existing conversation,
            # nor jump to a different origin or tab. Same verified blank identity (no-op)
            # or a different verified blank document_nonce in the same tab/origin is allowed.
            if not cand_blank:
                return False
            return (
                str(getattr(cand_ref, "origin", "")).strip() == str(getattr(prev_ref, "origin", "")).strip()
                and getattr(cand_ref, "tab_id", None) == getattr(prev_ref, "tab_id", None)
            )
        if cand_blank:
            return True
        return str(getattr(cand_ref, "conversation_id", "")).strip() != str(getattr(prev_ref, "conversation_id", "")).strip()

    @staticmethod
    def _serialize_ai_ref(ref: Any) -> dict[str, object]:
        out: dict[str, object] = {
            "conversation_id": str(getattr(ref, "conversation_id", "")),
            "title": str(getattr(ref, "title", "")),
            "app": str(getattr(ref, "app", "")),
        }
        origin = str(getattr(ref, "origin", "")).strip()
        if origin:
            out["origin"] = origin
        tab_id = getattr(ref, "tab_id", None)
        if tab_id is not None:
            out["tab_id"] = tab_id
        nonce = str(getattr(ref, "document_nonce", "")).strip()
        if nonce:
            out["document_nonce"] = nonce
        out["is_blank_new_chat"] = bool(getattr(ref, "is_blank_new_chat", False))
        return out

    def _wait_for_new_ai_conversation(
        self,
        app_name: str,
        previous_id: str | Any,
        cancel_event=None,
        timeout_sec: float = 0.5,
        poll_interval_sec: float = 0.02,
        required_stable_reads: int = 2,
    ) -> tuple[Any | None, str, bool]:
        """Poll until a genuinely new, stable, provider-matching conversation identity is observed.

        Requires a trustworthy baseline (`previous_id` non-empty string or valid ConversationRef);
        never accepts any stable identity when the baseline is missing.
        """
        if isinstance(previous_id, str):
            prev_id_str = previous_id.strip()
            if not prev_id_str:
                return None, "Cannot verify a new conversation without a valid previous conversation ID.", False
            prev_ref = None
        else:
            prev_ref = previous_id
            prev_id_str = ""
            if not self._is_valid_ai_ref(prev_ref, app_name):
                return None, "Cannot verify a new conversation without a valid previous conversation identity.", False

        deadline = time.monotonic() + max(0.05, float(timeout_sec))
        last_candidate_key: tuple[Any, ...] | None = None
        stable_count = 0
        while True:
            if cancel_event is not None and cancel_event.is_set():
                return None, "Cancelled while waiting for new conversation identity.", True
            ref = self._ai_chat.get_active_conversation(app_name)
            valid = self._is_valid_ai_ref(ref, app_name)
            if valid:
                is_new = (
                    (str(ref.conversation_id).strip() != prev_id_str and not bool(getattr(ref, "is_blank_new_chat", False)))
                    if prev_ref is None
                    else self._is_new_ai_transition(prev_ref, ref, app_name)
                )
                if not is_new:
                    last_candidate_key = None
                    stable_count = 0
                else:
                    cand_key = self._ai_ref_identity_key(ref)
                    if cand_key == last_candidate_key:
                        stable_count += 1
                        if stable_count >= required_stable_reads:
                            return ref, "", False
                    else:
                        last_candidate_key = cand_key
                        stable_count = 1
            else:
                last_candidate_key = None
                stable_count = 0
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return (
                    None,
                    "Could not verify a genuinely new, stable conversation identity before timeout.",
                    False,
                )
            wait_for = min(poll_interval_sec, remaining)
            if cancel_event is not None:
                if cancel_event.wait(timeout=wait_for):
                    return None, "Cancelled while waiting for new conversation identity.", True
            else:
                time.sleep(wait_for)

    def _checkpoint(self, name: str) -> None:
        if self._hook:
            self._hook(name)
        if not self._kill.enabled:
            raise PermissionError(f"kill switch blocked at {name}")

    def plan(self, request: str) -> dict[str, object]:
        self._checkpoint("before_planning")
        if not isinstance(request, str) or len(request) > 4096:
            raise ValueError("invalid user request")
        proc = subprocess.Popen([sys.executable, "-m", "core.planner_stub"], stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                cwd=str(Path(__file__).resolve().parents[1]), env=self._planner_environment())
        try:
            out, child_error = proc.communicate(
                json.dumps({"request": request, "memory": self._memory.list()[-20:]}), timeout=self._planner_timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            try:
                proc.communicate(timeout=1.0)
            except subprocess.TimeoutExpired:
                pass
            raise TimeoutError("planner timed out")
        if proc.returncode != 0:
            detail = (child_error or "").strip().splitlines()[-1:]
            suffix = f": {detail[0][:160]}" if detail else ""
            raise RuntimeError(f"planner process failed{suffix}")
        return self._decode_planner_message(out)

    def _planner_environment(self) -> dict[str, str]:
        # Do not forward credentials or unrelated application environment to planner.
        allowed = ("PATH", "SystemRoot", "WINDIR", "TEMP", "TMP")
        env = {k: __import__("os").environ[k] for k in allowed if k in __import__("os").environ}
        env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1])
        env["LOCAL_OS_AGENT_OLLAMA_ENDPOINT"] = self._planner_endpoint
        env["LOCAL_OS_AGENT_OLLAMA_MODEL"] = self._planner_model
        env["LOCAL_OS_AGENT_OLLAMA_TIMEOUT"] = str(max(1.0, self._planner_timeout - 5.0))
        return env

    @staticmethod
    def _decode_planner_message(raw: str) -> dict[str, object]:
        if not isinstance(raw, str) or len(raw) > 8192:
            raise ValueError("invalid IPC frame")
        msg = json.loads(raw)
        if not isinstance(msg, dict) or set(msg) != {"operation", "params"}:
            raise ValueError("invalid IPC message shape")
        if not isinstance(msg["operation"], str):
            raise ValueError("invalid operation")
        if msg["operation"] == "respond":
            params = msg["params"]
            if not isinstance(params, dict) or set(params) != {"text"} or not isinstance(params["text"], str) or len(params["text"]) > 2048:
                raise ValueError("invalid respond result")
        elif msg["operation"] == "find_local_file":
            FILE_SEARCH_SCHEMA.validate(msg["params"])
        elif msg["operation"] == "web_whatsapp.draft":
            p = msg["params"]
            if not isinstance(p, dict) or set(p) != {"recipient", "message"}:
                raise ValueError("invalid draft plan parameters")
            if not isinstance(p["recipient"], str) or not 1 <= len(p["recipient"]) <= 60:
                raise ValueError("invalid recipient alias")
            if not isinstance(p["message"], str) or not 1 <= len(p["message"]) <= 1000:
                raise ValueError("invalid draft text")
        elif msg["operation"] == "web_gmail.search":
            GMAIL_SEARCH_SCHEMA.validate(msg["params"])
        elif msg["operation"] == "memory.approve_entry":
            MEMORY_WRITE_SCHEMA.validate(msg["params"])
        else:
            raise ValueError("planner returned unsupported operation")
        return msg

    def execute(self, intent: Intent | Mapping[str, object], *, original_prompt: str = "",
                used_llm: bool = True, consumed_untrusted_data: bool = False,
                provenance: str = "direct user request", cancel_event=None) -> dict[str, object]:
        self._checkpoint("before_approval")
        if isinstance(intent, Intent):
            operation, params = intent.operation, intent.params
        elif isinstance(intent, Mapping):
            if set(intent) != {"operation", "params"}:
                raise ValueError("invalid intent shape")
            operation, params = intent["operation"], intent["params"]
        else:
            raise ValueError("invalid intent")
        if not isinstance(operation, str) or operation not in self._schemas:
            raise ValueError("unknown operation")
        schema = self._schemas[operation]
        validated = schema.validate(params)
        started = time.perf_counter()
        operation_ok = False
        entered_driver_fill = False
        try:
            if schema.driver == "local_file" and schema.effects == ("read_only_local",):
                self._checkpoint("before_dispatch")
                if self._local_finder is not None:
                    q = str(validated["query"])
                    lim = int(validated["limit"])
                    hits = self._local_finder.search(query=q, limit=lim)
                    if not hits and q.strip():
                        hits = self._local_finder.fallback_search(query=q, limit=lim)
                    result = [
                        {
                            "name": h.filename,
                            "path": h.path,
                            "preview": "[Pointer-only sensitive document]" if h.is_sensitive else h.snippet,
                            "source": h.source,
                        }
                        for h in hits
                    ]
                else:
                    result = self.__file_driver.search(str(validated["query"]), int(validated["limit"]))
                decision, reason = "ALLOW", "gateway validated read-only local operation"
                operation_ok = True
            elif schema.driver == "browser_bridge" and self._browser is not None:
                if operation == "web_whatsapp.search_chats" and schema.effects == ("read_only_web",):
                    self._checkpoint("before_dispatch")
                    res, bound = self._browser.search_chats(
                        str(validated["alias"]), original_prompt, used_llm, cancel_event=cancel_event
                    )
                    if bound is None:
                        result, decision, reason = {"message": res.message, "chats": [c.__dict__ for c in res.chats]}, res.decision, res.message
                    else:
                        import secrets
                        now = time.monotonic()
                        for token, created in list(self._bound_created.items()):
                            if now - created > 60:
                                self._bound.pop(token, None)
                                self._bound_created.pop(token, None)
                        bound_id = secrets.token_urlsafe(24)
                        self._bound[bound_id] = bound
                        self._bound_created[bound_id] = now
                        if len(self._bound) > 64:
                            oldest = min(self._bound_created, key=self._bound_created.get)
                            self._bound.pop(oldest, None)
                            self._bound_created.pop(oldest, None)
                        result, decision, reason = {"bound_id": bound_id, "chat": bound.chat.__dict__}, res.decision, res.message
                    operation_ok = bool(res.ok and bound is not None)
                elif operation == "web_gmail.search" and schema.effects == ("read_only_web",):
                    self._checkpoint("before_dispatch")
                    res = self._browser.search_gmail(str(validated["query"]), int(validated["limit"]), used_llm)
                    result = {"message": res.message, "mail_messages": [m.__dict__ for m in res.mail_messages]}
                    decision, reason = res.decision, res.message
                    operation_ok = res.ok
                elif operation == "web_whatsapp.fill_draft" and schema.effects == ("external_send",):
                    bound = self._bound.pop(str(validated["bound_id"]), None)
                    created = self._bound_created.pop(str(validated["bound_id"]), None)
                    if bound is None or created is None or time.monotonic() - created > 60:
                        raise ValueError("unknown, expired, or already used chat binding")
                    entered_driver_fill = True
                    res = self._browser.fill_draft(bound, str(validated["message"]), provenance,
                        consumed_untrusted_data, used_llm,
                        before_dispatch=lambda: self._checkpoint("before_dispatch"),
                        cancel_event=cancel_event)
                    result, decision, reason = {
                        "message": res.message,
                        "dispatch_status": res.dispatch_status,
                    }, res.decision, res.message
                    operation_ok = res.ok
                else:
                    raise PermissionError("operation/effect mismatch")
            elif schema.driver == "memory" and schema.effects == ("file_write",):
                entry = self.approve_memory_entry(str(validated["text"]), original_prompt)
                result, decision, reason = entry, "ALLOW_USER", "Memory entry saved after explicit approval"
                operation_ok = True
            elif schema.driver == "ai_chat" and self._ai_chat is not None:
                if operation == "ai_chat.list_conversations" and schema.effects == ("read_only_web",):
                    if cancel_event is not None and cancel_event.is_set():
                        result, decision, reason, operation_ok = {"message": "Cancelled before conversation lookup.", "dispatch_status": "NOT_DISPATCHED"}, "CANCELLED", "cancelled before lookup", False
                    else:
                        self._checkpoint("before_dispatch")
                        convs = self._ai_chat.list_conversations(str(validated["app"]), str(validated["query"]))
                        result = [{"conversation_id": c.conversation_id, "title": c.title, "app": c.app} for c in convs]
                        decision, reason, operation_ok = "ALLOW", "listed AI chat conversations", True
                elif operation in ("ai_chat.open_app", "ai_chat.start_new_chat", "ai_chat.open_conversation"):
                    if self._policy is None:
                        raise PermissionError(f"{operation} requires PolicyEngine")
                    if cancel_event is not None and cancel_event.is_set():
                        result = {"message": "Cancelled before approval.", "dispatch_status": "NOT_DISPATCHED"}
                        decision, reason, operation_ok = "CANCELLED", result["message"], False
                    else:
                        eff = EffectType.OS_STATE if operation == "ai_chat.open_app" else EffectType.UI_INPUT
                        pol = self._policy.evaluate(ActionRequest(
                            skill="ai_chat", action=operation.split(".", 1)[1],
                            tier=ExecutionTier.TIER_1_UIA_DOM, effect=eff,
                            origin=ActionOrigin.LLM_PLANNER if (used_llm or consumed_untrusted_data) else ActionOrigin.USER_DIRECT,
                            consumed_untrusted_data=bool(consumed_untrusted_data),
                            target_summary=f"{operation}: {validated}",
                        ))
                        if cancel_event is not None and cancel_event.is_set():
                            result = {"message": "Cancelled after approval before dispatch.", "dispatch_status": "NOT_DISPATCHED"}
                            decision, reason, operation_ok = "CANCELLED", result["message"], False
                        elif not pol.allowed:
                            result = {"message": f"[{pol.decision.value}] {pol.reason}", "dispatch_status": "NOT_DISPATCHED"}
                            decision, reason, operation_ok = pol.decision.value, pol.reason, False
                        else:
                            self._checkpoint("before_dispatch")
                            if cancel_event is not None and cancel_event.is_set():
                                result = {"message": "Cancelled before dispatch.", "dispatch_status": "NOT_DISPATCHED"}
                                decision, reason, operation_ok = "CANCELLED", result["message"], False
                            elif operation == "ai_chat.open_app":
                                ok_op = bool(self._ai_chat.open_app(str(validated["app"])))
                                result = {"message": "Opened AI chat app." if ok_op else "Failed to open AI chat app.", "dispatch_status": "COMPLETED" if ok_op else "UNCERTAIN"}
                                decision, reason, operation_ok = (pol.decision.value if ok_op else "ABORTED_TOCTOU"), result["message"], ok_op
                            elif operation == "ai_chat.start_new_chat":
                                app_name = str(validated["app"]).strip().lower()
                                prev_ref = self._ai_chat.get_active_conversation(app_name)
                                if not self._is_valid_ai_ref(prev_ref, app_name):
                                    result = {
                                        "message": "Cannot verify previous active conversation identity; refusing to start new chat.",
                                        "dispatch_status": "NOT_DISPATCHED",
                                    }
                                    decision, reason, operation_ok = "ABORTED_TOCTOU", result["message"], False
                                else:
                                    ok_op = bool(self._ai_chat.start_new_chat(app_name))
                                    if not ok_op:
                                        result = {"message": "Failed to start new chat.", "dispatch_status": "UNCERTAIN"}
                                        decision, reason, operation_ok = "ABORTED_TOCTOU", result["message"], False
                                    else:
                                        active_ref, wait_err, was_cancelled = self._wait_for_new_ai_conversation(
                                            app_name, prev_ref, cancel_event=cancel_event
                                        )
                                        if active_ref is None:
                                            result = {
                                                "message": wait_err,
                                                "dispatch_status": "NOT_DISPATCHED" if was_cancelled else "UNCERTAIN",
                                            }
                                            decision = "CANCELLED" if was_cancelled else "ABORTED_TOCTOU"
                                            reason, operation_ok = wait_err, False
                                        else:
                                            import secrets
                                            now = time.monotonic()
                                            for k, (_r, ts) in list(self._bound_ai_convs.items()):
                                                if now - ts > 60:
                                                    self._bound_ai_convs.pop(k, None)
                                            bid = secrets.token_urlsafe(24)
                                            self._bound_ai_convs[bid] = (active_ref, now)
                                            if len(self._bound_ai_convs) > 64:
                                                oldest = min(self._bound_ai_convs, key=lambda k: self._bound_ai_convs[k][1])
                                                self._bound_ai_convs.pop(oldest, None)
                                            label = (
                                                active_ref.destination_label()
                                                if hasattr(active_ref, "destination_label")
                                                else active_ref.conversation_id
                                            )
                                            result = {
                                                "message": f"Started new chat '{active_ref.title}' ({label}).",
                                                "binding_id": bid,
                                                "conversation": self._serialize_ai_ref(active_ref),
                                                "dispatch_status": "COMPLETED",
                                            }
                                            decision, reason, operation_ok = pol.decision.value, result["message"], True
                            else:
                                from skills.ai_chat_bridge import ConversationRef
                                app_name = str(validated["app"]).strip().lower()
                                ref = ConversationRef(str(validated["conversation_id"]).strip(), str(validated["title"]).strip(), app_name)
                                ok_op = bool(self._ai_chat.open_conversation(app_name, ref))
                                if not ok_op:
                                    result = {"message": "Failed to open conversation.", "dispatch_status": "UNCERTAIN"}
                                    decision, reason, operation_ok = "ABORTED_TOCTOU", result["message"], False
                                else:
                                    active_ref = self._ai_chat.get_active_conversation(app_name)
                                    if (
                                        active_ref is None
                                        or str(active_ref.conversation_id).strip() != ref.conversation_id
                                        or str(active_ref.app).strip().lower() != app_name
                                    ):
                                        result = {"message": f"Active conversation identity mismatch after opening '{ref.conversation_id}'.", "dispatch_status": "UNCERTAIN"}
                                        decision, reason, operation_ok = "ABORTED_TOCTOU", result["message"], False
                                    else:
                                        import secrets
                                        now = time.monotonic()
                                        for k, (_r, ts) in list(self._bound_ai_convs.items()):
                                            if now - ts > 60:
                                                self._bound_ai_convs.pop(k, None)
                                        bid = secrets.token_urlsafe(24)
                                        self._bound_ai_convs[bid] = (active_ref, now)
                                        if len(self._bound_ai_convs) > 64:
                                            oldest = min(self._bound_ai_convs, key=lambda k: self._bound_ai_convs[k][1])
                                            self._bound_ai_convs.pop(oldest, None)
                                        result = {
                                            "message": f"Opened '{active_ref.title}' ({active_ref.conversation_id}).",
                                            "binding_id": bid,
                                            "conversation": {"conversation_id": active_ref.conversation_id, "title": active_ref.title, "app": active_ref.app},
                                            "dispatch_status": "COMPLETED",
                                        }
                                        decision, reason, operation_ok = pol.decision.value, result["message"], True
                elif operation == "ai_chat.submit_prompt" and schema.effects == ("external_send",):
                    if self._policy is None:
                        raise PermissionError("ai_chat.submit_prompt requires PolicyEngine")
                    app_name = str(validated["app"]).strip().lower()
                    binding_id = str(validated["binding_id"]).strip()
                    prompt_text = str(validated["prompt"])
                    prov = str(validated.get("provenance") or provenance)
                    if cancel_event is not None and cancel_event.is_set():
                        result = {"message": "Cancelled before AI chat submission.", "dispatch_status": "NOT_DISPATCHED"}
                        decision, reason, operation_ok = "CANCELLED", result["message"], False
                    else:
                        bound_entry = self._bound_ai_convs.pop(binding_id, None)
                        if bound_entry is None:
                            result = {"message": "Invalid, fabricated, or already-used conversation binding.", "dispatch_status": "NOT_DISPATCHED"}
                            decision, reason, operation_ok = "DENY_POLICY", result["message"], False
                        elif time.monotonic() - bound_entry[1] > 60.0:
                            result = {"message": "Conversation binding expired; reopen conversation and retry.", "dispatch_status": "NOT_DISPATCHED"}
                            decision, reason, operation_ok = "ABORTED_TOCTOU", result["message"], False
                        elif str(bound_entry[0].app).strip().lower() != app_name:
                            result = {"message": f"Conversation binding provider mismatch: '{bound_entry[0].app}' != '{app_name}'.", "dispatch_status": "NOT_DISPATCHED"}
                            decision, reason, operation_ok = "DENY_POLICY", result["message"], False
                        else:
                            bound_ref = bound_entry[0]
                            active_ref = self._ai_chat.get_active_conversation(app_name)
                            dest_label = (
                                bound_ref.destination_label()
                                if hasattr(bound_ref, "destination_label")
                                else str(bound_ref.conversation_id)
                            )
                            if not self._ai_ref_matches(bound_ref, active_ref, app_name):
                                result = {"message": f"Destination conversation changed or unverifiable (expected '{dest_label}').", "dispatch_status": "NOT_DISPATCHED"}
                                decision, reason, operation_ok = "ABORTED_TOCTOU", result["message"], False
                            else:
                                extra_dest = ""
                                if getattr(bound_ref, "origin", ""):
                                    extra_dest += f"Origin: {bound_ref.origin}\n"
                                if getattr(bound_ref, "tab_id", None) is not None:
                                    extra_dest += f"Tab ID: {bound_ref.tab_id}\n"
                                if getattr(bound_ref, "document_nonce", ""):
                                    extra_dest += f"Document nonce: {bound_ref.document_nonce}\n"
                                if getattr(bound_ref, "is_blank_new_chat", False):
                                    extra_dest += "Chat state: verified blank new chat\n"
                                envelope = (
                                    f"External AI chat submission\n"
                                    f"Provider: {app_name}\n"
                                    f"{extra_dest}"
                                    f"Destination conversation ID: {bound_ref.conversation_id or '(blank new chat)'}\n"
                                    f"Destination conversation title: {bound_ref.title}\n"
                                    f"Provenance: {prov}\n"
                                    f"Exact message:\n{prompt_text}"
                                )
                                origin = ActionOrigin.LLM_PLANNER if (used_llm or consumed_untrusted_data) else ActionOrigin.USER_DIRECT
                                pol = self._policy.evaluate(ActionRequest(
                                    skill="ai_chat", action="submit_prompt",
                                    tier=ExecutionTier.TIER_3_LOCAL_LLM if origin == ActionOrigin.LLM_PLANNER else ExecutionTier.TIER_1_UIA_DOM,
                                    effect=EffectType.EXTERNAL_SEND, origin=origin,
                                    consumed_untrusted_data=bool(consumed_untrusted_data),
                                    target_summary=envelope,
                                ))
                                review_id = self._audit.log_external_review(
                                    f"AI Chat ({app_name})", f"{bound_ref.title} [{dest_label}]",
                                    envelope, pol.decision.value,
                                    "approved-confirmation-complete" if pol.allowed else "blocked-or-denied",
                                )
                                if cancel_event is not None and cancel_event.is_set():
                                    self._audit.update_external_review_state(review_id, "CANCELLED", "cancelled-after-approval-before-submit")
                                    result = {"message": "Cancelled after approval before dispatch.", "dispatch_status": "NOT_DISPATCHED"}
                                    decision, reason, operation_ok = "CANCELLED", result["message"], False
                                elif not pol.allowed:
                                    result = {"message": f"[{pol.decision.value}] {pol.reason}", "dispatch_status": "NOT_DISPATCHED"}
                                    decision, reason, operation_ok = pol.decision.value, pol.reason, False
                                else:
                                    # Revalidate exact destination identity immediately before dispatch.
                                    active_now = self._ai_chat.get_active_conversation(app_name)
                                    if not self._ai_ref_matches(bound_ref, active_now, app_name):
                                        self._audit.update_external_review_state(review_id, "ABORTED_TOCTOU", "destination-id-changed-before-submit")
                                        result = {"message": f"Destination conversation changed before dispatch (expected '{dest_label}').", "dispatch_status": "NOT_DISPATCHED"}
                                        decision, reason, operation_ok = "ABORTED_TOCTOU", result["message"], False
                                    else:
                                        self._checkpoint("before_dispatch")
                                        if cancel_event is not None and cancel_event.is_set():
                                            self._audit.update_external_review_state(review_id, "CANCELLED", "cancelled-immediately-before-submit")
                                            result = {"message": "Cancelled immediately before dispatch.", "dispatch_status": "NOT_DISPATCHED"}
                                            decision, reason, operation_ok = "CANCELLED", result["message"], False
                                        else:
                                            # Mandatory secure backend contract: NEVER invoke legacy submit_prompt(app, text).
                                            submit_fn = self._ai_chat.submit_prompt
                                            try:
                                                sig_params = inspect.signature(submit_fn).parameters
                                            except (TypeError, ValueError) as sig_exc:
                                                self._audit.update_external_review_state(review_id, "DENY_POLICY", "uninspectable-submit-signature")
                                                result = {
                                                    "message": f"Blocked: backend submit_prompt signature could not be verified ({sig_exc}).",
                                                    "dispatch_status": "NOT_DISPATCHED",
                                                }
                                                decision, reason, operation_ok = "DENY_POLICY", result["message"], False
                                            else:
                                                has_dest = "expected_destination" in sig_params
                                                has_cancel = "cancel_event" in sig_params
                                                if not (has_dest and has_cancel):
                                                    missing = [n for n, ok in (("expected_destination", has_dest), ("cancel_event", has_cancel)) if not ok]
                                                    self._audit.update_external_review_state(review_id, "DENY_POLICY", "missing-secure-submit-params")
                                                    result = {
                                                        "message": f"Blocked: backend submit_prompt missing required parameter(s): {', '.join(missing)}.",
                                                        "dispatch_status": "NOT_DISPATCHED",
                                                    }
                                                    decision, reason, operation_ok = "DENY_POLICY", result["message"], False
                                                else:
                                                    try:
                                                        raw_sub = submit_fn(
                                                            app_name,
                                                            prompt_text,
                                                            expected_destination=bound_ref,
                                                            cancel_event=cancel_event,
                                                        )
                                                    except Exception as sub_exc:
                                                        self._audit.update_external_review_state(review_id, "UNCERTAIN", "exception-during-submit")
                                                        result = {"message": f"Outcome uncertain during submission: {sub_exc}", "dispatch_status": "UNCERTAIN"}
                                                        decision, reason, operation_ok = "UNCERTAIN", result["message"], False
                                                    else:
                                                        from skills.ai_chat_bridge import SubmissionResult

                                                        err_detail = ""
                                                        post_dest = None
                                                        if not isinstance(raw_sub, SubmissionResult):
                                                            ok_sub = False
                                                            err_detail = "Outcome uncertain: backend submit_prompt did not return a structured SubmissionResult."
                                                        elif raw_sub.ok is not True:
                                                            ok_sub = False
                                                            err_detail = raw_sub.error or "Outcome uncertain: submission did not confirm."
                                                        elif raw_sub.destination is None:
                                                            ok_sub = False
                                                            err_detail = "Outcome uncertain: SubmissionResult is missing a verified destination."
                                                        else:
                                                            cand_dest = raw_sub.destination
                                                            if not self._is_valid_ai_ref(cand_dest, app_name):
                                                                ok_sub = False
                                                                err_detail = "Outcome uncertain: post-submission destination identity is invalid."
                                                            elif bool(getattr(cand_dest, "is_blank_new_chat", False)) or not str(getattr(cand_dest, "conversation_id", "")).strip():
                                                                ok_sub = False
                                                                err_detail = "Outcome uncertain: post-submission conversation ID was not assigned."
                                                            elif (
                                                                str(getattr(bound_ref, "origin", "")).strip()
                                                                and str(getattr(cand_dest, "origin", "")).strip() != str(getattr(bound_ref, "origin", "")).strip()
                                                            ) or (
                                                                getattr(bound_ref, "tab_id", None) is not None
                                                                and getattr(cand_dest, "tab_id", None) != getattr(bound_ref, "tab_id", None)
                                                            ) or (
                                                                str(getattr(bound_ref, "document_nonce", "")).strip()
                                                                and str(getattr(cand_dest, "document_nonce", "")).strip() != str(getattr(bound_ref, "document_nonce", "")).strip()
                                                            ):
                                                                ok_sub = False
                                                                err_detail = "Outcome uncertain: post-submission browser identity changed unexpectedly."
                                                            elif (
                                                                not bool(getattr(bound_ref, "is_blank_new_chat", False))
                                                                and str(getattr(cand_dest, "conversation_id", "")).strip() != str(getattr(bound_ref, "conversation_id", "")).strip()
                                                            ):
                                                                ok_sub = False
                                                                err_detail = "Outcome uncertain: existing conversation ID changed after submission."
                                                            else:
                                                                ok_sub = True
                                                                post_dest = cand_dest
                                                        self._audit.update_external_review_state(
                                                            review_id,
                                                            pol.decision.value if ok_sub else "UNCERTAIN",
                                                            "submitted" if ok_sub else "submit-failed",
                                                        )
                                                        result = {
                                                            "message": "Prompt submitted." if ok_sub else err_detail,
                                                            "dispatch_status": "COMPLETED" if ok_sub else "UNCERTAIN",
                                                        }
                                                        if ok_sub and post_dest is not None:
                                                            dest_ser = self._serialize_ai_ref(post_dest)
                                                            result["destination"] = dest_ser
                                                            result["conversation"] = dest_ser
                                                        decision = pol.decision.value if ok_sub else "UNCERTAIN"
                                                        reason, operation_ok = result["message"], ok_sub
                else:
                    raise PermissionError("ai_chat operation/effect mismatch")
            elif schema.driver == "instagram" and self._instagram is not None:
                if operation in ("instagram.open_app", "instagram.open_reels"):
                    if self._policy is None:
                        raise PermissionError(f"{operation} requires PolicyEngine")
                    if cancel_event is not None and cancel_event.is_set():
                        result = {"message": f"Cancelled before {operation}.", "dispatch_status": "NOT_DISPATCHED"}
                        decision, reason, operation_ok = "CANCELLED", result["message"], False
                    else:
                        eff = EffectType.OS_STATE if operation == "instagram.open_app" else EffectType.UI_INPUT
                        dest = "https://www.instagram.com/" if operation == "instagram.open_app" else "https://www.instagram.com/reels/"
                        pol = self._policy.evaluate(ActionRequest(
                            skill="instagram", action=operation.split(".", 1)[1],
                            tier=ExecutionTier.TIER_1_UIA_DOM, effect=eff,
                            origin=ActionOrigin.LLM_PLANNER if (used_llm or consumed_untrusted_data) else ActionOrigin.USER_DIRECT,
                            consumed_untrusted_data=bool(consumed_untrusted_data),
                            target_summary=f"{operation}\nDestination: {dest}",
                        ))
                        if cancel_event is not None and cancel_event.is_set():
                            result = {"message": f"Cancelled after approval before {operation}.", "dispatch_status": "NOT_DISPATCHED"}
                            decision, reason, operation_ok = "CANCELLED", result["message"], False
                        elif not pol.allowed:
                            result = {"message": f"[{pol.decision.value}] {pol.reason}", "dispatch_status": "NOT_DISPATCHED"}
                            decision, reason, operation_ok = pol.decision.value, pol.reason, False
                        else:
                            self._checkpoint("before_dispatch")
                            if cancel_event is not None and cancel_event.is_set():
                                result = {"message": f"Cancelled immediately before {operation}.", "dispatch_status": "NOT_DISPATCHED"}
                                decision, reason, operation_ok = "CANCELLED", result["message"], False
                            else:
                                try:
                                    ok_nav = bool(
                                        self._instagram.open_instagram()
                                        if operation == "instagram.open_app"
                                        else self._instagram.open_reels()
                                    )
                                except Exception as nav_exc:
                                    result = {"message": f"Outcome uncertain during {operation}: {nav_exc}", "dispatch_status": "UNCERTAIN"}
                                    decision, reason, operation_ok = "UNCERTAIN", result["message"], False
                                else:
                                    result = {"message": f"{operation} succeeded." if ok_nav else f"{operation} failed.", "dispatch_status": "COMPLETED" if ok_nav else "UNCERTAIN"}
                                    decision, reason, operation_ok = (pol.decision.value if ok_nav else "ABORTED_TOCTOU"), result["message"], ok_nav
                elif operation == "instagram.inspect_reel" and schema.effects == ("read_only_web",):
                    self._checkpoint("before_dispatch")
                    reel = self._instagram.get_first_visible_reel()
                    result = None if reel is None else {"reel_id": reel.reel_id, "is_liked": reel.is_liked, "visible": reel.visible}
                    decision, reason, operation_ok = "ALLOW", "inspected first visible reel", reel is not None
                elif operation == "instagram.like_reel" and schema.effects == ("ui_input",):
                    if self._policy is None:
                        raise PermissionError("instagram.like_reel requires PolicyEngine")
                    expected_id = str(validated["expected_reel_id"]).strip()
                    ctx = str(validated.get("context") or "").strip()
                    if cancel_event is not None and cancel_event.is_set():
                        result = {"message": "Cancelled before Instagram Like approval.", "dispatch_status": "NOT_DISPATCHED"}
                        decision, reason, operation_ok = "CANCELLED", result["message"], False
                    else:
                        current = self._instagram.get_first_visible_reel()
                        if current is None or not current.visible or current.reel_id != expected_id:
                            result = {"message": f"Reel identity changed or unavailable (expected '{expected_id}').", "dispatch_status": "NOT_DISPATCHED"}
                            decision, reason, operation_ok = "ABORTED_TOCTOU", result["message"], False
                        elif current.is_liked:
                            result = {"message": f"Reel '{expected_id}' is already liked; skipped click.", "skipped_already_liked": True, "dispatch_status": "NOT_DISPATCHED"}
                            decision, reason, operation_ok = "ALLOW", result["message"], True
                        else:
                            envelope = (
                                f"Instagram Reels Like\n"
                                f"Destination reel ID: {expected_id}\n"
                                f"Current liked state: {current.is_liked}\n"
                                f"Context: {ctx or '(none provided)'}"
                            )
                            pol = self._policy.evaluate(ActionRequest(
                                skill="instagram", action="like_reel",
                                tier=ExecutionTier.TIER_1_UIA_DOM, effect=EffectType.UI_INPUT,
                                origin=ActionOrigin.LLM_PLANNER if (used_llm or consumed_untrusted_data) else ActionOrigin.USER_DIRECT,
                                consumed_untrusted_data=bool(consumed_untrusted_data),
                                target_summary=envelope,
                            ))
                            if cancel_event is not None and cancel_event.is_set():
                                result = {"message": "Cancelled after approval before Like click.", "dispatch_status": "NOT_DISPATCHED"}
                                decision, reason, operation_ok = "CANCELLED", result["message"], False
                            elif not pol.allowed:
                                result = {"message": f"[{pol.decision.value}] {pol.reason}", "dispatch_status": "NOT_DISPATCHED"}
                                decision, reason, operation_ok = pol.decision.value, pol.reason, False
                            else:
                                # Re-read immediately before click to prevent toggling the wrong reel.
                                fresh_reel = self._instagram.get_first_visible_reel()
                                if fresh_reel is None or not fresh_reel.visible or fresh_reel.reel_id != expected_id:
                                    result = {"message": f"Reel identity changed before Like click (expected '{expected_id}').", "dispatch_status": "NOT_DISPATCHED"}
                                    decision, reason, operation_ok = "ABORTED_TOCTOU", result["message"], False
                                elif fresh_reel.is_liked:
                                    result = {"message": f"Reel '{expected_id}' became liked; skipped click.", "skipped_already_liked": True, "dispatch_status": "NOT_DISPATCHED"}
                                    decision, reason, operation_ok = "ALLOW", result["message"], True
                                else:
                                    self._checkpoint("before_dispatch")
                                    if cancel_event is not None and cancel_event.is_set():
                                        result = {"message": "Cancelled immediately before Like click.", "dispatch_status": "NOT_DISPATCHED"}
                                        decision, reason, operation_ok = "CANCELLED", result["message"], False
                                    else:
                                        try:
                                            clicked = bool(self._instagram.click_like(expected_id))
                                        except Exception as ig_exc:
                                            result = {"message": f"Outcome uncertain during Like click: {ig_exc}", "dispatch_status": "UNCERTAIN"}
                                            decision, reason, operation_ok = "UNCERTAIN", result["message"], False
                                        else:
                                            after = self._instagram.get_reel_state(expected_id)
                                            verified = bool(clicked and after is not None and after.is_liked)
                                            result = {"message": f"Liked and verified reel '{expected_id}'." if verified else "Outcome uncertain: could not verify liked state.", "dispatch_status": "COMPLETED" if verified else "UNCERTAIN"}
                                            decision = pol.decision.value if verified else "UNCERTAIN"
                                            reason, operation_ok = result["message"], verified
                else:
                    raise PermissionError("instagram operation/effect mismatch")
            elif schema.driver == "desktop" and self._desktop is not None:
                if operation == "desktop.list_windows" and schema.effects == ("read_only_local",):
                    self._checkpoint("before_dispatch")
                    wins = self._desktop.list_windows()
                    result = [{"hwnd": w.hwnd, "title": w.title} for w in wins]
                    decision, reason, operation_ok = "ALLOW", "listed visible desktop windows", True
                elif operation in ("desktop.open_app", "desktop.open_file", "desktop.open_folder", "desktop.focus_window"):
                    if self._policy is None:
                        raise PermissionError(f"{operation} requires PolicyEngine")
                    if cancel_event is not None and cancel_event.is_set():
                        result = {"message": f"Cancelled before {operation}.", "dispatch_status": "NOT_DISPATCHED"}
                        decision, reason, operation_ok = "CANCELLED", result["message"], False
                    else:
                        eff = EffectType.UI_INPUT if operation == "desktop.focus_window" else EffectType.OS_STATE
                        summary = f"{operation}: {validated}"
                        pol = self._policy.evaluate(ActionRequest(
                            skill="desktop", action=operation.split(".", 1)[1],
                            tier=ExecutionTier.TIER_0_OS_API, effect=eff,
                            origin=ActionOrigin.LLM_PLANNER if (used_llm or consumed_untrusted_data) else ActionOrigin.USER_DIRECT,
                            consumed_untrusted_data=bool(consumed_untrusted_data),
                            target_summary=summary,
                        ))
                        if cancel_event is not None and cancel_event.is_set():
                            result = {"message": f"Cancelled after approval before {operation}.", "dispatch_status": "NOT_DISPATCHED"}
                            decision, reason, operation_ok = "CANCELLED", result["message"], False
                        elif not pol.allowed:
                            result = {"message": f"[{pol.decision.value}] {pol.reason}", "dispatch_status": "NOT_DISPATCHED"}
                            decision, reason, operation_ok = pol.decision.value, pol.reason, False
                        else:
                            self._checkpoint("before_dispatch")
                            if cancel_event is not None and cancel_event.is_set():
                                result = {"message": f"Cancelled immediately before {operation}.", "dispatch_status": "NOT_DISPATCHED"}
                                decision, reason, operation_ok = "CANCELLED", result["message"], False
                            else:
                                if operation == "desktop.open_app":
                                    arg_s = str(validated["arg"]) if "arg" in validated and validated["arg"] else None
                                    sr = self._desktop.open_app(str(validated["app_name"]), args=[arg_s] if arg_s else None)
                                elif operation == "desktop.open_file":
                                    sr = self._desktop.open_file(str(validated["path"]))
                                elif operation == "desktop.open_folder":
                                    sr = self._desktop.open_folder(str(validated["path"]))
                                else:
                                    sr = self._desktop.focus_window(str(validated["title_substring"]))
                                result = {"message": sr.message, "dispatch_status": "COMPLETED" if sr.ok else "NOT_DISPATCHED"}
                                decision = pol.decision.value if sr.ok else "DENY_POLICY"
                                reason, operation_ok = sr.message, sr.ok
                else:
                    raise PermissionError("desktop operation/effect mismatch")
            elif schema.driver == "desktop_reveal" and self._local_finder is not None:
                if operation == "desktop.reveal_file" and schema.effects == ("os_state",):
                    if self._policy is None:
                        raise PermissionError("desktop.reveal_file requires PolicyEngine")
                    raw_path = str(validated["path"]).strip()
                    from skills.local_finder import is_unc_path
                    if not raw_path or is_unc_path(raw_path):
                        result = {"message": "Blocked: empty or UNC/network path.", "dispatch_status": "NOT_DISPATCHED"}
                        decision, reason, operation_ok = "DENY_POLICY", result["message"], False
                    else:
                        resolved_path = str(Path(raw_path).resolve())
                        if is_unc_path(resolved_path) or not self._local_finder._index.has_path(resolved_path):
                            result = {"message": "Blocked: path is not present in the local file index.", "dispatch_status": "NOT_DISPATCHED"}
                            decision, reason, operation_ok = "DENY_POLICY", result["message"], False
                        elif cancel_event is not None and cancel_event.is_set():
                            result = {"message": "Cancelled before reveal approval.", "dispatch_status": "NOT_DISPATCHED"}
                            decision, reason, operation_ok = "CANCELLED", result["message"], False
                        else:
                            pol = self._policy.evaluate(ActionRequest(
                                skill="desktop", action="reveal_file",
                                tier=ExecutionTier.TIER_0_OS_API, effect=EffectType.OS_STATE,
                                origin=ActionOrigin.LLM_PLANNER if (used_llm or consumed_untrusted_data) else ActionOrigin.USER_DIRECT,
                                consumed_untrusted_data=bool(consumed_untrusted_data),
                                target_summary=f"Reveal file in Windows Explorer:\n{resolved_path}",
                            ))
                            if cancel_event is not None and cancel_event.is_set():
                                result = {"message": "Cancelled after approval before Explorer reveal.", "dispatch_status": "NOT_DISPATCHED"}
                                decision, reason, operation_ok = "CANCELLED", result["message"], False
                            elif not pol.allowed:
                                result = {"message": f"[{pol.decision.value}] {pol.reason}", "dispatch_status": "NOT_DISPATCHED"}
                                decision, reason, operation_ok = pol.decision.value, pol.reason, False
                            else:
                                # Revalidate eligibility immediately before dispatch.
                                if not self._local_finder._index.has_path(resolved_path) or not Path(resolved_path).exists():
                                    result = {"message": "Blocked: file is no longer indexed or available.", "dispatch_status": "NOT_DISPATCHED"}
                                    decision, reason, operation_ok = "ABORTED_TOCTOU", result["message"], False
                                else:
                                    self._checkpoint("before_dispatch")
                                    if cancel_event is not None and cancel_event.is_set():
                                        result = {"message": "Cancelled immediately before Explorer reveal.", "dispatch_status": "NOT_DISPATCHED"}
                                        decision, reason, operation_ok = "CANCELLED", result["message"], False
                                    else:
                                        sr = self._local_finder.reveal_in_explorer(resolved_path)
                                        result = {"message": sr.message, "dispatch_status": "COMPLETED" if sr.ok else "NOT_DISPATCHED"}
                                        decision = pol.decision.value if sr.ok else "DENY_POLICY"
                                        reason, operation_ok = sr.message, sr.ok
                else:
                    raise PermissionError("desktop_reveal operation/effect mismatch")
            else:
                raise PermissionError("unsupported driver/effect")
        except Exception as exc:
            if operation == "web_whatsapp.fill_draft":
                if isinstance(exc, DraftDispatchError):
                    d_status = exc.dispatch_status.value
                elif not entered_driver_fill:
                    d_status = DraftDispatchStatus.NOT_DISPATCHED.value
                else:
                    d_status = DraftDispatchStatus.UNCERTAIN.value
                result, decision, reason = (
                    {"message": str(exc), "dispatch_status": d_status},
                    "DENY_POLICY",
                    str(exc),
                )
            else:
                result, decision, reason = [], "DENY_POLICY", str(exc)
            operation_ok = False
        target = str(validated.get("query", validated.get("alias", "")))
        self._audit.log(AuditRecord(AuditRecord.now_iso(), "planner_process", schema.driver, operation,
                                    0, schema.effects[0], "ask" if schema.effects[0] == "external_send" else "safe", decision, reason,
                                    target[:240], consumed_untrusted_data,
                                    int((time.perf_counter()-started)*1000)))
        return {"ok": operation_ok, "decision": decision, "results": result}

    def execute_draft_plan(self, alias: str, message: str, *, original_prompt: str,
                           consumed_untrusted_data: bool = False, provenance: str = "direct user request",
                           cancel_event=None) -> dict[str, object]:
        """Gateway decomposition: one read op followed by one independently gated send-effect op."""
        found = self.execute({"operation": "web_whatsapp.search_chats", "params": {"alias": alias}},
                             original_prompt=original_prompt, used_llm=True, cancel_event=cancel_event)
        if not found["ok"]:
            raw_res = found.get("results")
            msg = raw_res.get("message", "WhatsApp lookup failed.") if isinstance(raw_res, dict) else str(raw_res)
            return {
                "ok": False,
                "decision": found.get("decision", "DENY_POLICY"),
                "results": {"message": msg, "dispatch_status": "NOT_DISPATCHED"},
            }
        results = found.get("results")
        bound_id = results.get("bound_id") if isinstance(results, dict) else None
        if not isinstance(bound_id, str) or not bound_id:
            return {"ok": False, "decision": "DENY_POLICY",
                    "results": {"message": "WhatsApp search returned no gateway chat binding; no draft was attempted.",
                                "dispatch_status": "NOT_DISPATCHED"}}
        return self.execute({"operation": "web_whatsapp.fill_draft", "params": {"bound_id": bound_id, "message": message}},
                            original_prompt=original_prompt, used_llm=True,
                            consumed_untrusted_data=consumed_untrusted_data, provenance=provenance,
                            cancel_event=cancel_event)

    def run(self, request: str) -> dict[str, object]:
        planned = self.plan(request)
        if planned.get("operation") == "respond":
            self._checkpoint("before_approval")
            return {"ok": True, "response": planned["params"]["text"]}
        if planned["operation"] == "web_whatsapp.draft":
            p = planned["params"]
            return self.execute_draft_plan(p["recipient"], p["message"], original_prompt=request)
        if planned["operation"] == "web_gmail.search":
            return self.execute({"operation": "web_gmail.search", "params": planned["params"]},
                                original_prompt=request, used_llm=True)
        if planned["operation"] == "memory.approve_entry":
            return self.execute(planned, original_prompt=request, used_llm=True)
        return self.execute(planned)

    def approve_memory_entry(self, text: str, source_request: str) -> dict[str, str]:
        """Persist exactly one memory entry only after an explicit policy approval."""
        if self._policy is None or not isinstance(text, str) or not text.strip() or not isinstance(source_request, str) or not source_request.strip():
            raise ValueError("memory write requires policy, text, and source request")
        req = ActionRequest("memory", "approve_entry", ExecutionTier.TIER_0_OS_API,
            EffectType.FILE_WRITE, ActionOrigin.USER_DIRECT,
            target_summary=f"Save this memory entry from approved request '{source_request[:240]}':\n{text}")
        decision = self._policy.evaluate(req)
        if not decision.allowed:
            raise PermissionError(f"memory entry not approved: {decision.decision.value}")
        self._checkpoint("before_dispatch")
        return self._memory._append_approved(text.strip(), source_request.strip())

    def list_memory(self) -> list[dict[str, str]]:
        return self._memory.list()

    def delete_memory(self, entry_id: str) -> bool:
        return self._memory._delete_local(entry_id)
