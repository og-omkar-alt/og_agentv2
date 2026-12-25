"""Slice-1 gateway. Planned operations enter drivers only through execute()."""
from __future__ import annotations

from dataclasses import dataclass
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
        if not isinstance(effects, (list, tuple)) or len(effects) != 1 or not all(isinstance(x, str) and x in {"read_only_local", "read_only_web", "external_send", "file_write"} for x in effects):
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
                 local_finder=None):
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
        self._policy = policy
        self._memory = MemoryStore(memory_path or (self._root / ".agent_memory.json"))
        self._local_finder = local_finder
        if browser_driver is not None:
            self._schemas.update({
                "web_whatsapp.search_chats": OperationSchema.load({"name": "web_whatsapp.search_chats", "effects": ["read_only_web"], "driver": "browser_bridge", "parameters": [{"name": "alias", "kind": "string", "max_length": 60}]}),
                "web_whatsapp.fill_draft": OperationSchema.load({"name": "web_whatsapp.fill_draft", "effects": ["external_send"], "driver": "browser_bridge", "parameters": [{"name": "bound_id", "kind": "string", "max_length": 64}, {"name": "message", "kind": "string", "max_length": 1000}]}),
                "web_gmail.search": GMAIL_SEARCH_SCHEMA,
            })
        self.__file_driver = _LocalFileDriver(self._root)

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
