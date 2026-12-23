"""Slice-1 gateway. Planned operations enter drivers only through execute()."""
from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
import subprocess
import sys
import time
from typing import Callable, Mapping

from core.models import AuditRecord
from core.storage import AuditStore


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
        if not isinstance(effects, (list, tuple)) or len(effects) != 1 or not all(isinstance(x, str) and x for x in effects):
            raise ValueError("operation must declare exactly one effect class")
        params = raw["parameters"]
        if not isinstance(params, (list, tuple)):
            raise ValueError("parameters must be a static list")
        rules = []
        for item in params:
            if not isinstance(item, Mapping) or set(item) - {"name", "kind", "required", "max_length", "minimum", "maximum"}:
                raise ValueError("invalid parameter rule")
            if not isinstance(item.get("name"), str) or item.get("kind") not in ("string", "integer"):
                raise ValueError("invalid parameter rule")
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
        if not isinstance(raw["name"], str) or not isinstance(raw["driver"], str):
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
                 checkpoint_hook: Callable[[str], None] | None = None, planner_timeout: float = 2.0):
        self._root = Path(root).resolve()
        self._audit = audit
        self._kill = kill_switch or KillSwitch()
        self._hook = checkpoint_hook
        self._planner_timeout = planner_timeout
        self._schemas = {FILE_SEARCH_SCHEMA.name: FILE_SEARCH_SCHEMA}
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
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
                                cwd=str(Path(__file__).resolve().parents[1]))
        try:
            out, _ = proc.communicate(json.dumps({"request": request}), timeout=self._planner_timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            try:
                proc.communicate(timeout=1.0)
            except subprocess.TimeoutExpired:
                pass
            raise TimeoutError("planner timed out")
        if proc.returncode != 0:
            raise RuntimeError("planner process failed")
        return self._decode_planner_message(out)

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
        return msg

    def execute(self, intent: Intent | Mapping[str, object]) -> dict[str, object]:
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
        self._checkpoint("before_dispatch")
        started = time.perf_counter()
        try:
            if schema.driver != "local_file" or schema.effects != ("read_only_local",):
                raise PermissionError("unsupported driver/effect")
            result = self.__file_driver.search(str(validated["query"]), int(validated["limit"]))
            decision, reason = "ALLOW", "gateway validated read-only local operation"
        except Exception as exc:
            result, decision, reason = [], "DENY_POLICY", str(exc)
        self._audit.log(AuditRecord(AuditRecord.now_iso(), "planner_process", "local_file", operation,
                                    0, schema.effects[0], "safe", decision, reason,
                                    str(validated.get("query", ""))[:240], False,
                                    int((time.perf_counter()-started)*1000)))
        return {"ok": decision == "ALLOW", "decision": decision, "results": result}

    def run(self, request: str) -> dict[str, object]:
        planned = self.plan(request)
        if planned.get("operation") == "respond":
            self._checkpoint("before_approval")
            return {"ok": True, "response": planned["params"]["text"]}
        return self.execute(planned)
