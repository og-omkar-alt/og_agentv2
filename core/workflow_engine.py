"""Reusable Multi-Application Workflow Engine with typed state, retries, idempotency, and observability."""
from __future__ import annotations

import copy
from dataclasses import dataclass, field
from enum import Enum
import hashlib
import threading
import time
from typing import Any, Callable
import uuid

from core.policy_engine import redact_audit_summary


class StepStatus(str, Enum):
    PENDING = "PENDING"
    RUNNING = "RUNNING"
    SUCCESS = "SUCCESS"
    FAILED = "FAILED"
    SKIPPED = "SKIPPED"
    CANCELLED = "CANCELLED"
    NEEDS_CLARIFICATION = "NEEDS_CLARIFICATION"


@dataclass
class WorkflowVariables:
    """Typed, validated data passed between workflow steps."""

    video_url: str = ""
    video_title: str = ""
    contact_name: str = ""
    file_path: str = ""
    source_response: str = ""
    target_conversation: str = ""
    extras: dict[str, Any] = field(default_factory=dict)

    _ALLOWED_FIELDS = frozenset(
        {
            "video_url",
            "video_title",
            "contact_name",
            "file_path",
            "source_response",
            "target_conversation",
        }
    )

    def set(self, key: str, value: Any) -> None:
        if key in self._ALLOWED_FIELDS:
            if not isinstance(value, str):
                raise TypeError(f"Workflow variable '{key}' must be str, got {type(value).__name__}.")
            setattr(self, key, value)
        else:
            self.extras[key] = value

    def get(self, key: str, default: Any = None) -> Any:
        if key in self._ALLOWED_FIELDS:
            val = getattr(self, key)
            return val if val else default
        return self.extras.get(key, default)

    def copy(self) -> "WorkflowVariables":
        return WorkflowVariables(
            video_url=self.video_url,
            video_title=self.video_title,
            contact_name=self.contact_name,
            file_path=self.file_path,
            source_response=self.source_response,
            target_conversation=self.target_conversation,
            extras=copy.deepcopy(self.extras),
        )

    def apply_from(self, other: "WorkflowVariables") -> None:
        self.video_url = other.video_url
        self.video_title = other.video_title
        self.contact_name = other.contact_name
        self.file_path = other.file_path
        self.source_response = other.source_response
        self.target_conversation = other.target_conversation
        self.extras = copy.deepcopy(other.extras)


@dataclass(frozen=True)
class StepOutcome:
    ok: bool
    summary: str
    verified: bool = False
    error: str = ""
    needs_clarification: bool = False
    clarification_prompt: str = ""
    recoverable: bool = False
    worker_still_running: bool = False
    outputs: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class StepDef:
    step_id: str
    name: str
    tool: str
    fn: Callable[[WorkflowVariables, threading.Event], StepOutcome]
    depends_on: tuple[str, ...] = ()
    timeout_sec: float = 30.0
    max_retries: int = 0
    retry_delay_sec: float = 0.05
    requires_authorization: bool = False


@dataclass(frozen=True)
class StepExecution:
    index: int
    total: int
    step_id: str
    name: str
    tool: str
    status: StepStatus
    summary: str
    error: str = ""
    retries: int = 0
    duration_ms: int = 0
    verified: bool = False

    def format_line(self) -> str:
        base = f"[{self.index}/{self.total}] {self.name} — {self.status.value}"
        if self.retries > 0:
            base += f" (retries={self.retries})"
        if self.status == StepStatus.FAILED and self.error:
            base += f": {self.error}"
        return base


@dataclass(frozen=True)
class TaskReport:
    task_id: str
    instruction: str
    status: StepStatus
    steps: tuple[StepExecution, ...]
    variables: WorkflowVariables
    verification_summary: str
    clarification_prompt: str = ""
    failure_reason: str = ""

    @property
    def ok(self) -> bool:
        return self.status == StepStatus.SUCCESS

    def format_progress(self) -> str:
        lines = [s.format_line() for s in self.steps]
        if self.clarification_prompt:
            lines.append(f"Clarification needed: {self.clarification_prompt}")
        elif self.failure_reason:
            lines.append(f"Failure: {self.failure_reason}")
        return "\n".join(lines)


class ReservationState(str, Enum):
    AVAILABLE = "AVAILABLE"
    IN_FLIGHT = "IN_FLIGHT"
    COMMITTED = "COMMITTED"


class DuplicateSendGuard:
    """Thread-safe atomic idempotency guard with explicit AVAILABLE / IN_FLIGHT / COMMITTED states."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._sent_keys: set[str] = set()
        self._in_flight_keys: set[str] = set()

    @staticmethod
    def make_key(channel: str, recipient: str, content: str, task_id: str = "") -> str:
        digest = hashlib.sha256(content.strip().encode("utf-8")).hexdigest()[:16]
        return f"{channel.strip().lower()}|{recipient.strip().lower()}|{task_id}|{digest}"

    def state(self, key: str) -> ReservationState:
        with self._lock:
            if key in self._sent_keys:
                return ReservationState.COMMITTED
            if key in self._in_flight_keys:
                return ReservationState.IN_FLIGHT
            return ReservationState.AVAILABLE

    def already_sent(self, key: str) -> bool:
        return self.state(key) != ReservationState.AVAILABLE

    def reserve_with_state(self, key: str) -> tuple[bool, ReservationState]:
        """Atomically reserve `key` if AVAILABLE; otherwise report its actual state."""
        with self._lock:
            if key in self._sent_keys:
                return False, ReservationState.COMMITTED
            if key in self._in_flight_keys:
                return False, ReservationState.IN_FLIGHT
            self._in_flight_keys.add(key)
            return True, ReservationState.IN_FLIGHT

    def reserve(self, key: str) -> bool:
        """Atomically claim `key` for an in-flight send; returns False if already in-flight or sent."""
        ok, _st = self.reserve_with_state(key)
        return ok

    def commit(self, key: str) -> None:
        """Promote an in-flight reservation to permanently sent."""
        with self._lock:
            self._in_flight_keys.discard(key)
            self._sent_keys.add(key)

    def release(self, key: str) -> None:
        """Release an in-flight reservation ONLY when the send definitively did not happen."""
        with self._lock:
            self._in_flight_keys.discard(key)

    def mark_sent(self, key: str) -> bool:
        """Atomically record key; returns False if it was already in-flight or sent."""
        with self._lock:
            if key in self._sent_keys or key in self._in_flight_keys:
                return False
            self._sent_keys.add(key)
            return True

    def clear(self) -> None:
        with self._lock:
            self._sent_keys.clear()
            self._in_flight_keys.clear()


class _LinkedCancelEvent:
    """Cancellation view that observes parent cancel immediately while remaining per-attempt settable."""

    def __init__(self, attempt: threading.Event, parent: threading.Event) -> None:
        self._attempt = attempt
        self._parent = parent

    def set(self) -> None:
        self._attempt.set()

    def clear(self) -> None:
        self._attempt.clear()

    def is_set(self) -> bool:
        return self._attempt.is_set() or self._parent.is_set()

    def wait(self, timeout: float | None = None) -> bool:
        if self.is_set():
            return True
        deadline = None if timeout is None else time.monotonic() + max(0.0, timeout)
        while not self.is_set():
            if deadline is not None:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    return False
                self._attempt.wait(timeout=min(0.02, rem))
            else:
                self._attempt.wait(timeout=0.02)
        return True


class DynamicWorkflowRunner:
    """Executes ordered multi-app workflow steps with dependencies, retries, timeouts, and verification."""

    def __init__(
        self,
        on_step_update: Callable[[StepExecution], None] | None = None,
        duplicate_guard: DuplicateSendGuard | None = None,
    ) -> None:
        self._on_step_update = on_step_update
        self.duplicate_guard = duplicate_guard or DuplicateSendGuard()
        self._active_lock = threading.Lock()
        self._active_task_id: str | None = None
        self._outstanding_workers: list[tuple[str, threading.Thread]] = []

    def _prune_finished_workers_locked(self) -> None:
        self._outstanding_workers = [
            (tid, th) for tid, th in self._outstanding_workers if th.is_alive()
        ]

    def has_outstanding_workers(self) -> bool:
        with self._active_lock:
            self._prune_finished_workers_locked()
            return bool(self._outstanding_workers) or self._active_task_id is not None

    def active_task_ids(self) -> tuple[str, ...]:
        with self._active_lock:
            self._prune_finished_workers_locked()
            ids: list[str] = []
            if self._active_task_id is not None:
                ids.append(self._active_task_id)
            for tid, _th in self._outstanding_workers:
                if tid not in ids:
                    ids.append(tid)
            return tuple(ids)

    def _emit(self, exc: StepExecution) -> None:
        if self._on_step_update is not None:
            try:
                self._on_step_update(exc)
            except Exception:
                pass

    def _run_with_timeout(
        self,
        step: StepDef,
        variables: WorkflowVariables,
        cancel_event: threading.Event,
        task_id: str = "",
    ) -> StepOutcome:
        result_box: list[StepOutcome] = []
        error_box: list[Exception] = []
        # Per-attempt cooperative cancel event: signals timed-out worker to halt
        # without mutating the caller's workflow-level cancel_event.
        attempt_cancel = threading.Event()
        if cancel_event.is_set():
            attempt_cancel.set()
        linked_cancel = _LinkedCancelEvent(attempt_cancel, cancel_event)
        # Isolated per-attempt copy so a timed-out worker cannot mutate the
        # TaskReport's exposed WorkflowVariables after timeout/return.
        attempt_vars = variables.copy()

        def _worker() -> None:
            try:
                result_box.append(step.fn(attempt_vars, linked_cancel))  # type: ignore[arg-type]
            except Exception as exc:
                error_box.append(exc)

        t = threading.Thread(target=_worker, name=f"wf-step-{step.step_id}", daemon=True)
        t.start()
        deadline = time.monotonic() + max(0.05, float(step.timeout_sec))
        while t.is_alive():
            if cancel_event.is_set():
                attempt_cancel.set()
                break
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            t.join(timeout=min(0.02, remaining))

        if t.is_alive():
            attempt_cancel.set()
            # Cooperative grace window exceeding the bridge's 50ms poll interval
            # so a cancelled worker can emit its exact uncertain outcome message.
            t.join(timeout=0.15)
            still_running = t.is_alive()
            if cancel_event.is_set() and not still_running and result_box:
                return result_box[0]
            if still_running:
                with self._active_lock:
                    self._outstanding_workers.append((task_id or "unknown", t))
            if cancel_event.is_set():
                return StepOutcome(
                    ok=False,
                    summary="",
                    error=(
                        "Outcome uncertain. Please inspect WhatsApp Web. "
                        "(Cancelled while step was running.)"
                        if step.tool == "browser_bridge"
                        else "Cancelled while step was running."
                        + (" Previous worker is still finishing." if still_running else "")
                    ),
                    recoverable=False,
                    worker_still_running=still_running,
                )
            if still_running:
                return StepOutcome(
                    ok=False,
                    summary="",
                    error=(
                        f"Step timed out after {step.timeout_sec:.1f}s and worker did not stop; "
                        "automatic retry aborted to prevent overlapping side effects."
                    ),
                    recoverable=False,
                    worker_still_running=True,
                )
            return StepOutcome(
                ok=False,
                summary="",
                error=f"Step timed out after {step.timeout_sec:.1f}s (stopped cleanly).",
                recoverable=True,
                worker_still_running=False,
            )

        if error_box:
            return StepOutcome(
                ok=False,
                summary="",
                error=redact_audit_summary(str(error_box[0])),
                recoverable=True,
            )
        if not result_box:
            return StepOutcome(ok=False, summary="", error="Step returned no result.")
        outcome = result_box[0]
        if outcome.ok:
            variables.apply_from(attempt_vars)
        return outcome

    def run(
        self,
        instruction: str,
        steps: list[StepDef],
        *,
        task_id: str | None = None,
        initial_vars: WorkflowVariables | None = None,
        cancel_event: threading.Event | None = None,
        authorized_external_side_effects: bool = False,
    ) -> TaskReport:
        tid = task_id or f"task-{uuid.uuid4().hex[:8]}"
        variables = initial_vars or WorkflowVariables()
        cancel = cancel_event or threading.Event()
        total = len(steps)
        executions: list[StepExecution] = []
        completed_ids: set[str] = set()

        with self._active_lock:
            self._prune_finished_workers_locked()
            if self._active_task_id is not None:
                blocker = self._active_task_id
                return TaskReport(
                    task_id=tid,
                    instruction=instruction,
                    status=StepStatus.FAILED,
                    steps=(),
                    variables=variables,
                    verification_summary="Blocked by active workflow.",
                    failure_reason=f"Cannot start workflow: task '{blocker}' is already running.",
                )
            if self._outstanding_workers:
                blocker = self._outstanding_workers[0][0]
                return TaskReport(
                    task_id=tid,
                    instruction=instruction,
                    status=StepStatus.FAILED,
                    steps=(),
                    variables=variables,
                    verification_summary="Blocked by lingering timed-out worker.",
                    failure_reason=(
                        f"Cannot start workflow: previous task '{blocker}' still has an "
                        "outstanding worker thread."
                    ),
                )
            self._active_task_id = tid

        try:
            for idx, step in enumerate(steps, 1):
                if cancel.is_set():
                    exec_rec = StepExecution(
                        index=idx,
                        total=total,
                        step_id=step.step_id,
                        name=step.name,
                        tool=step.tool,
                        status=StepStatus.CANCELLED,
                        summary="Cancelled before execution",
                    )
                    executions.append(exec_rec)
                    self._emit(exec_rec)
                    return TaskReport(
                        task_id=tid,
                        instruction=instruction,
                        status=StepStatus.CANCELLED,
                        steps=tuple(executions),
                        variables=variables,
                        verification_summary="Workflow cancelled by user.",
                        failure_reason="Cancelled",
                    )

                missing_deps = [d for d in step.depends_on if d not in completed_ids]
                if missing_deps:
                    err = f"Missing prerequisite step(s): {', '.join(missing_deps)}"
                    exec_rec = StepExecution(
                        index=idx,
                        total=total,
                        step_id=step.step_id,
                        name=step.name,
                        tool=step.tool,
                        status=StepStatus.FAILED,
                        summary="",
                        error=err,
                    )
                    executions.append(exec_rec)
                    self._emit(exec_rec)
                    return TaskReport(
                        task_id=tid,
                        instruction=instruction,
                        status=StepStatus.FAILED,
                        steps=tuple(executions),
                        variables=variables,
                        verification_summary="Halted due to unmet dependencies.",
                        failure_reason=err,
                    )

                if step.requires_authorization and not authorized_external_side_effects:
                    err = "Explicit user authorization required before external side effect."
                    exec_rec = StepExecution(
                        index=idx,
                        total=total,
                        step_id=step.step_id,
                        name=step.name,
                        tool=step.tool,
                        status=StepStatus.NEEDS_CLARIFICATION,
                        summary="",
                        error=err,
                    )
                    executions.append(exec_rec)
                    self._emit(exec_rec)
                    return TaskReport(
                        task_id=tid,
                        instruction=instruction,
                        status=StepStatus.NEEDS_CLARIFICATION,
                        steps=tuple(executions),
                        variables=variables,
                        verification_summary="Paused awaiting explicit authorization.",
                        clarification_prompt=f"Please explicitly authorize step '{step.name}'.",
                    )

                t0 = time.perf_counter()
                retries = 0
                outcome: StepOutcome | None = None
                while True:
                    if cancel.is_set():
                        outcome = StepOutcome(ok=False, summary="", error="Cancelled during step.")
                        break
                    outcome = self._run_with_timeout(step, variables, cancel, task_id=tid)
                    if (
                        outcome.ok
                        or outcome.needs_clarification
                        or outcome.worker_still_running
                        or not outcome.recoverable
                        or retries >= step.max_retries
                    ):
                        break
                    retries += 1
                    if step.retry_delay_sec > 0:
                        cancel.wait(timeout=step.retry_delay_sec)

                duration_ms = int((time.perf_counter() - t0) * 1000)

                if cancel.is_set():
                    cancel_detail = redact_audit_summary(outcome.error or outcome.summary or "Cancelled")
                    exec_rec = StepExecution(
                        index=idx,
                        total=total,
                        step_id=step.step_id,
                        name=step.name,
                        tool=step.tool,
                        status=StepStatus.CANCELLED,
                        summary=redact_audit_summary(outcome.summary or "Cancelled"),
                        error=cancel_detail,
                        retries=retries,
                        duration_ms=duration_ms,
                    )
                    executions.append(exec_rec)
                    self._emit(exec_rec)
                    return TaskReport(
                        task_id=tid,
                        instruction=instruction,
                        status=StepStatus.CANCELLED,
                        steps=tuple(executions),
                        variables=variables.copy(),
                        verification_summary="Workflow cancelled by user.",
                        failure_reason=cancel_detail,
                    )

                if outcome.needs_clarification:
                    exec_rec = StepExecution(
                        index=idx,
                        total=total,
                        step_id=step.step_id,
                        name=step.name,
                        tool=step.tool,
                        status=StepStatus.NEEDS_CLARIFICATION,
                        summary=redact_audit_summary(outcome.summary),
                        retries=retries,
                        duration_ms=duration_ms,
                    )
                    executions.append(exec_rec)
                    self._emit(exec_rec)
                    return TaskReport(
                        task_id=tid,
                        instruction=instruction,
                        status=StepStatus.NEEDS_CLARIFICATION,
                        steps=tuple(executions),
                        variables=variables,
                        verification_summary="Paused awaiting user clarification.",
                        clarification_prompt=outcome.clarification_prompt or outcome.summary,
                    )

                if not outcome.ok:
                    exec_rec = StepExecution(
                        index=idx,
                        total=total,
                        step_id=step.step_id,
                        name=step.name,
                        tool=step.tool,
                        status=StepStatus.FAILED,
                        summary=redact_audit_summary(outcome.summary),
                        error=redact_audit_summary(outcome.error or "Step failed"),
                        retries=retries,
                        duration_ms=duration_ms,
                        verified=outcome.verified,
                    )
                    executions.append(exec_rec)
                    self._emit(exec_rec)
                    return TaskReport(
                        task_id=tid,
                        instruction=instruction,
                        status=StepStatus.FAILED,
                        steps=tuple(executions),
                        variables=variables,
                        verification_summary=f"Failed at step {idx}/{total}: {step.name}",
                        failure_reason=exec_rec.error,
                    )

                for k, v in outcome.outputs.items():
                    variables.set(k, v)
                completed_ids.add(step.step_id)
                exec_rec = StepExecution(
                    index=idx,
                    total=total,
                    step_id=step.step_id,
                    name=step.name,
                    tool=step.tool,
                    status=StepStatus.SUCCESS,
                    summary=redact_audit_summary(outcome.summary),
                    retries=retries,
                    duration_ms=duration_ms,
                    verified=outcome.verified,
                )
                executions.append(exec_rec)
                self._emit(exec_rec)

            all_verified = all(e.verified for e in executions)
            return TaskReport(
                task_id=tid,
                instruction=instruction,
                status=StepStatus.SUCCESS,
                steps=tuple(executions),
                variables=variables,
                verification_summary=(
                    "All steps completed and verified."
                    if all_verified
                    else "All steps completed (some steps did not report independent verification)."
                ),
            )
        finally:
            with self._active_lock:
                if self._active_task_id == tid:
                    self._active_task_id = None
                self._prune_finished_workers_locked()
