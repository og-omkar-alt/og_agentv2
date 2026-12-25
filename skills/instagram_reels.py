"""Reusable Instagram Reels adapter that never accidentally unlikes an already-liked reel."""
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
class ReelState:
    reel_id: str
    is_liked: bool
    visible: bool = True


class InstagramBackend(Protocol):
    def open_instagram(self) -> bool: ...
    def open_reels(self) -> bool: ...
    def get_first_visible_reel(self) -> ReelState | None: ...
    def click_like(self, reel_id: str) -> bool: ...
    def get_reel_state(self, reel_id: str) -> ReelState | None: ...


def build_like_first_reel_steps(
    backend: InstagramBackend,
    *,
    like_requested: bool = True,
    gateway=None,
) -> list[StepDef]:
    def _open_ig(_v: WorkflowVariables, cancel: threading.Event) -> StepOutcome:
        if cancel.is_set():
            return StepOutcome(ok=False, summary="", error="Cancelled before opening Instagram.")
        if gateway is None:
            return StepOutcome(
                ok=False,
                summary="",
                error="Blocked: instagram.open_app requires BoundaryGateway authorization.",
            )
        gw_res = gateway.execute(
            {"operation": "instagram.open_app", "params": {}},
            used_llm=False,
            cancel_event=cancel,
        )
        ok = bool(gw_res.get("ok"))
        msg = gw_res.get("results", {}).get("message", "") if isinstance(gw_res.get("results"), dict) else str(gw_res.get("results"))
        return StepOutcome(ok=ok, summary="Instagram opened" if ok else "", verified=ok,
                           error="" if ok else (msg or "Failed to open Instagram."), recoverable=False)

    def _open_reels(_v: WorkflowVariables, cancel: threading.Event) -> StepOutcome:
        if cancel.is_set():
            return StepOutcome(ok=False, summary="", error="Cancelled before opening Instagram Reels.")
        if gateway is None:
            return StepOutcome(
                ok=False,
                summary="",
                error="Blocked: instagram.open_reels requires BoundaryGateway authorization.",
            )
        gw_res = gateway.execute(
            {"operation": "instagram.open_reels", "params": {}},
            used_llm=False,
            cancel_event=cancel,
        )
        ok = bool(gw_res.get("ok"))
        msg = gw_res.get("results", {}).get("message", "") if isinstance(gw_res.get("results"), dict) else str(gw_res.get("results"))
        return StepOutcome(ok=ok, summary="Reels opened" if ok else "", verified=ok,
                           error="" if ok else (msg or "Failed to open Instagram Reels."), recoverable=False)

    def _identify_and_like(v: WorkflowVariables, cancel: threading.Event) -> StepOutcome:
        if cancel.is_set():
            return StepOutcome(ok=False, summary="", error="Cancelled before inspecting Instagram reel.")
        reel = backend.get_first_visible_reel()
        if cancel.is_set():
            return StepOutcome(ok=False, summary="", error="Cancelled during Instagram reel inspection.")
        if reel is None or not reel.visible:
            return StepOutcome(ok=False, summary="", error="No visible reel found.", recoverable=True)
        v.set("reel_id", reel.reel_id)
        if not like_requested:
            return StepOutcome(ok=True, summary=f"Identified reel {reel.reel_id} (liked={reel.is_liked})", verified=True)
        if reel.is_liked:
            return StepOutcome(
                ok=True,
                summary=f"Reel {reel.reel_id} is already liked; skipped click to avoid toggling off.",
                verified=True,
            )
        if gateway is None:
            return StepOutcome(
                ok=False,
                summary="",
                error="Blocked: instagram.like_reel requires BoundaryGateway authorization.",
            )
        gw_res = gateway.execute(
            {
                "operation": "instagram.like_reel",
                "params": {"expected_reel_id": reel.reel_id, "context": "First visible Instagram reel"},
            },
            used_llm=False,
            cancel_event=cancel,
        )
        msg = gw_res.get("results", {}).get("message", "") if isinstance(gw_res.get("results"), dict) else str(gw_res.get("results"))
        if not gw_res.get("ok"):
            return StepOutcome(ok=False, summary="", error=msg or "Instagram Like blocked by gateway.", recoverable=False)
        return StepOutcome(ok=True, summary=msg or f"Liked and verified reel {reel.reel_id}.", verified=True)

    return [
        StepDef("open_ig", "Open Instagram", "instagram_reels", _open_ig, max_retries=1),
        StepDef("open_reels", "Open Reels", "instagram_reels", _open_reels, depends_on=("open_ig",), max_retries=1),
        StepDef("like_reel", "Identify and like first visible reel", "instagram_reels", _identify_and_like,
                depends_on=("open_reels",)),
    ]


def run_like_first_reel(
    backend: InstagramBackend,
    *,
    like_requested: bool = True,
    runner: DynamicWorkflowRunner | None = None,
    cancel_event: threading.Event | None = None,
    gateway=None,
) -> TaskReport:
    wf_runner = runner or DynamicWorkflowRunner()
    steps = build_like_first_reel_steps(backend, like_requested=like_requested, gateway=gateway)
    return wf_runner.run(
        instruction="Open Instagram Reels and like first visible reel",
        steps=steps,
        cancel_event=cancel_event,
    )
