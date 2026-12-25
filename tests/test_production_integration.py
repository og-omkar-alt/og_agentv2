from __future__ import annotations

import json
from pathlib import Path
import threading
import time

from core.boundary_gateway import BoundaryGateway
from core.browser_gateway_driver import BrowserGatewayDriver
from core.config_loader import (
    BrowserBridgeSettings,
    LLMRouterSettings,
    LocalFinderSettings,
    WorkflowSettings,
    load_policies,
)
from core.controller import AgentController
from core.daemon import AgentDaemon
from core.file_index import LocalFileIndex
from core.llm_router import LocalLLMRouter
from core.models import ConfirmOutcome, PolicyDecision
from core.paths import PROJECT_ROOT
from core.policy_engine import PolicyEngine
from core.privacy_guard import ForegroundContext, PrivacyGuard
from core.storage import AuditStore
from core.workflow_engine import (
    DynamicWorkflowRunner,
    StepDef,
    StepOutcome,
    StepStatus,
    WorkflowVariables,
)
from core.workflows import WorkflowEngine
from skills.browser_bridge import BrowserBridgeSkill
from skills.keep_awake import KeepAwakeSkill
from skills.local_finder import LocalFinderSkill
from skills.permission_supervisor import PermissionSupervisorSkill
from skills.youtube_search import YouTubeVideo


class _FakeBrowserTransport:
    is_connected = True

    def __init__(self, chats: list[dict] | None = None) -> None:
        self.chats = chats or [
            {"chat_id": "wa:1", "display_name": "Nimish Rao", "last_message_snippet": "hello"}
        ]
        self.commands: list[tuple[str, dict]] = []

    def send_command(self, cmd: str, params: dict, timeout_sec: float = 12.0) -> dict:
        self.commands.append((cmd, dict(params)))
        if cmd == "whatsapp.search_chats":
            return {"ok": True, "chats": list(self.chats)}
        if cmd == "whatsapp.fill_draft":
            return {"ok": True, "draft_filled": True, "auto_sent": False, "active_chat": params.get("expected_display_name", "")}
        return {"ok": True}


def _make_policy(approve: bool = True) -> tuple[PolicyEngine, AuditStore]:
    cfg = load_policies(PROJECT_ROOT / "config" / "policies.yaml")
    audit = AuditStore(":memory:")
    privacy = PrivacyGuard(
        cfg,
        context_provider=lambda: ForegroundContext(process_name="code.exe", window_title="Chrome"),
    )
    policy = PolicyEngine(
        cfg,
        audit,
        privacy,
        confirm_callback=lambda _r, _why: ConfirmOutcome(
            approve,
            PolicyDecision.ALLOW_USER if approve else PolicyDecision.DENY_USER,
            "ok" if approve else "denied",
        ),
    )
    return policy, audit


def test_boundary_gateway_searches_outside_project_root_via_local_finder(tmp_path: Path) -> None:
    downloads = tmp_path / "ExternalDownloads"
    downloads.mkdir()
    target = downloads / "dbms_timetable.xlsx"
    target.write_bytes(b"placeholder")
    sensitive = downloads / "aadhaar_scan.txt"
    sensitive.write_text("Aadhaar 2345 6789 0123", encoding="utf-8")

    idx = LocalFileIndex(":memory:")
    finder = LocalFinderSkill(
        index=idx,
        settings=LocalFinderSettings(ocr_enabled=False),
        source_roots_provider=lambda: {"downloads": [downloads]},
    )
    finder.index_sources(["downloads"])
    policy, audit = _make_policy()
    gw = BoundaryGateway(PROJECT_ROOT, audit, policy=policy, local_finder=finder)

    res = gw.execute({"operation": "find_local_file", "params": {"query": "dbms timetable", "limit": 5}})
    assert res["ok"] is True
    assert res["results"] and res["results"][0]["name"] == "dbms_timetable.xlsx"
    assert str(target.resolve()) == res["results"][0]["path"]
    assert res["results"][0]["source"] == "downloads"
    idx.close()


def test_production_ask_routes_deterministic_file_query_without_project_root_restriction(tmp_path: Path) -> None:
    downloads = tmp_path / "Downloads"
    downloads.mkdir()
    pdf = downloads / "resume_omkar.pdf"
    pdf.write_bytes(b"%PDF-1.4")

    idx = LocalFileIndex(":memory:")
    finder = LocalFinderSkill(
        index=idx,
        settings=LocalFinderSettings(ocr_enabled=False),
        source_roots_provider=lambda: {"downloads": [downloads]},
    )
    policy, audit = _make_policy()
    ka = KeepAwakeSkill(input_monitor=None)  # type: ignore[arg-type]
    ps = PermissionSupervisorSkill(policy=policy, privacy=policy._privacy, audit=audit)
    wf = WorkflowEngine(policy=policy, keep_awake=ka, local_finder=finder, settings=WorkflowSettings(dir=str(tmp_path)))
    gw = BoundaryGateway(PROJECT_ROOT, audit, policy=policy, local_finder=finder)
    router = LocalLLMRouter(
        settings=LLMRouterSettings(enabled=True),
        policy=policy,
        keep_awake=ka,
        local_finder=finder,
        permission_supervisor=ps,
        workflows=wf,
        boundary_gateway=gw,
    )

    res = router.ask("Find my resume PDF in downloads")
    assert res.ok
    assert res.intent == "local_finder.search"
    assert any(h.filename == "resume_omkar.pdf" for h in res.search_hits)
    idx.close()


def test_daemon_yt_wa_production_dispatch_is_strictly_draft_only(tmp_path: Path) -> None:
    transport = _FakeBrowserTransport()
    daemon = AgentDaemon(
        settings_path=PROJECT_ROOT / "config" / "settings.yaml",
        policies_path=PROJECT_ROOT / "config" / "policies.yaml",
        confirm_callback=lambda _r, _why: True,
        browser_transport=transport,
    )
    daemon.privacy._context_provider = lambda: ForegroundContext(process_name="code.exe", window_title="Chrome")
    daemon.youtube.search = lambda _q, limit=5: [  # type: ignore[method-assign]
        YouTubeVideo(
            "aaaaaaaaaaa",
            "Striver Linked List",
            "Striver",
            "12:00",
            "https://www.youtube.com/watch?v=aaaaaaaaaaa",
        )
    ]

    out = daemon.handle_command("yt-wa Nimish | linked list --channel Striver")
    assert "[1/6] YouTube opened and searched — SUCCESS" in out
    assert "[6/6] Message composed and verified — SUCCESS" in out
    # Strictly draft-only: never any send command
    cmd_names = [c for c, _ in transport.commands]
    assert "whatsapp.fill_draft" in cmd_names
    assert not any("send" in c for c in cmd_names)

    # Ambiguous contact pauses with NEEDS_CLARIFICATION
    transport.chats = [
        {"chat_id": "wa:1", "display_name": "Nimish Rao", "last_message_snippet": "one"},
        {"chat_id": "wa:2", "display_name": "Nimish BMSIT", "last_message_snippet": "two"},
    ]
    daemon.dynamic_workflow_runner.duplicate_guard.clear()
    out_ambig = daemon.handle_command("yt-wa Nimish | linked list --channel Striver")
    assert "NEEDS_CLARIFICATION" in out_ambig
    daemon.shutdown()


def test_workflow_timeout_does_not_retry_still_running_worker() -> None:
    runner = DynamicWorkflowRunner()
    calls = {"count": 0}
    release = threading.Event()

    def _stuck_non_cooperative(_v: WorkflowVariables, _cancel: threading.Event) -> StepOutcome:
        calls["count"] += 1
        release.wait(timeout=1.0)
        return StepOutcome(ok=True, summary="late finish", verified=True)

    rep = runner.run(
        "Non-cooperative timeout",
        [StepDef("s1", "Slow side effect", "browser", _stuck_non_cooperative, timeout_sec=0.06, max_retries=3)],
    )
    release.set()
    deadline = time.monotonic() + 1.0
    while runner.has_outstanding_workers() and time.monotonic() < deadline:
        time.sleep(0.01)
    assert not rep.ok
    # Crucial safety invariant: must NOT retry while previous worker may still be running!
    assert calls["count"] == 1
    assert "retry aborted" in rep.failure_reason.lower()

    # Cooperative worker that exits promptly on cancel CAN retry cleanly
    coop_calls = {"count": 0}

    def _coop_timeout(_v: WorkflowVariables, cancel: threading.Event) -> StepOutcome:
        coop_calls["count"] += 1
        if coop_calls["count"] == 1:
            cancel.wait(timeout=0.5)
            return StepOutcome(ok=False, summary="", error="cancelled on timeout")
        return StepOutcome(ok=True, summary="recovered", verified=True)

    rep2 = runner.run(
        "Cooperative timeout retry",
        [StepDef("s1", "Cooperative step", "browser", _coop_timeout, timeout_sec=0.06, max_retries=2, retry_delay_sec=0.01)],
    )
    assert rep2.ok and coop_calls["count"] == 2 and rep2.steps[0].retries == 1


def test_controller_captures_live_workflow_progress_updates() -> None:
    daemon = AgentDaemon(
        settings_path=PROJECT_ROOT / "config" / "settings.yaml",
        policies_path=PROJECT_ROOT / "config" / "policies.yaml",
        confirm_callback=lambda _r, _why: True,
        browser_transport=_FakeBrowserTransport(),
    )
    ctrl = AgentController(daemon=daemon)
    daemon.dynamic_workflow_runner.run(
        "Progress UI test",
        [
            StepDef("s1", "YouTube opened", "youtube", lambda *_: StepOutcome(True, "ok", True)),
            StepDef("s2", "Video identified", "youtube", lambda *_: StepOutcome(True, "ok", True), depends_on=("s1",)),
        ],
    )
    snap = ctrl.get_snapshot()
    assert snap.workflow_progress == (
        "[1/2] YouTube opened — SUCCESS",
        "[2/2] Video identified — SUCCESS",
    )
    assert snap.last_message == "[2/2] Video identified — SUCCESS"
    daemon.shutdown()


def test_extension_boundaries_remain_strictly_scoped() -> None:
    manifest = json.loads(
        (PROJECT_ROOT / "extensions" / "browser_bridge" / "manifest.json").read_text(encoding="utf-8")
    )
    assert set(manifest["host_permissions"]) == {
        "https://web.whatsapp.com/*",
        "https://mail.google.com/*",
        "https://chatgpt.com/*",
    }
