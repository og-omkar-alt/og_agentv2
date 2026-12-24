from __future__ import annotations

from pathlib import Path
import socket
import struct
import json
import threading
import time

from core.boundary_gateway import BoundaryGateway
from core.config_loader import (
    BrowserBridgeSettings,
    LLMRouterSettings,
    LocalFinderSettings,
    WorkflowSettings,
    load_policies,
)
from core.file_index import LocalFileIndex
from core.llm_router import LocalLLMRouter
from core.models import ConfirmOutcome, PolicyDecision
from core.paths import PROJECT_ROOT
from core.policy_engine import PolicyEngine
from core.privacy_guard import ForegroundContext, PrivacyGuard
from core.storage import AuditStore
from core.workflow_engine import DuplicateSendGuard, DynamicWorkflowRunner, ReservationState
from core.workflow_pipelines import run_youtube_to_whatsapp
from core.workflows import WorkflowEngine
from skills.browser_bridge import LocalBrowserBridgeServer, WebWhatsAppChat
from skills.keep_awake import KeepAwakeSkill
from skills.local_finder import LocalFinderSkill
from skills.permission_supervisor import PermissionSupervisorSkill
from skills.youtube_search import YouTubeSearchSkill, YouTubeVideo


class _FakeYouTube(YouTubeSearchSkill):
    def __init__(self, videos: list[YouTubeVideo]) -> None:
        self._videos = videos

    def search(self, query: str, limit: int = 5) -> list[YouTubeVideo]:
        return list(self._videos[:limit])


def test_duplicate_send_guard_distinguishes_in_flight_vs_committed() -> None:
    guard = DuplicateSendGuard()
    key = guard.make_key("whatsapp", "Nimish Rao", "https://www.youtube.com/watch?v=aaaaaaaaaaa")
    assert guard.state(key) == ReservationState.AVAILABLE

    ok, st = guard.reserve_with_state(key)
    assert ok is True and st == ReservationState.IN_FLIGHT
    assert guard.state(key) == ReservationState.IN_FLIGHT

    ok2, st2 = guard.reserve_with_state(key)
    assert ok2 is False and st2 == ReservationState.IN_FLIGHT

    guard.commit(key)
    ok3, st3 = guard.reserve_with_state(key)
    assert ok3 is False and st3 == ReservationState.COMMITTED


def test_retry_after_in_flight_fails_closed_while_committed_skips_cleanly() -> None:
    runner = DynamicWorkflowRunner()
    yt = _FakeYouTube(
        [YouTubeVideo("aaaaaaaaaaa", "Demo", "Ch", "1:00", "https://www.youtube.com/watch?v=aaaaaaaaaaa")]
    )
    msg_url = "https://www.youtube.com/watch?v=aaaaaaaaaaa"

    def _search(_alias: str):
        return True, [WebWhatsAppChat("1", "Nimish Rao", "hi")], ""

    # 1. Simulate uncertain timeout -> leaves key IN_FLIGHT
    rep_timeout = run_youtube_to_whatsapp(
        youtube=yt,
        topic="demo",
        contact_name="Nimish",
        search_chats_fn=_search,
        fill_draft_fn=lambda *_: (False, "Browser bridge timed out after 35s.", False),
        authorized=True,
        runner=runner,
    )
    assert not rep_timeout.ok

    # 2. Retry while IN_FLIGHT MUST fail closed (never report success!)
    rep_inflight = run_youtube_to_whatsapp(
        youtube=yt,
        topic="demo",
        contact_name="Nimish",
        search_chats_fn=_search,
        fill_draft_fn=lambda *_: (True, "should not run", True),
        authorized=True,
        runner=runner,
    )
    assert not rep_inflight.ok
    assert "IN_FLIGHT" in rep_inflight.failure_reason

    # 3. Once explicitly committed, retry skips cleanly as previously verified
    key = runner.duplicate_guard.make_key("whatsapp", "Nimish Rao", msg_url)
    runner.duplicate_guard.commit(key)
    rep_committed = run_youtube_to_whatsapp(
        youtube=yt,
        topic="demo",
        contact_name="Nimish",
        search_chats_fn=_search,
        fill_draft_fn=lambda *_: (True, "should not run", True),
        authorized=True,
        runner=runner,
    )
    assert rep_committed.ok
    assert "previously verified" in rep_committed.steps[-1].summary


def test_local_browser_bridge_server_cancels_during_wait(tmp_path: Path) -> None:
    settings = BrowserBridgeSettings(
        enabled=True,
        bind_host="127.0.0.1",
        port=0,
        token_file=str(tmp_path / "bridge_token.json"),
        request_timeout_sec=10.0,
    )
    srv = LocalBrowserBridgeServer(settings)
    port = srv.start()
    try:
        client = socket.create_connection(("127.0.0.1", port), timeout=2.0)
        auth = json.dumps({"type": "auth", "token": srv.token}).encode("utf-8")
        client.sendall(struct.pack(">I", len(auth)) + auth)
        # Read auth_ok frame
        hdr = client.recv(4)
        (length,) = struct.unpack(">I", hdr)
        ack = json.loads(client.recv(length).decode("utf-8"))
        assert ack["type"] == "auth_ok"

        cancel = threading.Event()
        timer = threading.Timer(0.12, cancel.set)
        timer.start()
        t0 = time.monotonic()
        resp = srv.send_command("ping", {}, timeout_sec=10.0, cancel_event=cancel)
        elapsed = time.monotonic() - t0
        timer.cancel()

        assert resp["ok"] is False
        assert resp.get("cancelled") is True
        assert resp.get("uncertain") is True
        assert elapsed < 1.5
        client.close()
    finally:
        srv.stop()


def test_production_ask_folder_discovery_executes_search_folders(tmp_path: Path) -> None:
    projects = tmp_path / "Projects"
    dsa_dir = projects / "DSA_CPP"
    dsa_dir.mkdir(parents=True)
    (dsa_dir / "linked_list.cpp").write_text("struct Node {};", encoding="utf-8")
    (dsa_dir / "stack.cpp").write_text("int main(){}", encoding="utf-8")

    idx = LocalFileIndex(":memory:")
    finder = LocalFinderSkill(
        index=idx,
        settings=LocalFinderSettings(ocr_enabled=False),
        source_roots_provider=lambda: {"projects": [projects]},
    )
    cfg = load_policies(PROJECT_ROOT / "config" / "policies.yaml")
    audit = AuditStore(":memory:")
    privacy = PrivacyGuard(cfg, context_provider=lambda: ForegroundContext("code.exe", "Terminal"))
    policy = PolicyEngine(cfg, audit, privacy, confirm_callback=lambda *_: ConfirmOutcome(True, PolicyDecision.ALLOW_USER, "ok"))
    ka = KeepAwakeSkill(input_monitor=None)  # type: ignore[arg-type]
    ps = PermissionSupervisorSkill(policy=policy, privacy=privacy, audit=audit)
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

    for prompt in (
        "Find my C++ project folder",
        "Find the folder containing my linked-list programs",
        "Locate my DSA project directory",
    ):
        res = router.ask(prompt)
        assert res.ok, f"Failed for prompt: {prompt}"
        assert res.intent == "local_finder.search_folders"
        assert "DSA_CPP" in res.message
        assert str(dsa_dir.resolve()) in res.message
        assert "linked_list.cpp" in res.message
    idx.close()
