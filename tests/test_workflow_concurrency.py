from __future__ import annotations

import threading
import time

from core.llm_router import LocalLLMRouter
from core.workflow_engine import (
    DuplicateSendGuard,
    DynamicWorkflowRunner,
    StepDef,
    StepOutcome,
    StepStatus,
    WorkflowVariables,
)
from core.workflow_pipelines import run_youtube_to_whatsapp
from skills.browser_bridge import WebWhatsAppChat
from skills.youtube_search import YouTubeSearchSkill, YouTubeVideo


class _FakeYouTube(YouTubeSearchSkill):
    def __init__(self, videos: list[YouTubeVideo], delay_sec: float = 0.0) -> None:
        self._videos = videos
        self._delay_sec = delay_sec

    def search(self, query: str, limit: int = 5) -> list[YouTubeVideo]:
        if self._delay_sec > 0:
            time.sleep(self._delay_sec)
        return list(self._videos[:limit])


def test_1_and_2_timed_out_worker_blocks_second_workflow_until_exit() -> None:
    runner = DynamicWorkflowRunner()
    release = threading.Event()
    calls = {"s1": 0, "s2": 0}

    def _refuses_cancel(_v: WorkflowVariables, _c: threading.Event) -> StepOutcome:
        calls["s1"] += 1
        release.wait(timeout=1.5)
        return StepOutcome(ok=True, summary="late completion", verified=True)

    r1 = runner.run(
        "First workflow",
        [StepDef("s1", "Stubborn worker", "browser", _refuses_cancel, timeout_sec=0.05, max_retries=2)],
        task_id="task-first",
    )
    assert r1.status == StepStatus.FAILED
    assert calls["s1"] == 1
    assert runner.has_outstanding_workers() is True
    assert "task-first" in runner.active_task_ids()

    # Second workflow MUST be rejected while first worker is still alive
    r2 = runner.run(
        "Second workflow",
        [StepDef("s2", "Should not run", "browser", lambda *_: (calls.__setitem__("s2", 1) or StepOutcome(True, "ok", True)))],
        task_id="task-second",
    )
    assert r2.status == StepStatus.FAILED
    assert "task-first" in r2.failure_reason
    assert calls["s2"] == 0

    # Release stubborn worker and verify runner becomes usable again
    release.set()
    deadline = time.monotonic() + 1.0
    while runner.has_outstanding_workers() and time.monotonic() < deadline:
        time.sleep(0.01)
    assert runner.has_outstanding_workers() is False
    # Late worker completion MUST NOT alter r1's failed status
    assert r1.status == StepStatus.FAILED

    r3 = runner.run(
        "Third workflow",
        [StepDef("s3", "Now allowed", "browser", lambda *_: StepOutcome(True, "ok", True))],
    )
    assert r3.ok is True


def test_3_duplicate_send_guard_atomic_reserve_under_race() -> None:
    guard = DuplicateSendGuard()
    key = guard.make_key("whatsapp", "Nimish Rao", "https://www.youtube.com/watch?v=aaaaaaaaaaa")
    barrier = threading.Barrier(8)
    winners: list[int] = []
    win_lock = threading.Lock()

    def _racer(i: int) -> None:
        barrier.wait()
        if guard.reserve(key):
            with win_lock:
                winners.append(i)

    threads = [threading.Thread(target=_racer, args=(i,)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert len(winners) == 1
    assert guard.already_sent(key) is True
    guard.release(key)
    assert guard.already_sent(key) is False
    assert guard.reserve(key) is True
    guard.commit(key)
    assert guard.reserve(key) is False


def test_4_delayed_compose_keeps_reservation_on_uncertain_timeout() -> None:
    runner = DynamicWorkflowRunner()
    yt = _FakeYouTube(
        [YouTubeVideo("aaaaaaaaaaa", "Demo", "Ch", "1:00", "https://www.youtube.com/watch?v=aaaaaaaaaaa")]
    )
    calls = {"fill": 0}

    def _search_chats(_alias: str):
        return True, [WebWhatsAppChat("1", "Nimish Rao", "hi")], ""

    def _timeout_fill(_chat: WebWhatsAppChat, _msg: str, _alias: str):
        calls["fill"] += 1
        return False, "Browser bridge timed out after 35s.", False

    rep = run_youtube_to_whatsapp(
        youtube=yt,
        topic="demo",
        contact_name="Nimish",
        search_chats_fn=_search_chats,
        fill_draft_fn=_timeout_fill,
        authorized=True,
        runner=runner,
    )
    assert not rep.ok
    assert calls["fill"] == 1
    # Uncertain timeout must keep the duplicate reservation in-flight!
    key = runner.duplicate_guard.make_key(
        "whatsapp", "Nimish Rao", "https://www.youtube.com/watch?v=aaaaaaaaaaa"
    )
    assert runner.duplicate_guard.already_sent(key) is True


def test_5_and_7_late_browser_response_cannot_flip_failed_task_status() -> None:
    runner = DynamicWorkflowRunner()
    late_done = threading.Event()
    release = threading.Event()

    def _late_browser(_v: WorkflowVariables, _c: threading.Event) -> StepOutcome:
        release.wait(timeout=1.0)
        late_done.set()
        return StepOutcome(ok=True, summary="late browser OK", verified=True)

    report = runner.run(
        "Late response test",
        [StepDef("compose", "Compose draft", "browser_bridge", _late_browser, timeout_sec=0.05, max_retries=1)],
    )
    assert report.status == StepStatus.FAILED
    release.set()
    assert late_done.wait(timeout=1.0)
    # TaskReport is immutable and must remain FAILED after late worker finishes
    assert report.status == StepStatus.FAILED
    assert not report.ok


def test_6_cancellation_during_youtube_and_whatsapp_stops_before_draft() -> None:
    cancel = threading.Event()
    yt = _FakeYouTube(
        [YouTubeVideo("aaaaaaaaaaa", "Demo", "Ch", "1:00", "https://www.youtube.com/watch?v=aaaaaaaaaaa")],
        delay_sec=0.05,
    )
    draft_called = {"flag": False}

    def _search_chats(_alias: str):
        cancel.set()
        return True, [WebWhatsAppChat("1", "Nimish Rao", "hi")], ""

    def _fill(_chat: WebWhatsAppChat, _msg: str, _alias: str):
        draft_called["flag"] = True
        return True, "filled", True

    rep = run_youtube_to_whatsapp(
        youtube=yt,
        topic="demo",
        contact_name="Nimish",
        search_chats_fn=_search_chats,
        fill_draft_fn=_fill,
        authorized=True,
        cancel_event=cancel,
    )
    assert rep.status == StepStatus.CANCELLED
    assert draft_called["flag"] is False


def test_8_natural_language_routing_variations_and_strict_binding() -> None:
    r1 = LocalLLMRouter._try_deterministic_production_route(
        "Search YouTube for DBMS normalization and prepare its link for Nimish on WhatsApp"
    )
    assert r1 is not None and r1.intent == "workflow.youtube_to_whatsapp"
    assert r1.params["topic"] == "DBMS normalization"
    assert r1.params["contact_name"] == "Nimish"

    r2 = LocalLLMRouter._try_deterministic_production_route(
        "Find ContentGuard presentation and show its path"
    )
    assert r2 is not None and r2.intent == "local_finder.search"

    r3 = LocalLLMRouter._try_deterministic_production_route("Find my C++ project folder")
    assert r3 is not None and r3.intent == "local_finder.search_folders"

    r4 = LocalLLMRouter._try_deterministic_production_route(
        "Find an Excel timetable downloaded yesterday"
    )
    assert r4 is not None and r4.intent == "local_finder.search"
    assert r4.params["ext"] == ".xlsx"
    assert r4.params["date_filter"] == "yesterday"

    # Placeholder contact must NOT match
    r_bad = LocalLLMRouter._try_deterministic_production_route(
        "Search YouTube for python and send its link to friend on WhatsApp"
    )
    assert r_bad is None
