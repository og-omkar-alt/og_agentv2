from __future__ import annotations

from pathlib import Path
import threading
import time
import zipfile

import pytest

from core.config_loader import LocalFinderSettings
from core.file_index import LocalFileIndex
from core.llm_router import parse_deterministic_file_query, parse_routed_intent
from core.workflow_engine import (
    DuplicateSendGuard,
    DynamicWorkflowRunner,
    StepDef,
    StepOutcome,
    StepStatus,
    WorkflowVariables,
)
from core.workflow_pipelines import run_youtube_to_whatsapp
from skills.ai_chat_bridge import ConversationRef, GenerationResult, run_chatgpt_to_gemini
from skills.browser_bridge import WebWhatsAppChat
from skills.desktop_apps import DesktopAppsSkill
from skills.instagram_reels import ReelState, run_like_first_reel
from skills.local_finder import LocalFinderSkill
from skills.youtube_search import YouTubeSearchSkill, YouTubeVideo


def _create_fake_pptx(path: Path, slide_text: str) -> None:
    xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" '
        'xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">'
        f"<p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>{slide_text}</a:t></a:r></a:p>"
        "</p:txBody></p:sp></p:spTree></p:cSld></p:sld>"
    )
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("ppt/slides/slide1.xml", xml)


def test_file_discovery_pptx_cpp_folders_and_ranking(tmp_path: Path) -> None:
    downloads = tmp_path / "Downloads"
    dsa_dir = tmp_path / "Projects" / "CPP_DSA"
    downloads.mkdir(parents=True)
    dsa_dir.mkdir(parents=True)

    # Exact stem vs body match ranking
    (downloads / "resume.txt").write_text("software engineer", encoding="utf-8")
    (downloads / "notes.txt").write_text("mentioned resume briefly", encoding="utf-8")
    # PPTX slide text extraction
    _create_fake_pptx(downloads / "final_deck.pptx", "ContentGuard Architecture Overview")
    # C++ DSA program files
    (dsa_dir / "linked_list.cpp").write_text("#include <iostream>\nint main(){}", encoding="utf-8")
    (dsa_dir / "binary_tree.cpp").write_text("#include <iostream>\nint main(){}", encoding="utf-8")

    idx = LocalFileIndex(":memory:")
    finder = LocalFinderSkill(
        index=idx,
        settings=LocalFinderSettings(ocr_enabled=False),
        source_roots_provider=lambda: {"downloads": [downloads], "projects": [tmp_path / "Projects"]},
    )
    summary = finder.index_sources(["downloads", "projects"])
    assert summary.indexed == 5

    # Exact filename stem ranks first
    resume_hits = finder.search("resume")
    assert resume_hits[0].filename == "resume.txt"

    # ContentGuard inside PPTX slide text is found
    ppt_hits = finder.search("ContentGuard", ext="pptx")
    assert len(ppt_hits) == 1
    assert ppt_hits[0].filename == "final_deck.pptx"

    # Folder search finds C++ DSA directory
    folders = finder.search_folders("CPP DSA", ext="cpp")
    assert len(folders) == 1
    assert folders[0].name == "CPP_DSA"
    assert folders[0].match_count == 2

    # Fallback live scan finds unindexed newly dropped file
    new_file = downloads / "dbms_timetable.xlsx"
    new_file.write_bytes(b"placeholder")
    fb_hits = finder.fallback_search("dbms timetable", ext="excel")
    assert len(fb_hits) == 1
    assert fb_hits[0].filename == "dbms_timetable.xlsx"
    formatted = finder.format_search_results(fb_hits)
    assert "1. dbms_timetable.xlsx" in formatted
    assert str(new_file.resolve()) in formatted
    idx.close()


def test_deterministic_and_pipeline_intent_parsing() -> None:
    r = parse_deterministic_file_query("Find my DBMS timetable Excel file downloaded yesterday")
    assert r.intent == "local_finder.search"
    assert r.params["ext"] == ".xlsx"
    assert r.params["date_filter"] == "yesterday"
    assert "downloads" in (r.params["sources"] or [])

    piped = parse_routed_intent(
        '{"intent": "pipeline", "steps": ['
        '{"intent": "youtube.search", "query": "striver linked list", "limit": 5},'
        '{"intent": "whatsapp.draft", "recipient": "Nimish", "message": "Check $step1.url"}'
        "]}"
    )
    assert piped.intent == "pipeline"
    assert len(piped.params["steps"]) == 2


def test_workflow_engine_retry_timeout_cancel_and_var_validation() -> None:
    v = WorkflowVariables()
    v.set("video_url", "https://www.youtube.com/watch?v=dQw4w9WgXcQ")
    with pytest.raises(TypeError):
        v.set("video_url", 123)  # type: ignore[arg-type]

    attempts = {"count": 0}
    runner = DynamicWorkflowRunner()

    def _flaky(_vars: WorkflowVariables, _c: threading.Event) -> StepOutcome:
        attempts["count"] += 1
        if attempts["count"] < 2:
            return StepOutcome(ok=False, summary="", error="transient load delay", recoverable=True)
        return StepOutcome(ok=True, summary="recovered", verified=True, outputs={"video_title": "Demo"})

    report = runner.run(
        "Retry demo",
        [StepDef("s1", "Open page", "browser", _flaky, max_retries=2, retry_delay_sec=0.01)],
    )
    assert report.ok and report.steps[0].retries == 1
    assert report.variables.video_title == "Demo"

    # Timeout
    def _slow(_vars: WorkflowVariables, _c: threading.Event) -> StepOutcome:
        time.sleep(0.5)
        return StepOutcome(ok=True, summary="done", verified=True)

    t_report = runner.run(
        "Timeout demo",
        [StepDef("s1", "Slow step", "browser", _slow, timeout_sec=0.08)],
    )
    assert not t_report.ok and "timed out" in t_report.failure_reason.lower()

    # Cancellation (on a fresh runner so the non-cooperative timeout thread above stays isolated)
    ev = threading.Event()
    ev.set()
    c_report = DynamicWorkflowRunner().run(
        "Cancel demo",
        [StepDef("s1", "Never runs", "browser", lambda *_: StepOutcome(True, "ok", True))],
        cancel_event=ev,
    )
    assert c_report.status == StepStatus.CANCELLED


class _FakeYouTube(YouTubeSearchSkill):
    def __init__(self, videos: list[YouTubeVideo]) -> None:
        self._videos = videos

    def search(self, query: str, limit: int = 5) -> list[YouTubeVideo]:
        return list(self._videos[:limit])


def test_youtube_to_whatsapp_workflow_happy_ambiguous_and_dedup() -> None:
    v1 = YouTubeVideo("aaaaaaaaaaa", "Linked List Full Course", "Striver", "12:00", "https://www.youtube.com/watch?v=aaaaaaaaaaa")
    v2 = YouTubeVideo("bbbbbbbbbbb", "Linked List Basics", "OtherChannel", "08:00", "https://www.youtube.com/watch?v=bbbbbbbbbbb")
    yt = _FakeYouTube([v1, v2])
    guard = DuplicateSendGuard()
    runner = DynamicWorkflowRunner(duplicate_guard=guard)
    sent_messages: list[tuple[str, str]] = []

    def _search_chats(name: str):
        if name == "Ambig":
            return True, [
                WebWhatsAppChat("1", "Ambig One", "hi"),
                WebWhatsAppChat("2", "Ambig Two", "hello"),
            ], ""
        return True, [WebWhatsAppChat("1", "Nimish Rao", "hey")], ""

    def _fill(chat: WebWhatsAppChat, msg: str, _alias: str):
        sent_messages.append((chat.display_name, msg))
        return True, "Draft composed and verified.", True

    # Happy path with channel filter
    rep = run_youtube_to_whatsapp(
        youtube=yt,
        topic="linked list",
        contact_name="Nimish",
        channel="Striver",
        search_chats_fn=_search_chats,
        fill_draft_fn=_fill,
        runner=runner,
    )
    assert rep.ok
    assert "[1/6] YouTube opened and searched — SUCCESS" in rep.format_progress()
    assert sent_messages == [("Nimish Rao", "https://www.youtube.com/watch?v=aaaaaaaaaaa")]

    # Duplicate-send prevention on retry
    rep2 = run_youtube_to_whatsapp(
        youtube=yt,
        topic="linked list",
        contact_name="Nimish",
        channel="Striver",
        search_chats_fn=_search_chats,
        fill_draft_fn=_fill,
        runner=runner,
    )
    assert rep2.ok and len(sent_messages) == 1

    # Ambiguous video asks clarification
    rep_ambig_vid = run_youtube_to_whatsapp(
        youtube=yt,
        topic="linked list",
        contact_name="Nimish",
        search_chats_fn=_search_chats,
        fill_draft_fn=_fill,
    )
    assert rep_ambig_vid.status == StepStatus.NEEDS_CLARIFICATION

    # Ambiguous contact asks clarification
    rep_ambig_chat = run_youtube_to_whatsapp(
        youtube=yt,
        topic="linked list",
        contact_name="Ambig",
        channel="Striver",
        search_chats_fn=_search_chats,
        fill_draft_fn=_fill,
    )
    assert rep_ambig_chat.status == StepStatus.NEEDS_CLARIFICATION

    # Search URL is rejected by validator
    bad_yt = _FakeYouTube([YouTubeVideo("bad", "Fake", "Ch", "1:00", "https://www.youtube.com/results?search_query=x")])
    rep_bad_url = run_youtube_to_whatsapp(
        youtube=bad_yt,
        topic="x",
        contact_name="Nimish",
        search_chats_fn=_search_chats,
        fill_draft_fn=_fill,
    )
    assert rep_bad_url.status == StepStatus.NEEDS_CLARIFICATION


class _MockAIChatBackend:
    def __init__(self, convs: list[ConversationRef], response_text: str = "Here is the answer.") -> None:
        self._convs = convs
        self._response_text = response_text
        self._active = ""
        self.submitted: list[tuple[str, str]] = []
        self.new_chats: list[str] = []

    def open_app(self, app_name: str) -> bool:
        return True

    def start_new_chat(self, app_name: str) -> bool:
        self.new_chats.append(app_name)
        self._active_chatgpt_id = f"cgpt_new_{len(self.new_chats)}"
        return True

    def list_conversations(self, app_name: str, query: str) -> list[ConversationRef]:
        return list(self._convs)

    def open_conversation(self, app_name: str, ref: ConversationRef) -> bool:
        self._active = ref.title
        return True

    def get_active_conversation(self, app_name: str) -> ConversationRef | None:
        if app_name == "chatgpt":
            cid = getattr(self, "_active_chatgpt_id", "cgpt_old_0")
            return ConversationRef(
                cid,
                "New Chat",
                "chatgpt",
                origin="https://chatgpt.com",
                tab_id=77,
                document_nonce=f"nonce-{cid}",
                is_blank_new_chat=False,
            )
        for c in self._convs:
            if c.title == self._active:
                return c
        return None

    def get_active_conversation_title(self, app_name: str) -> str:
        return self._active

    def submit_prompt(self, app_name: str, text: str, *, expected_destination=None, cancel_event=None):
        from skills.ai_chat_bridge import SubmissionResult
        self.submitted.append((app_name, text))
        if expected_destination is not None and getattr(expected_destination, "is_blank_new_chat", False):
            return SubmissionResult(ok=True, destination=ConversationRef(
                "cgpt_assigned_1", "New Chat", app_name,
                origin=expected_destination.origin,
                tab_id=expected_destination.tab_id,
                document_nonce=expected_destination.document_nonce,
                is_blank_new_chat=False,
            ))
        return SubmissionResult(ok=True, destination=expected_destination)

    def wait_for_completion(self, app_name: str, timeout_sec: float, *, expected_destination=None) -> GenerationResult:
        return GenerationResult(completed=True, response_text=self._response_text)

    def verify_message_present(self, app_name: str, text_excerpt: str, *, expected_destination=None) -> bool:
        return any(app == app_name and text_excerpt in txt for app, txt in self.submitted)


def test_chatgpt_to_gemini_transfer_and_no_accidental_new_chat(tmp_path: Path) -> None:
    from core.boundary_gateway import BoundaryGateway
    from core.config_loader import load_policies
    from core.models import ConfirmOutcome, PolicyDecision
    from core.paths import PROJECT_ROOT
    from core.policy_engine import PolicyEngine
    from core.privacy_guard import ForegroundContext, PrivacyGuard
    from core.storage import AuditStore

    backend = _MockAIChatBackend([ConversationRef("g1", "Example Conversation", "gemini")])
    cfg = load_policies(PROJECT_ROOT / "config" / "policies.yaml")
    audit = AuditStore(":memory:")
    privacy = PrivacyGuard(cfg, context_provider=lambda: ForegroundContext("code.exe", "Chrome"))
    policy = PolicyEngine(cfg, audit, privacy, confirm_callback=lambda *_: ConfirmOutcome(True, PolicyDecision.ALLOW_USER, "ok"))
    gw = BoundaryGateway(tmp_path, audit, policy=policy, ai_chat_backend=backend)
    rep = run_chatgpt_to_gemini(
        backend,
        prompt="Explain B-Trees",
        target_conversation_title="Example Conversation",
        gateway=gw,
    )
    # Tainted ChatGPT output MUST be blocked by the taint firewall (never bypassed)!
    assert not rep.ok
    assert "DENY_TAINTED" in rep.failure_reason
    assert backend.new_chats == ["chatgpt"]  # NEVER started a new Gemini chat!
    assert not any(app == "gemini" for app, _ in backend.submitted)

    # Missing target Gemini conversation asks clarification instead of creating a new one
    backend2 = _MockAIChatBackend([])
    gw2 = BoundaryGateway(tmp_path, audit, policy=policy, ai_chat_backend=backend2)
    rep_missing = run_chatgpt_to_gemini(
        backend2,
        prompt="Explain B-Trees",
        target_conversation_title="Nonexistent Chat",
        gateway=gw2,
    )
    assert rep_missing.status == StepStatus.NEEDS_CLARIFICATION
    assert backend2.new_chats == ["chatgpt"]


class _MockInstagramBackend:
    def __init__(self, initial_liked: bool, visible: bool = True) -> None:
        self.liked = initial_liked
        self.visible = visible
        self.clicks = 0

    def open_instagram(self) -> bool:
        return True

    def open_reels(self) -> bool:
        return True

    def get_first_visible_reel(self) -> ReelState | None:
        return ReelState("reel_1", is_liked=self.liked, visible=self.visible) if self.visible else None

    def click_like(self, reel_id: str) -> bool:
        self.clicks += 1
        self.liked = not self.liked
        return True

    def get_reel_state(self, reel_id: str) -> ReelState | None:
        return ReelState(reel_id, is_liked=self.liked, visible=self.visible)


def test_instagram_like_reel_does_not_toggle_off_already_liked(tmp_path: Path) -> None:
    from core.boundary_gateway import BoundaryGateway
    from core.config_loader import load_policies
    from core.models import ConfirmOutcome, PolicyDecision
    from core.paths import PROJECT_ROOT
    from core.policy_engine import PolicyEngine
    from core.privacy_guard import ForegroundContext, PrivacyGuard
    from core.storage import AuditStore

    cfg = load_policies(PROJECT_ROOT / "config" / "policies.yaml")
    audit = AuditStore(":memory:")
    privacy = PrivacyGuard(cfg, context_provider=lambda: ForegroundContext("code.exe", "Chrome"))
    policy = PolicyEngine(cfg, audit, privacy, confirm_callback=lambda *_: ConfirmOutcome(True, PolicyDecision.ALLOW_USER, "ok"))

    already = _MockInstagramBackend(initial_liked=True)
    gw1 = BoundaryGateway(tmp_path, audit, policy=policy, instagram_backend=already)
    rep1 = run_like_first_reel(already, like_requested=True, gateway=gw1)
    assert rep1.ok and already.clicks == 0 and already.liked is True

    unliked = _MockInstagramBackend(initial_liked=False)
    gw2 = BoundaryGateway(tmp_path, audit, policy=policy, instagram_backend=unliked)
    rep2 = run_like_first_reel(unliked, like_requested=True, gateway=gw2)
    assert rep2.ok and unliked.clicks == 1 and unliked.liked is True

    missing = _MockInstagramBackend(initial_liked=False, visible=False)
    gw3 = BoundaryGateway(tmp_path, audit, policy=policy, instagram_backend=missing)
    rep3 = run_like_first_reel(missing, like_requested=True, gateway=gw3)
    assert not rep3.ok


def test_desktop_apps_skill_and_brave_native_host_registration(tmp_path: Path) -> None:
    launched: list[list[str]] = []
    desk = DesktopAppsSkill(
        configured_apps={"vscode": r"C:\Apps\Code.exe"},
        popen_fn=lambda cmd: launched.append(list(cmd)),
    )
    res = desk.open_vscode_project(str(tmp_path))
    assert res.ok and launched == [[r"C:\Apps\Code.exe", str(tmp_path.resolve())]]

    missing = desk.open_vscode_project(str(tmp_path / "does_not_exist"))
    assert not missing.ok

    reg_src = Path("scripts/register_native_host.py").read_text(encoding="utf-8")
    assert "BraveSoftware\\Brave-Browser\\NativeMessagingHosts" in reg_src
