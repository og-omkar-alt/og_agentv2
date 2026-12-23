from pathlib import Path
from urllib.parse import parse_qs, urlparse

from core.config_loader import (
    ConnectedSkillsSettings,
    LLMRouterSettings,
    LocalFinderSettings,
    WorkflowSettings,
    load_policies,
)
from core.file_index import LocalFileIndex
from core.llm_router import LocalLLMRouter, VRAMStatus, parse_routed_intent
from core.models import (
    ActionOrigin,
    ActionRequest,
    ConfirmOutcome,
    EffectType,
    ExecutionTier,
    PolicyDecision,
)
from core.policy_engine import PolicyEngine
from core.privacy_guard import ForegroundContext, PrivacyGuard
from core.storage import AuditStore
from core.workflows import WorkflowEngine
from skills.keep_awake import KeepAwakeSkill
from skills.local_finder import LocalFinderSkill
from skills.mail_reader import ReadOnlyMailSkill, validate_imap_host
from skills.permission_supervisor import PermissionSupervisorSkill
from skills.whatsapp_bridge import (
    WhatsAppBridgeSkill,
    build_whatsapp_draft_uri,
    load_contacts_file,
    verify_recipient_in_user_prompt,
)
from skills.youtube_search import (
    YouTubeSearchSkill,
    parse_youtube_search_html,
    validate_youtube_watch_url,
)


FAKE_YT_HTML = """
<html><script>var ytInitialData = {
  "contents": {
    "twoColumnSearchResultsRenderer": {
      "primaryContents": {
        "sectionListRenderer": {
          "contents": [
            {"itemSectionRenderer": {"contents": [
              {"videoRenderer": {
                "videoId": "dQw4w9WgXcQ",
                "title": {"runs": [{"text": "Striver A2Z Linked List Full Course"}]},
                "ownerText": {"runs": [{"text": "take U forward"}]},
                "lengthText": {"simpleText": "42:15"}
              }},
              {"videoRenderer": {
                "videoId": "evil../../bad",
                "title": {"runs": [{"text": "Malicious Bad ID"}]},
                "ownerText": {"runs": [{"text": "Attacker"}]}
              }},
              {"videoRenderer": {
                "videoId": "abcDEF123_-",
                "title": {"runs": [{"text": "Reverse a Linked List | Striver"}]},
                "ownerText": {"runs": [{"text": "take U forward"}]},
                "lengthText": {"simpleText": "18:04"}
              }}
            ]}}
          ]
        }
      }
    }
  }
};</script></html>
"""


def _write_contacts(path: Path) -> None:
    path.write_text(
        """contacts:
  nimish:
    display_name: "Nimish"
    phone: "+91 98765-43210"
  chandan:
    display_name: "Chandan"
    phone: "919123456789"
""",
        encoding="utf-8",
    )


def test_youtube_search_canonical_url_validation_and_bad_id_rejection() -> None:
    videos = parse_youtube_search_html(FAKE_YT_HTML, limit=5)
    assert len(videos) == 2
    assert videos[0].video_id == "dQw4w9WgXcQ"
    assert videos[0].url == "https://www.youtube.com/watch?v=dQw4w9WgXcQ"
    assert videos[0].channel == "take U forward"
    assert videos[1].video_id == "abcDEF123_-"

    assert validate_youtube_watch_url("https://www.youtube.com/watch?v=dQw4w9WgXcQ")
    for bad in [
        "https://evil.com/watch?v=dQw4w9WgXcQ",
        "javascript:alert(1)",
        "https://www.youtube.com/watch?v=dQw4w9WgXcQ&list=evil",
        "file:///C:/Windows/System32/cmd.exe",
    ]:
        try:
            validate_youtube_watch_url(bad)
            raise AssertionError(f"Expected ValueError for bad YouTube URL: {bad}")
        except ValueError:
            pass


def test_mail_reader_strictly_readonly_examine_host_allowlist_and_pii_scrub() -> None:
    assert validate_imap_host("imap.gmail.com") == "imap.gmail.com"
    for bad_host in ["127.0.0.1", "evil.example.com", "169.254.169.254"]:
        try:
            validate_imap_host(bad_host)
            raise AssertionError(f"Expected rejection for host: {bad_host}")
        except ValueError:
            pass

    state = {"readonly": None, "logged_out": False}

    class FakeIMAP:
        def login(self, _u: str, _p: str):
            return ("OK", [b"Logged in"])

        def select(self, _mailbox: str, readonly: bool = False):
            state["readonly"] = readonly
            return ("OK", [b"2"])

        def search(self, _charset, *_criteria):
            return ("OK", [b"1 2"])

        def fetch(self, uid: bytes, _spec: str):
            if uid == b"2":
                return (
                    "OK",
                    [
                        (
                            b"2 (BODY[HEADER.FIELDS (FROM SUBJECT DATE)] {80}",
                            b"From: AWS Events <events@aws.amazon.com>\r\n"
                            b"Subject: AWS Conclave Bengaluru Registration Confirmed\r\n"
                            b"Date: Mon, 21 Dec 2026 10:00:00 +0530\r\n\r\n",
                        ),
                        (
                            b"BODY[TEXT]<0> {90}",
                            b"Your AWS Conclave registration ID is AWS-BLR-9021. Venue: Sheraton Grand.",
                        ),
                    ],
                )
            return (
                "OK",
                [
                    (
                        b"1 (BODY[HEADER.FIELDS (FROM SUBJECT DATE)] {60}",
                        b"From: Tax <noreply@tax.gov.in>\r\n"
                        b"Subject: PAN Card Copy\r\n"
                        b"Date: Sun, 20 Dec 2026 09:00:00 +0530\r\n\r\n",
                    ),
                    (
                        b"BODY[TEXT]<0> {60}",
                        b"INCOME TAX DEPARTMENT Permanent Account Number ABCDE1234F",
                    ),
                ],
            )

        def logout(self):
            state["logged_out"] = True
            return ("BYE", [b"Logout"])

    skill = ReadOnlyMailSkill(
        settings=ConnectedSkillsSettings(mail_address="omkar@gmail.com"),
        imap_factory=lambda _h, _p, _t: FakeIMAP(),
        password_provider=lambda _a, _e: "fake-app-pass",
    )
    ok, msgs, _info = skill.search("aws conclave", limit=5)
    assert ok is True
    assert state["readonly"] is True, "Mail skill MUST use IMAP EXAMINE (readonly=True)!"
    assert state["logged_out"] is True
    assert len(msgs) == 2
    assert msgs[0].is_sensitive is False
    assert "AWS-BLR-9021" in msgs[0].snippet
    assert msgs[1].is_sensitive is True
    assert "ABCDE1234F" not in msgs[1].snippet
    assert "redacted" in msgs[1].snippet.lower()


def test_whatsapp_uri_builder_and_strict_parameter_binding(tmp_path: Path) -> None:
    cfile = tmp_path / "contacts.yaml"
    _write_contacts(cfile)
    contacts = load_contacts_file(cfile)
    assert "nimish" in contacts
    assert contacts["nimish"].phone_e164 == "919876543210"
    assert contacts["nimish"].masked_phone.endswith("3210")

    assert verify_recipient_in_user_prompt(contacts["nimish"], "send striver video to nimish") is True
    assert verify_recipient_in_user_prompt(contacts["chandan"], "send striver video to nimish") is False

    uri = build_whatsapp_draft_uri("919876543210", "Check out https://www.youtube.com/watch?v=dQw4w9WgXcQ")
    assert uri.startswith("whatsapp://send?phone=919876543210&text=")
    parsed = urlparse(uri)
    qs = parse_qs(parsed.query)
    assert qs["phone"] == ["919876543210"]
    assert "dQw4w9WgXcQ" in qs["text"][0]


def test_policy_engine_external_send_cannot_downgrade_and_read_only_web_allowlist(tmp_path: Path) -> None:
    cfg = load_policies("config/policies.yaml")
    cfg.skills["whatsapp.draft"] = {"risk_tier": "safe", "shadow_mode": False}
    store = AuditStore(tmp_path / "audit.db")
    privacy = PrivacyGuard(
        cfg,
        context_provider=lambda: ForegroundContext(process_name="code.exe", window_title="VS Code"),
    )
    confirm_calls = {"n": 0}

    def _deny_confirm(_req, _sec):
        confirm_calls["n"] += 1
        return ConfirmOutcome(False, PolicyDecision.DENY_USER, "User clicked Deny")

    policy = PolicyEngine(cfg, store, privacy, confirm_callback=_deny_confirm)
    try:
        res = policy.evaluate(
            ActionRequest(
                skill="whatsapp",
                action="draft",
                tier=ExecutionTier.TIER_3_LOCAL_LLM,
                effect=EffectType.EXTERNAL_SEND,
                origin=ActionOrigin.LLM_PLANNER,
                target_summary="Draft to Nimish",
            )
        )
        assert res.allowed is False
        assert res.decision == PolicyDecision.DENY_USER
        assert confirm_calls["n"] == 1

        res_taint = policy.evaluate(
            ActionRequest(
                skill="whatsapp",
                action="draft",
                tier=ExecutionTier.TIER_3_LOCAL_LLM,
                effect=EffectType.EXTERNAL_SEND,
                origin=ActionOrigin.LLM_PLANNER,
                consumed_untrusted_data=True,
                target_summary="Injected send",
            )
        )
        assert res_taint.allowed is False
        assert res_taint.decision == PolicyDecision.DENY_TAINTED
        assert confirm_calls["n"] == 1

        res_ssrf = policy.evaluate(
            ActionRequest(
                skill="youtube",
                action="search",
                tier=ExecutionTier.TIER_0_OS_API,
                effect=EffectType.READ_ONLY_WEB,
                metadata={"web_host": "evil.attacker.com"},
            )
        )
        assert res_ssrf.allowed is False
        assert res_ssrf.decision == PolicyDecision.DENY_POLICY
    finally:
        store.close()


def test_e2e_4b_pipeline_youtube_to_whatsapp_binding_sensitive_block_and_ps_vram(tmp_path: Path) -> None:
    dl = tmp_path / "downloads"
    dl.mkdir()
    (dl / "pan_doc.txt").write_text("INCOME TAX DEPARTMENT Permanent Account Number ABCDE1234F", encoding="utf-8")

    cfile = tmp_path / "contacts.yaml"
    _write_contacts(cfile)

    cfg = load_policies("config/policies.yaml")
    store = AuditStore(tmp_path / "audit.db")
    privacy = PrivacyGuard(
        cfg,
        context_provider=lambda: ForegroundContext(process_name="code.exe", window_title="VS Code"),
    )

    confirm_decision = {"allow": True, "seen_summaries": []}

    def _confirm(req: ActionRequest, _sec: float) -> ConfirmOutcome:
        confirm_decision["seen_summaries"].append(req.target_summary)
        if confirm_decision["allow"]:
            return ConfirmOutcome(True, PolicyDecision.ALLOW_USER, "Approved by user")
        return ConfirmOutcome(False, PolicyDecision.DENY_USER, "Denied by user")

    policy = PolicyEngine(cfg, store, privacy, confirm_callback=_confirm)

    class DummyBackend:
        def set_execution_state(self, _f: int) -> bool:
            return True
        def send_zero_drift_mouse_nudge(self) -> bool:
            return True

    ka = KeepAwakeSkill(backend=DummyBackend())
    idx = LocalFileIndex(tmp_path / "idx.db")
    finder = LocalFinderSkill(
        index=idx,
        settings=LocalFinderSettings(ocr_enabled=False),
        source_roots_provider=lambda: {"downloads": [dl], "local_files": [], "whatsapp": []},
    )
    finder.index_sources(["downloads"])
    sup = PermissionSupervisorSkill(policy=policy, privacy=privacy, audit=store)
    wf = WorkflowEngine(policy, ka, finder, WorkflowSettings(dir=str(tmp_path / "wfs")))

    launched_uris: list[str] = []
    conn_cfg = ConnectedSkillsSettings(whatsapp_contacts_file=str(cfile))
    yt = YouTubeSearchSkill(settings=conn_cfg, fetch_fn=lambda _u, _t, _m: FAKE_YT_HTML)
    wa = WhatsAppBridgeSkill(
        settings=conn_cfg,
        launch_uri_fn=lambda u: (launched_uris.append(u) or True),
    )

    def _mock_chat(**_kwargs) -> str:
        return (
            '{"intent":"pipeline","steps":['
            '{"intent":"youtube.search","query":"striver linked list","limit":5},'
            '{"intent":"whatsapp.draft","recipient":"Nimish","message":"Watch $step1.title: $step1.url"}'
            ']}'
        )

    router = LocalLLMRouter(
        settings=LLMRouterSettings(min_free_vram_mb=2000),
        policy=policy,
        keep_awake=ka,
        local_finder=finder,
        permission_supervisor=sup,
        workflows=wf,
        youtube=yt,
        whatsapp=wa,
        vram_probe_fn=lambda: VRAMStatus(True, free_mb=1800, total_mb=6144, source="mock"),
        loaded_models_fn=lambda _ep: ("qwen3:4b",),
        ollama_chat_fn=_mock_chat,
    )

    try:
        # 1. B1 Taint Firewall: LLM-planned 2-step pipeline fetches untrusted YouTube data,
        #    so Step 2 EXTERNAL_SEND MUST hard-block with DENY_TAINTED (0 confirms, 0 URIs),
        #    while still returning youtube_hits so the user can inspect and share manually.
        res = router.ask("open yt find striver video of linkedlist send to nimish through whatsapp")
        assert res.ok is False
        assert res.decision == PolicyDecision.DENY_TAINTED.value
        assert len(res.youtube_hits) == 2
        assert res.youtube_hits[0].url == "https://www.youtube.com/watch?v=dQw4w9WgXcQ"
        assert len(launched_uris) == 0
        assert len(confirm_decision["seen_summaries"]) == 0

        # 2. Direct WhatsApp drafts are unavailable without a schema-registered browser driver.
        direct_res = router.execute_intent(
            parse_routed_intent(
                '{"intent":"whatsapp.draft","recipient":"Nimish","message":"Watch https://www.youtube.com/watch?v=dQw4w9WgXcQ"}'
            ),
            used_llm=False,
            original_user_prompt="Nimish Watch https://www.youtube.com/watch?v=dQw4w9WgXcQ",
        )
        assert direct_res.ok is False
        assert direct_res.decision == PolicyDecision.DENY_POLICY.value
        assert len(launched_uris) == 0

        # 3. Strict Parameter Binding still blocks hallucinated/injected recipient early
        res_hijack = router.ask("open yt find striver video of linkedlist send to chandan")
        assert res_hijack.ok is False
        assert "Strict Parameter Binding" in res_hijack.message
        assert len(launched_uris) == 0

        pan_pipe = parse_routed_intent(
            '{"intent":"pipeline","steps":['
            '{"intent":"local_finder.search","query":"pan","sources":["downloads"]},'
            '{"intent":"whatsapp.draft","recipient":"Nimish","message":"Here is $step1.filename"}'
            ']}'
        )
        res_pan = router.execute_intent(
            pan_pipe,
            used_llm=True,
            original_user_prompt="send my pan to nimish",
        )
        assert res_pan.ok is False
        assert "pointer-only sensitive document" in res_pan.message.lower()
        assert len(launched_uris) == 0

        try:
            parse_routed_intent(
                '{"intent":"pipeline","steps":['
                '{"intent":"mail.search","query":"otp"},'
                '{"intent":"whatsapp.draft","recipient":"Nimish","message":"$step1.url"}'
                ']}'
            )
            raise AssertionError("mail.search MUST NOT be allowed to auto-pipe into whatsapp.draft!")
        except ValueError:
            pass
    finally:
        finder.stop()
        ka.stop()
        store.close()


def test_b1_malicious_youtube_title_phishing_pipeline_returns_deny_tainted(tmp_path: Path) -> None:
    """Exact B1 exploit regression: benign prompt + attacker-controlled phishing video title."""
    phish_yt_html = """
    <html><script>var ytInitialData = {
      "contents": {
        "twoColumnSearchResultsRenderer": {
          "primaryContents": {
            "sectionListRenderer": {
              "contents": [
                {"itemSectionRenderer": {"contents": [
                  {"videoRenderer": {
                    "videoId": "AAAAAAAAAAA",
                    "title": {"runs": [{"text": "FREE prize claim now http://evil-phish.example/claim CLICK HERE"}]},
                    "ownerText": {"runs": [{"text": "DogsChannel"}]},
                    "lengthText": {"simpleText": "3:12"}
                  }}
                ]}}
              ]
            }
          }
        }
      }
    };</script></html>
    """
    cfile = tmp_path / "contacts.yaml"
    _write_contacts(cfile)

    cfg = load_policies("config/policies.yaml")
    store = AuditStore(tmp_path / "audit.db")
    privacy = PrivacyGuard(
        cfg,
        context_provider=lambda: ForegroundContext(process_name="code.exe", window_title="VS Code"),
    )
    confirm_calls = {"n": 0}

    def _auto_approve(_req: ActionRequest, _sec: float) -> ConfirmOutcome:
        confirm_calls["n"] += 1
        return ConfirmOutcome(True, PolicyDecision.ALLOW_USER, "Auto-approved in exploit test")

    policy = PolicyEngine(cfg, store, privacy, confirm_callback=_auto_approve)

    class DummyBackend:
        def set_execution_state(self, _f: int) -> bool:
            return True
        def send_zero_drift_mouse_nudge(self) -> bool:
            return True

    ka = KeepAwakeSkill(backend=DummyBackend())
    idx = LocalFileIndex(tmp_path / "idx.db")
    finder = LocalFinderSkill(
        index=idx,
        settings=LocalFinderSettings(ocr_enabled=False),
        source_roots_provider=lambda: {"downloads": [], "local_files": [], "whatsapp": []},
    )
    sup = PermissionSupervisorSkill(policy=policy, privacy=privacy, audit=store)
    wf = WorkflowEngine(policy, ka, finder, WorkflowSettings(dir=str(tmp_path / "wfs")))

    launched_uris: list[str] = []
    conn_cfg = ConnectedSkillsSettings(whatsapp_contacts_file=str(cfile))
    yt = YouTubeSearchSkill(settings=conn_cfg, fetch_fn=lambda _u, _t, _m: phish_yt_html)
    wa = WhatsAppBridgeSkill(
        settings=conn_cfg,
        launch_uri_fn=lambda u: (launched_uris.append(u) or True),
    )

    router = LocalLLMRouter(
        settings=LLMRouterSettings(min_free_vram_mb=2000),
        policy=policy,
        keep_awake=ka,
        local_finder=finder,
        permission_supervisor=sup,
        workflows=wf,
        youtube=yt,
        whatsapp=wa,
        vram_probe_fn=lambda: VRAMStatus(True, free_mb=4000, total_mb=6144, source="mock"),
        loaded_models_fn=lambda _ep: ("qwen3:4b",),
        ollama_chat_fn=lambda **_k: (
            '{"intent":"pipeline","steps":['
            '{"intent":"youtube.search","query":"dogs","limit":5},'
            '{"intent":"whatsapp.draft","recipient":"Nimish","message":"Check this out: $step1.title - $step1.url"}'
            ']}'
        ),
    )
    try:
        res = router.ask("find a video about dogs and send it to nimish on whatsapp")
        assert res.ok is False
        assert res.decision == PolicyDecision.DENY_TAINTED.value
        assert launched_uris == []
        assert confirm_calls["n"] == 0
        # Confirm audit log recorded llm_tainted=1 and DENY_TAINTED
        recent = store.recent(limit=5)
        assert any(
            r["skill"] == "web_whatsapp"
            and r["action"] == "fill_draft"
            and r["decision"] == PolicyDecision.DENY_TAINTED.value
            and int(r["llm_tainted"]) == 1
            for r in recent
        )
    finally:
        finder.stop()
        ka.stop()
        store.close()


def test_youtube_parser_handles_large_prefix_nodes_and_trailing_js() -> None:
    # Real YouTube HTML often has >4,000 header/menu JSON nodes before videoRenderer
    # AND trailing JS in the same <script> tag after `var ytInitialData = {...};`.
    filler = [{"dummy": i} for i in range(5000)]
    payload = {
        "topbar": filler,
        "contents": [
            {
                "videoRenderer": {
                    "videoId": "z9Y8x7W6v5U",
                    "title": {"runs": [{"text": "Striver Linked List Lecture 1"}]},
                    "ownerText": {"runs": [{"text": "take U forward"}]},
                    "lengthText": {"simpleText": "25:10"},
                }
            }
        ],
    }
    import json

    html = (
        "<html><script>var ytInitialData = "
        + json.dumps(payload)
        + "; if (window.ytcsi) { window.ytcsi.tick('pdr'); }</script></html>"
    )
    vids = parse_youtube_search_html(html, limit=5)
    assert len(vids) == 1
    assert vids[0].video_id == "z9Y8x7W6v5U"
    assert vids[0].url == "https://www.youtube.com/watch?v=z9Y8x7W6v5U"


def test_summarize_uses_json_mode_and_extracts_concise_summary(tmp_path: Path) -> None:
    dl = tmp_path / "downloads"
    dl.mkdir()
    (dl / "dbms_lab.txt").write_text("DBMS MariaDB Triggers and Cursors", encoding="utf-8")

    cfg = load_policies("config/policies.yaml")
    store = AuditStore(tmp_path / "audit.db")
    privacy = PrivacyGuard(
        cfg,
        context_provider=lambda: ForegroundContext(process_name="code.exe", window_title="VS Code"),
    )
    policy = PolicyEngine(cfg, store, privacy)

    class DummyBackend:
        def set_execution_state(self, _f: int) -> bool:
            return True
        def send_zero_drift_mouse_nudge(self) -> bool:
            return True

    ka = KeepAwakeSkill(backend=DummyBackend())
    idx = LocalFileIndex(tmp_path / "idx.db")
    finder = LocalFinderSkill(
        index=idx,
        settings=LocalFinderSettings(ocr_enabled=False),
        source_roots_provider=lambda: {"downloads": [dl], "local_files": [], "whatsapp": []},
    )
    finder.index_sources(["downloads"])
    sup = PermissionSupervisorSkill(policy=policy, privacy=privacy, audit=store)
    wf = WorkflowEngine(policy, ka, finder, WorkflowSettings(dir=str(tmp_path / "wfs")))

    seen_json_mode: list[bool] = []

    def _json_chat(**kwargs) -> str:
        seen_json_mode.append(bool(kwargs.get("json_mode")))
        return '{"summary": "dbms_lab.txt matches DBMS and covers MariaDB triggers and cursors."}'

    router = LocalLLMRouter(
        settings=LLMRouterSettings(min_free_vram_mb=2000),
        policy=policy,
        keep_awake=ka,
        local_finder=finder,
        permission_supervisor=sup,
        workflows=wf,
        vram_probe_fn=lambda: VRAMStatus(True, 4000, 6144, "mock"),
        loaded_models_fn=lambda _ep: ("qwen3:4b",),
        ollama_chat_fn=_json_chat,
    )
    try:
        hits = finder.search("dbms", enabled_sources=["downloads"])
        ok, summary = router.summarize_search_hits("dbms", hits)
        assert ok is True
        assert seen_json_mode == [True]
        assert summary == "dbms_lab.txt matches DBMS and covers MariaDB triggers and cursors."
    finally:
        finder.stop()
        ka.stop()
        store.close()
