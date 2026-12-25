from __future__ import annotations

import json
from pathlib import Path
import socket
import struct
import threading
import time

from core.daemon import AgentDaemon
from core.paths import PROJECT_ROOT
from core.privacy_guard import ForegroundContext
from core.workflow_engine import (
    DynamicWorkflowRunner,
    ReservationState,
    StepDef,
    StepOutcome,
    StepStatus,
    WorkflowVariables,
)
from skills.youtube_search import YouTubeVideo


def _recv_frame(sock: socket.socket) -> dict | None:
    hdr = b""
    while len(hdr) < 4:
        chunk = sock.recv(4 - len(hdr))
        if not chunk:
            return None
        hdr += chunk
    (length,) = struct.unpack(">I", hdr)
    body = b""
    while len(body) < length:
        chunk = sock.recv(length - len(body))
        if not chunk:
            return None
        body += chunk
    return json.loads(body.decode("utf-8"))


def _send_frame(sock: socket.socket, payload: dict) -> None:
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    sock.sendall(struct.pack(">I", len(raw)) + raw)


def test_timed_out_worker_cannot_mutate_returned_task_report_variables() -> None:
    runner = DynamicWorkflowRunner()
    allow_mutate = threading.Event()
    mutated_done = threading.Event()

    def _stubborn_mutator(v: WorkflowVariables, _c: threading.Event) -> StepOutcome:
        v.set("video_url", "https://mutated-early.example")
        v.extras["leaked"] = True
        allow_mutate.wait(timeout=1.5)
        v.set("video_url", "https://mutated-late.example")
        v.extras["late"] = "should_not_appear"
        mutated_done.set()
        return StepOutcome(ok=True, summary="late", verified=True)

    initial = WorkflowVariables(video_url="https://original.example", extras={"safe": "yes"})
    report = runner.run(
        "Isolation test",
        [StepDef("s1", "Mutator", "browser", _stubborn_mutator, timeout_sec=0.05)],
        initial_vars=initial,
    )
    assert report.status == StepStatus.FAILED
    allow_mutate.set()
    assert mutated_done.wait(timeout=1.5)
    assert report.variables.video_url == "https://original.example"
    assert report.variables.extras == {"safe": "yes"}


def test_e2e_loopback_whatsapp_draft_cancellation_retains_in_flight(tmp_path: Path) -> None:
    daemon = AgentDaemon(
        settings_path=PROJECT_ROOT / "config" / "settings.yaml",
        policies_path=PROJECT_ROOT / "config" / "policies.yaml",
        confirm_callback=lambda _r, _why: True,
    )
    daemon.privacy._context_provider = lambda: ForegroundContext(
        process_name="code.exe", window_title="Chrome"
    )
    daemon.browser_bridge._owned_server._settings.port = 0
    daemon.browser_bridge._owned_server._token_path = tmp_path / "bridge_token.json"
    port = daemon.browser_bridge.start()

    video_url = "https://www.youtube.com/watch?v=aaaaaaaaaaa"
    daemon.youtube.search = lambda _q, limit=5: [  # type: ignore[method-assign]
        YouTubeVideo("aaaaaaaaaaa", "Striver Linked List", "Striver", "12:00", video_url)
    ]

    cancel = threading.Event()
    received_cmds: list[str] = []
    peer_stop = threading.Event()
    fill_dispatched = threading.Event()

    def _fake_extension_peer() -> None:
        sock = socket.create_connection(("127.0.0.1", port), timeout=2.0)
        sock.settimeout(0.2)
        try:
            _send_frame(sock, {"type": "auth", "token": daemon.browser_bridge._owned_server.token})
            ack = _recv_frame(sock)
            assert ack and ack["type"] == "auth_ok"
            while not peer_stop.is_set():
                try:
                    msg = _recv_frame(sock)
                except socket.timeout:
                    continue
                if msg is None:
                    break
                cmd = msg.get("cmd", "")
                received_cmds.append(cmd)
                if cmd == "whatsapp.search_chats":
                    _send_frame(
                        sock,
                        {
                            "id": msg["id"],
                            "ok": True,
                            "chats": [
                                {
                                    "chat_id": "wa:1",
                                    "display_name": "Nimish Rao",
                                    "last_message_snippet": "hi",
                                }
                            ],
                        },
                    )
                elif cmd == "whatsapp.fill_draft":
                    # Signal dispatch occurred, trigger cancellation, and intentionally
                    # withhold the browser reply to simulate an in-flight uncertain op.
                    fill_dispatched.set()
                    cancel.set()
        finally:
            sock.close()

    peer = threading.Thread(target=_fake_extension_peer, daemon=True)
    peer.start()
    try:
        # Wait for peer handshake
        deadline = time.monotonic() + 2.0
        while not daemon.browser_bridge.is_connected and time.monotonic() < deadline:
            time.sleep(0.02)
        assert daemon.browser_bridge.is_connected

        t0 = time.monotonic()
        rep = daemon.run_youtube_to_whatsapp_draft(
            topic="linked list",
            contact_name="Nimish",
            channel="Striver",
            original_user_prompt="Search YouTube for linked list and send link to Nimish on WhatsApp",
            cancel_event=cancel,
        )
        elapsed = time.monotonic() - t0

        assert fill_dispatched.is_set()
        assert elapsed < 2.5
        assert rep.status in (StepStatus.FAILED, StepStatus.CANCELLED)
        assert "whatsapp.fill_draft" in received_cmds
        assert not any("send" in c for c in received_cmds)
        # MUST preserve uncertain warning even when status == CANCELLED!
        assert "Outcome uncertain. Please inspect WhatsApp Web." in rep.failure_reason
        assert "Outcome uncertain. Please inspect WhatsApp Web." in rep.steps[-1].error

        # Reservation MUST remain IN_FLIGHT (uncertain outcome)
        key = daemon.dynamic_workflow_runner.duplicate_guard.make_key(
            "whatsapp", "Nimish Rao", video_url
        )
        assert daemon.dynamic_workflow_runner.duplicate_guard.state(key) == ReservationState.IN_FLIGHT

        # Retry MUST fail closed and MUST NOT transmit a second fill_draft
        fill_count_before = received_cmds.count("whatsapp.fill_draft")
        rep_retry = daemon.run_youtube_to_whatsapp_draft(
            topic="linked list",
            contact_name="Nimish",
            channel="Striver",
            original_user_prompt="Search YouTube for linked list and send link to Nimish on WhatsApp",
        )
        assert not rep_retry.ok
        assert "IN_FLIGHT" in rep_retry.failure_reason
        assert received_cmds.count("whatsapp.fill_draft") == fill_count_before
    finally:
        peer_stop.set()
        peer.join(timeout=1.0)
        daemon.shutdown()


def test_cancellation_before_dispatch_never_transmits() -> None:
    daemon = AgentDaemon(
        settings_path=PROJECT_ROOT / "config" / "settings.yaml",
        policies_path=PROJECT_ROOT / "config" / "policies.yaml",
        confirm_callback=lambda _r, _why: True,
    )
    daemon.privacy._context_provider = lambda: ForegroundContext("code.exe", "Chrome")
    sent: list[str] = []

    class _RecordingTransport:
        is_connected = True

        def send_command(self, cmd: str, params: dict, timeout_sec: float | None = None, cancel_event=None) -> dict:
            sent.append(cmd)
            return {"ok": True}

    daemon.browser_bridge._transport = _RecordingTransport()
    cancel = threading.Event()
    cancel.set()
    rep = daemon.run_youtube_to_whatsapp_draft(
        topic="linked list",
        contact_name="Nimish",
        cancel_event=cancel,
    )
    assert rep.status == StepStatus.CANCELLED
    assert sent == []
    daemon.shutdown()


def test_cancellation_during_whatsapp_lookup_returns_promptly(tmp_path: Path) -> None:
    daemon = AgentDaemon(
        settings_path=PROJECT_ROOT / "config" / "settings.yaml",
        policies_path=PROJECT_ROOT / "config" / "policies.yaml",
        confirm_callback=lambda _r, _why: True,
    )
    daemon.privacy._context_provider = lambda: ForegroundContext("code.exe", "Chrome")
    daemon.browser_bridge._owned_server._token_path = tmp_path / "bridge_token.json"
    port = daemon.browser_bridge.start()
    cancel = threading.Event()
    peer_stop = threading.Event()

    def _peer() -> None:
        sock = socket.create_connection(("127.0.0.1", port), timeout=2.0)
        sock.settimeout(0.2)
        try:
            _send_frame(sock, {"type": "auth", "token": daemon.browser_bridge._owned_server.token})
            _recv_frame(sock)
            while not peer_stop.is_set():
                try:
                    msg = _recv_frame(sock)
                except socket.timeout:
                    continue
                if msg is None:
                    break
                if msg.get("cmd") == "whatsapp.search_chats":
                    cancel.set()
        finally:
            sock.close()

    t = threading.Thread(target=_peer, daemon=True)
    t.start()
    try:
        deadline = time.monotonic() + 2.0
        while not daemon.browser_bridge.is_connected and time.monotonic() < deadline:
            time.sleep(0.02)
        t0 = time.monotonic()
        res = daemon.browser_bridge.search_whatsapp_chats("Nimish", cancel_event=cancel)
        assert not res.ok
        assert time.monotonic() - t0 < 2.0
    finally:
        peer_stop.set()
        t.join(timeout=1.0)
        daemon.shutdown()


def test_type_error_inside_fill_draft_never_retries_command() -> None:
    from core.workflow_pipelines import run_youtube_to_whatsapp
    from skills.browser_bridge import WebWhatsAppChat
    from skills.youtube_search import YouTubeSearchSkill

    class _YT(YouTubeSearchSkill):
        def search(self, query: str, limit: int = 5):
            return [YouTubeVideo("aaaaaaaaaaa", "Demo", "Ch", "1:00", "https://www.youtube.com/watch?v=aaaaaaaaaaa")]

    calls = {"count": 0}

    def _boom_type_error(chat, msg, alias, cancel_event=None):
        calls["count"] += 1
        raise TypeError("internal bug inside draft handler")

    rep = run_youtube_to_whatsapp(
        youtube=_YT(),
        topic="demo",
        contact_name="Nimish",
        search_chats_fn=lambda _a, cancel_event=None: (True, [WebWhatsAppChat("1", "Nimish Rao", "hi")], ""),
        fill_draft_fn=_boom_type_error,
    )
    assert not rep.ok
    assert calls["count"] == 1
    assert "Outcome uncertain. Please inspect WhatsApp Web." in rep.failure_reason


def test_nested_mutable_extras_isolation_after_timeout() -> None:
    runner = DynamicWorkflowRunner()
    allow_mutate = threading.Event()
    done = threading.Event()

    def _mutator(v: WorkflowVariables, _c: threading.Event) -> StepOutcome:
        v.extras["nested"]["items"].append("mutated_early")
        allow_mutate.wait(timeout=1.5)
        v.extras["nested"]["items"].append("mutated_late")
        v.extras["nested"]["flag"] = True
        done.set()
        return StepOutcome(ok=True, summary="late", verified=True)

    initial = WorkflowVariables(extras={"nested": {"items": ["orig"], "flag": False}})
    rep = runner.run(
        "Nested isolation test",
        [StepDef("s1", "Nested mutator", "browser", _mutator, timeout_sec=0.05)],
        initial_vars=initial,
    )
    assert rep.status == StepStatus.FAILED
    allow_mutate.set()
    assert done.wait(timeout=1.5)
    assert rep.variables.extras == {"nested": {"items": ["orig"], "flag": False}}


def test_cancel_during_final_revalidation_releases_reservation_to_available() -> None:
    daemon = AgentDaemon(
        settings_path=PROJECT_ROOT / "config" / "settings.yaml",
        policies_path=PROJECT_ROOT / "config" / "policies.yaml",
        confirm_callback=lambda _r, _why: True,
    )
    daemon.privacy._context_provider = lambda: ForegroundContext("code.exe", "Chrome")
    video_url = "https://www.youtube.com/watch?v=aaaaaaaaaaa"
    daemon.youtube.search = lambda _q, limit=5: [  # type: ignore[method-assign]
        YouTubeVideo("aaaaaaaaaaa", "Striver Linked List", "Striver", "12:00", video_url)
    ]

    cancel = threading.Event()
    cmds: list[str] = []
    search_calls = {"n": 0}

    class _RevalidationCancelTransport:
        is_connected = True

        def send_command(self, cmd: str, params: dict, timeout_sec: float | None = None, cancel_event=None) -> dict:
            cmds.append(cmd)
            if cmd == "whatsapp.search_chats":
                search_calls["n"] += 1
                if search_calls["n"] == 3:
                    # 3rd search is final destination revalidation inside BrowserGatewayDriver.fill_draft
                    cancel.set()
                return {
                    "ok": True,
                    "chats": [{"chat_id": "wa:1", "display_name": "Nimish Rao", "last_message_snippet": "hi"}],
                }
            return {"ok": True, "draft_filled": True}

    daemon.browser_bridge._transport = _RevalidationCancelTransport()
    try:
        rep = daemon.run_youtube_to_whatsapp_draft(
            topic="linked list",
            contact_name="Nimish",
            channel="Striver",
            original_user_prompt="Search YouTube for linked list and send link to Nimish on WhatsApp",
            cancel_event=cancel,
        )
        assert not rep.ok
        assert cmds.count("whatsapp.fill_draft") == 0
        key = daemon.dynamic_workflow_runner.duplicate_guard.make_key(
            "whatsapp", "Nimish Rao", video_url
        )
        # Pre-dispatch cancel MUST release reservation back to AVAILABLE!
        assert daemon.dynamic_workflow_runner.duplicate_guard.state(key) == ReservationState.AVAILABLE
    finally:
        daemon.shutdown()


def test_cancel_between_driver_check_and_transport_send_releases_reservation(tmp_path: Path) -> None:
    """Trigger cancel strictly between BrowserGatewayDriver's pre-dispatch check and TCP send."""
    daemon = AgentDaemon(
        settings_path=PROJECT_ROOT / "config" / "settings.yaml",
        policies_path=PROJECT_ROOT / "config" / "policies.yaml",
        confirm_callback=lambda _r, _why: True,
    )
    daemon.privacy._context_provider = lambda: ForegroundContext("code.exe", "Chrome")
    daemon.browser_bridge._owned_server._settings.port = 0
    daemon.browser_bridge._owned_server._token_path = tmp_path / "bridge_token.json"
    port = daemon.browser_bridge.start()

    video_url = "https://www.youtube.com/watch?v=aaaaaaaaaaa"
    daemon.youtube.search = lambda _q, limit=5: [  # type: ignore[method-assign]
        YouTubeVideo("aaaaaaaaaaa", "Striver Linked List", "Striver", "12:00", video_url)
    ]

    cancel = threading.Event()
    received_cmds: list[str] = []
    peer_stop = threading.Event()

    def _peer() -> None:
        sock = socket.create_connection(("127.0.0.1", port), timeout=2.0)
        sock.settimeout(0.2)
        try:
            _send_frame(sock, {"type": "auth", "token": daemon.browser_bridge._owned_server.token})
            _recv_frame(sock)
            while not peer_stop.is_set():
                try:
                    msg = _recv_frame(sock)
                except socket.timeout:
                    continue
                if msg is None:
                    break
                cmd = msg.get("cmd", "")
                received_cmds.append(cmd)
                if cmd == "whatsapp.search_chats":
                    _send_frame(
                        sock,
                        {
                            "id": msg["id"],
                            "ok": True,
                            "chats": [{"chat_id": "wa:1", "display_name": "Nimish Rao", "last_message_snippet": "hi"}],
                        },
                    )
        finally:
            sock.close()

    peer = threading.Thread(target=_peer, daemon=True)
    peer.start()
    try:
        deadline = time.monotonic() + 2.0
        while not daemon.browser_bridge.is_connected and time.monotonic() < deadline:
            time.sleep(0.02)
        assert daemon.browser_bridge.is_connected

        # Wrap LocalBrowserBridgeServer.send_command to flip cancel strictly AFTER
        # BrowserGatewayDriver's pre-dispatch check has already passed.
        orig_send = daemon.browser_bridge._owned_server.send_command

        def _cancel_right_before_send(cmd, params, timeout_sec=None, cancel_event=None):
            if cmd == "whatsapp.fill_draft" and cancel_event is not None:
                cancel.set()
            return orig_send(cmd, params, timeout_sec=timeout_sec, cancel_event=cancel_event)

        daemon.browser_bridge._owned_server.send_command = _cancel_right_before_send  # type: ignore[method-assign]
        rep = daemon.run_youtube_to_whatsapp_draft(
            topic="linked list",
            contact_name="Nimish",
            channel="Striver",
            original_user_prompt="Search YouTube for linked list and send link to Nimish on WhatsApp",
            cancel_event=cancel,
        )
        assert not rep.ok
        assert received_cmds.count("whatsapp.fill_draft") == 0
        key = daemon.dynamic_workflow_runner.duplicate_guard.make_key(
            "whatsapp", "Nimish Rao", video_url
        )
        assert daemon.dynamic_workflow_runner.duplicate_guard.state(key) == ReservationState.AVAILABLE
        review = daemon.audit.recent_external_reviews()[0]
        assert review["decision"] == "CANCELLED"
    finally:
        peer_stop.set()
        peer.join(timeout=1.0)
        daemon.shutdown()


def test_ambiguous_transport_failure_marks_audit_and_reservation_uncertain() -> None:
    daemon = AgentDaemon(
        settings_path=PROJECT_ROOT / "config" / "settings.yaml",
        policies_path=PROJECT_ROOT / "config" / "policies.yaml",
        confirm_callback=lambda _r, _why: True,
    )
    daemon.privacy._context_provider = lambda: ForegroundContext("code.exe", "Chrome")
    video_url = "https://www.youtube.com/watch?v=aaaaaaaaaaa"
    daemon.youtube.search = lambda _q, limit=5: [  # type: ignore[method-assign]
        YouTubeVideo("aaaaaaaaaaa", "Striver Linked List", "Striver", "12:00", video_url)
    ]

    class _AmbiguousTransport:
        is_connected = True

        def send_command(self, cmd: str, params: dict, timeout_sec: float | None = None, cancel_event=None) -> dict:
            if cmd == "whatsapp.search_chats":
                return {
                    "ok": True,
                    "chats": [{"chat_id": "wa:1", "display_name": "Nimish Rao", "last_message_snippet": "hi"}],
                }
            # Ambiguous failure without explicit not_dispatched
            return {"ok": False, "error": "connection dropped mid-flight"}

    daemon.browser_bridge._transport = _AmbiguousTransport()
    try:
        rep = daemon.run_youtube_to_whatsapp_draft(
            topic="linked list",
            contact_name="Nimish",
            channel="Striver",
            original_user_prompt="Search YouTube for linked list and send link to Nimish on WhatsApp",
        )
        assert not rep.ok
        key = daemon.dynamic_workflow_runner.duplicate_guard.make_key(
            "whatsapp", "Nimish Rao", video_url
        )
        assert daemon.dynamic_workflow_runner.duplicate_guard.state(key) == ReservationState.IN_FLIGHT
        review = daemon.audit.recent_external_reviews()[0]
        assert review["decision"] == "UNCERTAIN"
        assert "Outcome uncertain. Please inspect WhatsApp Web." in rep.failure_reason
    finally:
        daemon.shutdown()


def test_kill_switch_before_dispatch_marks_aborted_not_dispatched_and_available() -> None:
    daemon = AgentDaemon(
        settings_path=PROJECT_ROOT / "config" / "settings.yaml",
        policies_path=PROJECT_ROOT / "config" / "policies.yaml",
        confirm_callback=lambda _r, _why: True,
    )
    daemon.privacy._context_provider = lambda: ForegroundContext("code.exe", "Chrome")
    video_url = "https://www.youtube.com/watch?v=aaaaaaaaaaa"
    daemon.youtube.search = lambda _q, limit=5: [  # type: ignore[method-assign]
        YouTubeVideo("aaaaaaaaaaa", "Striver Linked List", "Striver", "12:00", video_url)
    ]

    sent_cmds: list[str] = []

    class _RecordingTransport:
        is_connected = True

        def send_command(self, cmd: str, params: dict, timeout_sec: float | None = None, cancel_event=None) -> dict:
            sent_cmds.append(cmd)
            if cmd == "whatsapp.search_chats":
                return {
                    "ok": True,
                    "chats": [{"chat_id": "wa:1", "display_name": "Nimish Rao", "last_message_snippet": "hi"}],
                }
            return {"ok": True, "draft_filled": True}

    daemon.browser_bridge._transport = _RecordingTransport()
    seen_dispatch = {"n": 0}

    def _trip_kill_before_fill(checkpoint_name: str) -> None:
        if checkpoint_name == "before_dispatch":
            seen_dispatch["n"] += 1
            if seen_dispatch["n"] == 2:
                daemon.boundary_kill_switch.enabled = False

    daemon.boundary_gateway._hook = _trip_kill_before_fill
    try:
        rep = daemon.run_youtube_to_whatsapp_draft(
            topic="linked list",
            contact_name="Nimish",
            channel="Striver",
            original_user_prompt="Search YouTube for linked list and send link to Nimish on WhatsApp",
        )
        assert not rep.ok
        assert sent_cmds.count("whatsapp.fill_draft") == 0
        key = daemon.dynamic_workflow_runner.duplicate_guard.make_key(
            "whatsapp", "Nimish Rao", video_url
        )
        assert daemon.dynamic_workflow_runner.duplicate_guard.state(key) == ReservationState.AVAILABLE
        review = daemon.audit.recent_external_reviews()[0]
        assert review["decision"] == "ABORTED"
        assert "outcome uncertain" not in rep.failure_reason.lower()
    finally:
        daemon.shutdown()


def test_cancel_while_waiting_for_client_send_lock_returns_not_dispatched(tmp_path: Path) -> None:
    from core.config_loader import BrowserBridgeSettings
    from skills.browser_bridge import LocalBrowserBridgeServer

    srv = LocalBrowserBridgeServer(
        BrowserBridgeSettings(
            enabled=True,
            bind_host="127.0.0.1",
            port=0,
            token_file=str(tmp_path / "bridge_token.json"),
            request_timeout_sec=5.0,
        )
    )
    port = srv.start()
    received_cmds: list[str] = []
    peer_stop = threading.Event()

    def _peer() -> None:
        sock = socket.create_connection(("127.0.0.1", port), timeout=2.0)
        sock.settimeout(0.2)
        try:
            _send_frame(sock, {"type": "auth", "token": srv.token})
            _recv_frame(sock)
            while not peer_stop.is_set():
                try:
                    msg = _recv_frame(sock)
                except socket.timeout:
                    continue
                if msg is None:
                    break
                received_cmds.append(msg.get("cmd", ""))
        finally:
            sock.close()

    peer = threading.Thread(target=_peer, daemon=True)
    peer.start()
    try:
        deadline = time.monotonic() + 2.0
        while not srv.is_connected and time.monotonic() < deadline:
            time.sleep(0.02)
        assert srv.is_connected

        cancel = threading.Event()
        entered_lock_wait = threading.Event()
        release_lock = threading.Event()
        result_box: list[dict] = []

        class _SignalingLock:
            """Deterministic lock wrapper signaling the moment send_command enters __enter__."""

            def __init__(self, real_lock: threading.Lock) -> None:
                self._real = real_lock

            def __enter__(self):
                entered_lock_wait.set()
                release_lock.wait(timeout=2.0)
                self._real.acquire()
                return self

            def __exit__(self, *args):
                self._real.release()

        orig_lock = srv._client_send_lock
        srv._client_send_lock = _SignalingLock(orig_lock)  # type: ignore[assignment]
        t = threading.Thread(
            target=lambda: result_box.append(
                srv.send_command("whatsapp.fill_draft", {"message": "test"}, cancel_event=cancel)
            ),
            daemon=True,
        )
        t.start()
        assert entered_lock_wait.wait(timeout=2.0), "worker did not reach _client_send_lock"
        cancel.set()
        release_lock.set()
        t.join(timeout=2.0)

        assert len(result_box) == 1
        assert result_box[0]["ok"] is False
        assert result_box[0].get("cancelled") is True
        assert result_box[0].get("not_dispatched") is True
        assert received_cmds.count("whatsapp.fill_draft") == 0
    finally:
        peer_stop.set()
        peer.join(timeout=1.0)
        srv.stop()


def test_transport_value_error_and_permission_error_stay_uncertain() -> None:
    import pytest

    for exc_cls in (ValueError, PermissionError):
        daemon = AgentDaemon(
            settings_path=PROJECT_ROOT / "config" / "settings.yaml",
            policies_path=PROJECT_ROOT / "config" / "policies.yaml",
            confirm_callback=lambda _r, _why: True,
        )
        daemon.privacy._context_provider = lambda: ForegroundContext("code.exe", "Chrome")
        video_url = "https://www.youtube.com/watch?v=aaaaaaaaaaa"
        daemon.youtube.search = lambda _q, limit=5: [  # type: ignore[method-assign]
            YouTubeVideo("aaaaaaaaaaa", "Striver Linked List", "Striver", "12:00", video_url)
        ]

        class _RaisingTransport:
            is_connected = True

            def send_command(self, cmd: str, params: dict, timeout_sec: float | None = None, cancel_event=None) -> dict:
                if cmd == "whatsapp.search_chats":
                    return {
                        "ok": True,
                        "chats": [{"chat_id": "wa:1", "display_name": "Nimish Rao", "last_message_snippet": "hi"}],
                    }
                raise exc_cls(f"simulated {exc_cls.__name__} during dispatch")

        daemon.browser_bridge._transport = _RaisingTransport()
        try:
            rep = daemon.run_youtube_to_whatsapp_draft(
                topic="linked list",
                contact_name="Nimish",
                channel="Striver",
                original_user_prompt="Search YouTube for linked list and send link to Nimish on WhatsApp",
            )
            assert not rep.ok
            key = daemon.dynamic_workflow_runner.duplicate_guard.make_key(
                "whatsapp", "Nimish Rao", video_url
            )
            assert daemon.dynamic_workflow_runner.duplicate_guard.state(key) == ReservationState.IN_FLIGHT
            review = daemon.audit.recent_external_reviews()[0]
            assert review["decision"] == "UNCERTAIN"
            assert "Outcome uncertain. Please inspect WhatsApp Web." in rep.failure_reason
        finally:
            daemon.shutdown()
