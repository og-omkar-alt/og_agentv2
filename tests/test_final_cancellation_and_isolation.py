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
        if rep.status == StepStatus.FAILED:
            assert "inspect whatsapp web" in rep.failure_reason.lower()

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
