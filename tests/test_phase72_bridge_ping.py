"""Phase 7.2 regression tests for BrowserBridgeSkill.ping() and daemon `bridge-ping`."""
from __future__ import annotations

from typing import Any

import pytest

from core.config_loader import BrowserBridgeSettings, load_policies
from core.daemon import AgentDaemon
from core.paths import PROJECT_ROOT
from core.policy_engine import PolicyEngine
from core.privacy_guard import ForegroundContext, PrivacyGuard
from core.storage import AuditStore
from skills.browser_bridge import BrowserBridgeSkill


_UNSET = object()


class _FakePingTransport:
    def __init__(
        self,
        *,
        connected: bool = True,
        response: Any = _UNSET,
        exc: Exception | None = None,
    ) -> None:
        self._connected = connected
        self._response = {"ok": True, "pong": True} if response is _UNSET else response
        self._exc = exc
        self.calls: list[tuple[str, dict[str, Any], float | None]] = []

    @property
    def is_connected(self) -> bool:
        return self._connected

    def send_command(
        self,
        cmd: str,
        params: dict[str, Any],
        timeout_sec: float | None = None,
        cancel_event=None,
    ) -> dict[str, Any]:
        self.calls.append((cmd, dict(params), timeout_sec))
        if self._exc is not None:
            raise self._exc
        return self._response


def _make_skill(transport: _FakePingTransport) -> BrowserBridgeSkill:
    cfg = load_policies(PROJECT_ROOT / "config" / "policies.yaml")
    audit = AuditStore(":memory:")
    privacy = PrivacyGuard(cfg, context_provider=lambda: ForegroundContext("chrome.exe", "Tab"))
    policy = PolicyEngine(cfg, audit, privacy)
    settings = BrowserBridgeSettings(enabled=True, port=0)
    return BrowserBridgeSkill(policy=policy, settings=settings, transport=transport)


def test_bridge_ping_success_sends_exact_command_and_params() -> None:
    transport = _FakePingTransport(connected=True, response={"ok": True, "pong": True})
    skill = _make_skill(transport)
    ok, detail = skill.ping()
    assert ok is True
    assert detail == "PONG"
    assert transport.calls == [("ping", {}, 5.0)]


def test_bridge_ping_disconnected_fails_safely() -> None:
    transport = _FakePingTransport(connected=False)
    skill = _make_skill(transport)
    ok, detail = skill.ping()
    assert ok is False
    assert "not connected" in detail.lower()
    assert transport.calls == []


def test_bridge_ping_timeout_and_secret_error_redaction() -> None:
    transport = _FakePingTransport(connected=True, exc=TimeoutError("Timed out; token=supersecret123456"))
    skill = _make_skill(transport)
    ok, detail = skill.ping()
    assert ok is False
    assert "supersecret123456" not in detail
    assert transport.calls == [("ping", {}, 5.0)]


@pytest.mark.parametrize(
    "bad_resp",
    [
        {"ok": True},
        {"ok": False, "pong": True, "error": "nope"},
        {"ok": 1, "pong": 1},
        {"ok": True, "pong": "yes"},
        {"ok": True, "pong": False},
        None,
        "pong",
    ],
)
def test_bridge_ping_invalid_response_never_succeeds(bad_resp: Any) -> None:
    transport = _FakePingTransport(connected=True, response=bad_resp)
    skill = _make_skill(transport)
    ok, _detail = skill.ping()
    assert ok is False
    assert transport.calls == [("ping", {}, 5.0)]


def test_daemon_bridge_ping_cli_and_help() -> None:
    transport = _FakePingTransport(connected=True, response={"ok": True, "pong": True})
    daemon = AgentDaemon(
        settings_path=PROJECT_ROOT / "config" / "settings.yaml",
        policies_path=PROJECT_ROOT / "config" / "policies.yaml",
        confirm_callback=lambda *_: False,
        browser_transport=transport,
    )
    try:
        assert "bridge-ping" in daemon.handle_command("help")
        out_ok = daemon.handle_command("bridge-ping")
        assert out_ok == "Browser bridge ping: PONG"
        assert transport.calls == [("ping", {}, 5.0)]

        transport._connected = False
        out_fail = daemon.handle_command("bridge-ping")
        assert out_fail.startswith("Browser bridge ping: FAILED — ")
    finally:
        daemon.shutdown()
