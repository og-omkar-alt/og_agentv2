from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from core.paths import PROJECT_ROOT, resolve_project_path


@dataclass
class LocalFinderSettings:
    max_file_size_mb: int = 15
    max_depth: int = 5
    ocr_enabled: bool = True
    ocr_pause_on_battery: bool = True
    ocr_max_cpu_percent: float = 60.0
    ocr_sleep_sec: float = 0.15
    custom_roots: dict[str, list[str]] = field(
        default_factory=lambda: {"downloads": [], "local_files": [], "whatsapp": [], "projects": []}
    )


@dataclass
class PermissionSupervisorSettings:
    shadow_mode: bool = True
    poll_interval_sec: float = 2.0
    prompt_dedup_ttl_sec: float = 10.0
    gemini_home: str = "~/.gemini"
    allowed_processes: list[str] = field(
        default_factory=lambda: [
            "antigravity ide.exe",
            "antigravity.exe",
            "code.exe",
            "cursor.exe",
            "windsurf.exe",
        ]
    )


@dataclass
class WorkflowSettings:
    dir: str = str(PROJECT_ROOT / "workflows")
    max_steps: int = 20
    max_file_kb: int = 64
    max_wait_sec: float = 30.0


@dataclass
class LLMRouterSettings:
    enabled: bool = True
    endpoint: str = "http://127.0.0.1:11434"
    model: str = "qwen3:4b"
    keep_alive: str = "2m"
    timeout_sec: float = 25.0
    min_free_vram_mb: int = 2000
    allow_cpu_fallback_if_no_gpu: bool = True
    max_prompt_chars: int = 1200
    max_response_bytes: int = 32768


@dataclass
class ConnectedSkillsSettings:
    youtube_enabled: bool = True
    youtube_timeout_sec: float = 10.0
    youtube_max_bytes: int = 3 * 1024 * 1024
    mail_enabled: bool = True
    mail_imap_host: str = "imap.gmail.com"
    mail_imap_port: int = 993
    mail_address: str = ""
    mail_password_env: str = "LOCAL_OS_AGENT_MAIL_APP_PASSWORD"
    mail_mailbox: str = "INBOX"
    mail_timeout_sec: float = 12.0
    whatsapp_enabled: bool = True
    whatsapp_contacts_file: str = str(PROJECT_ROOT / "config" / "contacts.yaml")
    whatsapp_draft_only: bool = True


@dataclass
class BrowserBridgeSettings:
    enabled: bool = True
    bind_host: str = "127.0.0.1"
    port: int = 47832
    token_file: str = str(PROJECT_ROOT / "data" / "bridge_token.json")
    request_timeout_sec: float = 35.0
    max_frame_bytes: int = 262144
    native_host_name: str = "com.local_os_agent.bridge"
    allowed_extension_id: str = ""
    dom_privacy_blind_enabled: bool = True


@dataclass
class AgentSettings:
    phase: str = "5"
    data_dir: str = str(PROJECT_ROOT / "data")
    audit_db: str = str(PROJECT_ROOT / "data" / "agent_state.db")
    file_index_db: str = str(PROJECT_ROOT / "data" / "file_index.db")
    ui_state_file: str = str(PROJECT_ROOT / "data" / "ui_state.json")
    kill_switch_log: str = str(PROJECT_ROOT / "data" / "kill_switch.log")
    tray_error_log: str = str(PROJECT_ROOT / "data" / "tray_error.log")
    shadow_mode_default: bool = False
    confirm_timeout_sec: float = 45.0
    kill_modifiers: list[str] = field(default_factory=lambda: ["ctrl", "alt"])
    kill_key: str = "k"
    hard_exit_timeout_sec: float = 0.15
    input_activity_interval_sec: int = 45
    input_activity_pause_after_physical_sec: int = 60
    input_activity_default_duration_min: int = 60
    input_activity_max_duration_min: int = 240
    use_subprocess_hook: bool = True
    local_finder: LocalFinderSettings = field(default_factory=LocalFinderSettings)
    permission_supervisor: PermissionSupervisorSettings = field(
        default_factory=PermissionSupervisorSettings
    )
    workflows: WorkflowSettings = field(default_factory=WorkflowSettings)
    llm_router: LLMRouterSettings = field(default_factory=LLMRouterSettings)
    connected_skills: ConnectedSkillsSettings = field(default_factory=ConnectedSkillsSettings)
    browser_bridge: BrowserBridgeSettings = field(default_factory=BrowserBridgeSettings)


@dataclass
class PolicyConfig:
    version: str = "1.2"
    trusted_workspace_roots: list[str] = field(default_factory=list)
    command_denylist_patterns: list[str] = field(default_factory=list)
    repo_scoped_allowlist_patterns: list[str] = field(default_factory=list)
    blind_spot_processes: list[str] = field(default_factory=list)
    blind_spot_title_patterns: list[str] = field(default_factory=list)
    skills: dict[str, dict[str, Any]] = field(default_factory=dict)


def _load_yaml(path: Path) -> dict[str, Any]:
    if not path.exists():
        raise FileNotFoundError(f"Required configuration file not found: {path}")
    with path.open("r", encoding="utf-8") as fh:
        data = yaml.safe_load(fh)
    if not isinstance(data, dict):
        raise ValueError(f"Configuration file must be a YAML mapping: {path}")
    return data


def _resolve_db_path(raw: str) -> str:
    return ":memory:" if raw == ":memory:" else str(resolve_project_path(raw))


def load_settings(path: str | Path = "config/settings.yaml") -> AgentSettings:
    resolved_cfg = resolve_project_path(path)
    raw = _load_yaml(resolved_cfg)
    agent = raw.get("agent", {})
    ks = raw.get("kill_switch", {})
    ka = raw.get("keep_awake", {})
    lf = raw.get("local_finder", {}) if isinstance(raw.get("local_finder"), dict) else {}
    ps = (
        raw.get("permission_supervisor", {})
        if isinstance(raw.get("permission_supervisor"), dict)
        else {}
    )
    wf = raw.get("workflows", {}) if isinstance(raw.get("workflows"), dict) else {}
    llm = raw.get("llm_router", {}) if isinstance(raw.get("llm_router"), dict) else {}
    conn = raw.get("connected_skills", {}) if isinstance(raw.get("connected_skills"), dict) else {}
    bb = raw.get("browser_bridge", {}) if isinstance(raw.get("browser_bridge"), dict) else {}

    raw_watchdog = float(ks.get("hard_exit_timeout_sec", 0.15))
    hard_exit_timeout = max(0.05, min(raw_watchdog, 0.19))

    raw_roots = lf.get("custom_roots", {}) if isinstance(lf.get("custom_roots"), dict) else {}
    custom_roots = {
        "downloads": [str(p) for p in raw_roots.get("downloads", [])],
        "local_files": [str(p) for p in raw_roots.get("local_files", [])],
        "whatsapp": [str(p) for p in raw_roots.get("whatsapp", [])],
        "projects": [str(p) for p in raw_roots.get("projects", [])],
    }

    raw_procs = ps.get(
        "allowed_processes",
        ["antigravity ide.exe", "antigravity.exe", "code.exe", "cursor.exe", "windsurf.exe"],
    )
    allowed_procs = [str(p).strip().lower() for p in raw_procs if str(p).strip()]

    return AgentSettings(
        phase=str(agent.get("phase", "5")),
        data_dir=str(resolve_project_path(str(agent.get("data_dir", "data")))),
        audit_db=_resolve_db_path(str(agent.get("audit_db", "data/agent_state.db"))),
        file_index_db=_resolve_db_path(str(agent.get("file_index_db", "data/file_index.db"))),
        ui_state_file=str(resolve_project_path(str(agent.get("ui_state_file", "data/ui_state.json")))),
        kill_switch_log=str(resolve_project_path(str(agent.get("kill_switch_log", "data/kill_switch.log")))),
        tray_error_log=str(resolve_project_path(str(agent.get("tray_error_log", "data/tray_error.log")))),
        shadow_mode_default=bool(agent.get("shadow_mode_default", False)),
        confirm_timeout_sec=max(1.0, float(agent.get("confirm_timeout_sec", 45.0))),
        kill_modifiers=[str(m).lower() for m in ks.get("modifiers", ["ctrl", "alt"])],
        kill_key=str(ks.get("key", "k")).lower(),
        hard_exit_timeout_sec=hard_exit_timeout,
        input_activity_interval_sec=max(5, int(ka.get("input_activity_interval_sec", 45))),
        input_activity_pause_after_physical_sec=max(
            5, int(ka.get("input_activity_pause_after_physical_sec", 60))
        ),
        input_activity_default_duration_min=max(
            1, int(ka.get("input_activity_default_duration_min", 60))
        ),
        input_activity_max_duration_min=max(
            1, int(ka.get("input_activity_max_duration_min", 240))
        ),
        use_subprocess_hook=bool(ka.get("use_subprocess_hook", True)),
        local_finder=LocalFinderSettings(
            max_file_size_mb=max(1, min(int(lf.get("max_file_size_mb", 15)), 100)),
            max_depth=max(1, min(int(lf.get("max_depth", 5)), 12)),
            ocr_enabled=bool(lf.get("ocr_enabled", True)),
            ocr_pause_on_battery=bool(lf.get("ocr_pause_on_battery", True)),
            ocr_max_cpu_percent=max(20.0, min(float(lf.get("ocr_max_cpu_percent", 60.0)), 95.0)),
            ocr_sleep_sec=max(0.0, min(float(lf.get("ocr_sleep_sec", 0.15)), 5.0)),
            custom_roots=custom_roots,
        ),
        permission_supervisor=PermissionSupervisorSettings(
            shadow_mode=bool(ps.get("shadow_mode", True)),
            poll_interval_sec=max(0.25, min(float(ps.get("poll_interval_sec", 2.0)), 10.0)),
            prompt_dedup_ttl_sec=max(1.0, min(float(ps.get("prompt_dedup_ttl_sec", 10.0)), 120.0)),
            gemini_home=str(ps.get("gemini_home", "~/.gemini")),
            allowed_processes=allowed_procs,
        ),
        workflows=WorkflowSettings(
            dir=str(resolve_project_path(str(wf.get("dir", "workflows")))),
            max_steps=max(1, min(int(wf.get("max_steps", 20)), 50)),
            max_file_kb=max(4, min(int(wf.get("max_file_kb", 64)), 256)),
            max_wait_sec=max(1.0, min(float(wf.get("max_wait_sec", 30.0)), 120.0)),
        ),
        llm_router=LLMRouterSettings(
            enabled=bool(llm.get("enabled", True)),
            endpoint=str(llm.get("endpoint", "http://127.0.0.1:11434")).strip(),
            model=str(llm.get("model", "qwen3:4b")).strip() or "qwen3:4b",
            keep_alive=str(llm.get("keep_alive", "2m")).strip() or "2m",
            timeout_sec=max(2.0, min(float(llm.get("timeout_sec", 25.0)), 120.0)),
            min_free_vram_mb=max(0, min(int(llm.get("min_free_vram_mb", 2000)), 24576)),
            allow_cpu_fallback_if_no_gpu=bool(llm.get("allow_cpu_fallback_if_no_gpu", True)),
            max_prompt_chars=max(100, min(int(llm.get("max_prompt_chars", 1200)), 8000)),
            max_response_bytes=max(1024, min(int(llm.get("max_response_bytes", 32768)), 262144)),
        ),
        connected_skills=ConnectedSkillsSettings(
            youtube_enabled=bool(conn.get("youtube_enabled", True)),
            youtube_timeout_sec=max(2.0, min(float(conn.get("youtube_timeout_sec", 10.0)), 30.0)),
            youtube_max_bytes=max(65536, min(int(conn.get("youtube_max_bytes", 3 * 1024 * 1024)), 5 * 1024 * 1024)),
            mail_enabled=bool(conn.get("mail_enabled", True)),
            mail_imap_host=str(conn.get("mail_imap_host", "imap.gmail.com")).strip().lower(),
            mail_imap_port=max(1, min(int(conn.get("mail_imap_port", 993)), 65535)),
            mail_address=str(conn.get("mail_address", "")).strip(),
            mail_password_env=str(conn.get("mail_password_env", "LOCAL_OS_AGENT_MAIL_APP_PASSWORD")).strip(),
            mail_mailbox=str(conn.get("mail_mailbox", "INBOX")).strip() or "INBOX",
            mail_timeout_sec=max(2.0, min(float(conn.get("mail_timeout_sec", 12.0)), 30.0)),
            whatsapp_enabled=bool(conn.get("whatsapp_enabled", True)),
            whatsapp_contacts_file=str(
                resolve_project_path(str(conn.get("whatsapp_contacts_file", "config/contacts.yaml")))
            ),
            whatsapp_draft_only=bool(conn.get("whatsapp_draft_only", True)),
        ),
        browser_bridge=BrowserBridgeSettings(
            enabled=bool(bb.get("enabled", True)),
            bind_host=str(bb.get("bind_host", "127.0.0.1")).strip() or "127.0.0.1",
            port=max(0, min(int(bb.get("port", 47832)), 65535)),
            token_file=str(resolve_project_path(str(bb.get("token_file", "data/bridge_token.json")))),
            request_timeout_sec=max(2.0, min(float(bb.get("request_timeout_sec", 35.0)), 45.0)),
            max_frame_bytes=max(8192, min(int(bb.get("max_frame_bytes", 262144)), 1048576)),
            native_host_name=str(bb.get("native_host_name", "com.local_os_agent.bridge")).strip()
            or "com.local_os_agent.bridge",
            allowed_extension_id=str(bb.get("allowed_extension_id", "")).strip().lower(),
            dom_privacy_blind_enabled=bool(bb.get("dom_privacy_blind_enabled", True)),
        ),
    )


def load_policies(path: str | Path = "config/policies.yaml") -> PolicyConfig:
    resolved_cfg = resolve_project_path(path)
    raw = _load_yaml(resolved_cfg)
    blind = raw.get("privacy_blind_spots", {})

    return PolicyConfig(
        version=str(raw.get("version", "1.2")),
        trusted_workspace_roots=[str(p) for p in raw.get("trusted_workspace_roots", [])],
        command_denylist_patterns=[str(p) for p in raw.get("command_denylist_patterns", [])],
        repo_scoped_allowlist_patterns=[
            str(p) for p in raw.get("repo_scoped_allowlist_patterns", [])
        ],
        blind_spot_processes=[str(p).lower() for p in blind.get("process_names", [])],
        blind_spot_title_patterns=[str(p) for p in blind.get("window_title_patterns", [])],
        skills=dict(raw.get("skills", {})),
    )
