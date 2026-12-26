from __future__ import annotations

import os
from pathlib import Path
import sys
import threading
from typing import Callable

from core.config_loader import load_policies, load_settings
from core.file_index import LocalFileIndex
from core.kill_switch import GlobalKillSwitch
from core.models import (
    ActionOrigin,
    ActionRequest,
    AuditRecord,
    ConfirmOutcome,
    EffectType,
    ExecutionTier,
    PolicyDecision,
    RiskTier,
)
from core.policy_engine import PolicyEngine
from core.privacy_guard import PrivacyGuard
from core.paths import PROJECT_ROOT
from core.storage import AuditStore
from core.llm_router import LocalLLMRouter
from core.boundary_gateway import BoundaryGateway, KillSwitch
from core.browser_gateway_driver import BrowserGatewayDriver
from core.workflow_engine import DynamicWorkflowRunner
from core.workflow_pipelines import run_youtube_to_whatsapp
from core.workflows import WorkflowEngine
from skills.keep_awake import KeepAwakeSkill
from skills.local_finder import LocalFinderSkill
from skills.mouse_hook import (
    PhysicalInputMonitor,
    SubprocessPhysicalInputMonitor,
    Win32PhysicalInputMonitor,
)
from skills.mail_reader import ReadOnlyMailSkill
from skills.permission_supervisor import PermissionSupervisorSkill, UIAPromptBackend
from skills.whatsapp_bridge import WhatsAppBridgeSkill
from skills.browser_bridge import BrowserBridgeSkill, BrowserTransport
from skills.desktop_apps import DesktopAppsSkill
from skills.youtube_search import YouTubeSearchSkill


def _write_kill_switch_fallback(log_path: Path, timestamp: str, reason: str) -> None:
    """Best-effort plain-text fallback when SQLite log_nowait times out during emergency stop."""
    try:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        with log_path.open("a", encoding="utf-8") as fh:
            fh.write(f"{timestamp} | kill_switch.emergency_stop | FALLBACK | {reason}\n")
            fh.flush()
    except OSError:
        pass


class AgentDaemon:
    """Local OS Agent Core Daemon (Phase 3: Core + Local Finder + Supervisor + YAML Workflows)."""

    def __init__(
        self,
        settings_path: str | Path = "config/settings.yaml",
        policies_path: str | Path = "config/policies.yaml",
        confirm_callback: Callable[[ActionRequest, str], bool | ConfirmOutcome] | None = None,
        exit_fn: Callable[[int], None] = os._exit,
        input_monitor: PhysicalInputMonitor | None = None,
        uia_backend: UIAPromptBackend | None = None,
        browser_transport: BrowserTransport | None = None,
    ) -> None:
        self.settings = load_settings(settings_path)
        self.policy_cfg = load_policies(policies_path)
        self.audit = AuditStore(self.settings.audit_db)
        self.privacy = PrivacyGuard(self.policy_cfg)
        self.policy = PolicyEngine(
            policy=self.policy_cfg,
            audit_store=self.audit,
            privacy_guard=self.privacy,
            confirm_callback=confirm_callback,
            global_shadow_mode=self.settings.shadow_mode_default,
            confirm_timeout_sec=self.settings.confirm_timeout_sec,
        )

        chosen_monitor: PhysicalInputMonitor
        if input_monitor is not None:
            chosen_monitor = input_monitor
        elif sys.platform == "win32" and self.settings.use_subprocess_hook:
            chosen_monitor = SubprocessPhysicalInputMonitor(
                stderr_log_path=Path(self.settings.data_dir) / "hook_worker.log"
            )
        else:
            chosen_monitor = Win32PhysicalInputMonitor(monitor_keyboard=True)

        self.keep_awake = KeepAwakeSkill(
            input_monitor=chosen_monitor,
            interval_sec=self.settings.input_activity_interval_sec,
            pause_after_physical_sec=self.settings.input_activity_pause_after_physical_sec,
            default_duration_min=self.settings.input_activity_default_duration_min,
            max_duration_min=self.settings.input_activity_max_duration_min,
            on_input_activity_expired=self._on_input_activity_expired,
            on_input_activity_failed=self._on_input_activity_failed,
        )
        self.file_index = LocalFileIndex(self.settings.file_index_db)
        self.local_finder = LocalFinderSkill(
            index=self.file_index,
            settings=self.settings.local_finder,
            excluded_root=Path(self.settings.data_dir),
        )
        self.permission_supervisor = PermissionSupervisorSkill(
            policy=self.policy,
            privacy=self.privacy,
            audit=self.audit,
            settings=self.settings.permission_supervisor,
            backend=uia_backend,
        )
        self.workflows = WorkflowEngine(
            policy=self.policy,
            keep_awake=self.keep_awake,
            local_finder=self.local_finder,
            settings=self.settings.workflows,
        )
        self.youtube = YouTubeSearchSkill(settings=self.settings.connected_skills)
        self.desktop_apps = DesktopAppsSkill()
        self.mail_reader = ReadOnlyMailSkill(settings=self.settings.connected_skills)
        self.whatsapp = WhatsAppBridgeSkill(settings=self.settings.connected_skills)
        self.browser_bridge = BrowserBridgeSkill(
            policy=self.policy,
            settings=self.settings.browser_bridge,
            transport=browser_transport,
        )
        self.boundary_kill_switch = KillSwitch()
        self.dynamic_workflow_runner = DynamicWorkflowRunner()
        self.boundary_gateway = BoundaryGateway(
            PROJECT_ROOT, self.audit, kill_switch=self.boundary_kill_switch,
            browser_driver=BrowserGatewayDriver(self.browser_bridge), policy=self.policy,
            memory_path=Path(self.settings.data_dir) / "approved_memory.json",
            planner_endpoint=self.settings.llm_router.endpoint, planner_model=self.settings.llm_router.model,
            planner_timeout=self.settings.llm_router.timeout_sec + 10.0,
            local_finder=self.local_finder,
            desktop_apps=self.desktop_apps,
        )
        self.llm_router = LocalLLMRouter(
            settings=self.settings.llm_router,
            policy=self.policy,
            keep_awake=self.keep_awake,
            local_finder=self.local_finder,
            permission_supervisor=self.permission_supervisor,
            workflows=self.workflows,
            youtube=self.youtube,
            mail_reader=self.mail_reader,
            whatsapp=self.whatsapp,
            browser_bridge=self.browser_bridge,
            boundary_gateway=self.boundary_gateway,
            workflow_runner=self.dynamic_workflow_runner,
        )

        self._exit_fn = exit_fn
        self._kill_switch_log = Path(self.settings.kill_switch_log)
        self._shutdown_event = threading.Event()
        self._emergency_triggered = threading.Event()
        self._kill_switch = GlobalKillSwitch(
            modifiers=self.settings.kill_modifiers,
            key=self.settings.kill_key,
            on_trigger=self.emergency_stop,
        )

    @property
    def kill_switch_label(self) -> str:
        return "+".join([*self.settings.kill_modifiers, self.settings.kill_key]).upper()

    @property
    def kill_switch_running(self) -> bool:
        return self._kill_switch.is_running

    def _on_input_activity_expired(self) -> None:
        self.audit.log_nowait(
            AuditRecord(
                timestamp=AuditRecord.now_iso(),
                origin=ActionOrigin.DETERMINISTIC_RULE.value,
                skill="keep_awake",
                action="input_activity_expired",
                tier_used=ExecutionTier.TIER_0_OS_API.value,
                effect=EffectType.OS_STATE.value,
                risk_tier=RiskTier.SAFE.value,
                decision=PolicyDecision.ALLOW.value,
                reason="Auto-expiry timer reached for opt-in Input-Activity mode",
                target_summary="Input-Activity mode disabled automatically",
                llm_tainted=False,
            ),
            timeout_sec=0.1,
        )

    def _on_input_activity_failed(self, reason: str) -> None:
        self.audit.log_nowait(
            AuditRecord(
                timestamp=AuditRecord.now_iso(),
                origin=ActionOrigin.DETERMINISTIC_RULE.value,
                skill="keep_awake",
                action="input_activity_aborted",
                tier_used=ExecutionTier.TIER_0_OS_API.value,
                effect=EffectType.OS_STATE.value,
                risk_tier=RiskTier.DENY.value,
                decision=PolicyDecision.ABORTED_HEALTH.value,
                reason=f"Input-Activity aborted safely: {reason}",
                target_summary="Aborted to prevent blind nudges while hook worker is dead",
                llm_tainted=False,
            ),
            timeout_sec=0.1,
        )

    def start_background(self) -> None:
        self._kill_switch.start()
        if self.settings.browser_bridge.enabled:
            try:
                self.browser_bridge.start()
            except Exception:
                pass

    def emergency_stop(self) -> None:
        """Lock-free, <200 ms emergency stop independent of Qt or normal shutdown."""
        if self._emergency_triggered.is_set():
            return
        self._emergency_triggered.set()
        self.boundary_kill_switch.enabled = False
        self._shutdown_event.set()

        def _force_exit() -> None:
            self._exit_fn(1)

        watchdog = threading.Timer(self.settings.hard_exit_timeout_sec, _force_exit)
        watchdog.daemon = True
        watchdog.start()

        ts = AuditRecord.now_iso()
        try:
            self.workflows.request_stop_nowait()
            self.permission_supervisor.request_stop_nowait()
            self.local_finder.request_stop()
            self.keep_awake.emergency_restore_nowait(state_restore_timeout_sec=0.05)
            row_id = self.audit.log_nowait(
                AuditRecord(
                    timestamp=ts,
                    origin=ActionOrigin.USER_DIRECT.value,
                    skill="kill_switch",
                    action="emergency_stop",
                    tier_used=ExecutionTier.TIER_0_OS_API.value,
                    effect=EffectType.OS_STATE.value,
                    risk_tier=RiskTier.SAFE.value,
                    decision=PolicyDecision.ALLOW.value,
                    reason="Global kill switch triggered by user",
                    target_summary="All active skills halted and OS state restored",
                    llm_tainted=False,
                ),
                timeout_sec=0.04,
            )
            if row_id == -1:
                _write_kill_switch_fallback(
                    self._kill_switch_log,
                    ts,
                    "SQLite log_nowait timed out or unavailable during emergency_stop",
                )
        finally:
            watchdog.cancel()
            self._exit_fn(0)

    def shutdown(self) -> None:
        """Stop all skills and close DBs BEFORE unregistering the kill switch."""
        self._shutdown_event.set()
        try:
            self.workflows.request_stop_nowait()
            self.browser_bridge.stop()
            self.permission_supervisor.stop()
        finally:
            try:
                self.local_finder.stop()
            finally:
                try:
                    self.keep_awake.stop()
                finally:
                    try:
                        self.audit.close()
                    finally:
                        self._kill_switch.stop()

    def run_youtube_to_whatsapp_draft(
        self,
        *,
        topic: str,
        contact_name: str,
        channel: str | None = None,
        title_keywords: list[str] | None = None,
        position: int | None = None,
        original_user_prompt: str = "",
        used_llm: bool = False,
        cancel_event: threading.Event | None = None,
    ):
        """Dispatch the verified 6-step YouTube -> WhatsApp draft-only workflow."""

        def _search_chats(alias: str, cancel_event=None):
            res = self.browser_bridge.search_whatsapp_chats(
                alias,
                origin=ActionOrigin.LLM_PLANNER if used_llm else ActionOrigin.USER_DIRECT,
                tier=ExecutionTier.TIER_3_LOCAL_LLM if used_llm else ExecutionTier.TIER_1_UIA_DOM,
                cancel_event=cancel_event,
            )
            return res.ok, list(res.chats), res.message

        def _fill_draft(chat, msg_text: str, alias: str, cancel_event=None):
            from core.browser_gateway_driver import DraftDispatchStatus
            from core.workflow_pipelines import DraftCallResult

            gw_res = self.boundary_gateway.execute_draft_plan(
                alias,
                msg_text,
                original_prompt=original_user_prompt or f"{alias} {msg_text}",
                consumed_untrusted_data=False,
                provenance="Deterministic YouTube watch URL (no untrusted title/snippet interpolated).",
                cancel_event=cancel_event,
            )
            payload = gw_res.get("results", {})
            info = payload.get("message", "") if isinstance(payload, dict) else str(payload)
            ok = bool(gw_res.get("ok"))
            raw_ds = payload.get("dispatch_status", "") if isinstance(payload, dict) else ""
            if raw_ds == DraftDispatchStatus.COMPLETED.value and ok:
                d_status = DraftDispatchStatus.COMPLETED
            elif raw_ds == DraftDispatchStatus.NOT_DISPATCHED.value:
                d_status = DraftDispatchStatus.NOT_DISPATCHED
            else:
                d_status = DraftDispatchStatus.UNCERTAIN
            return DraftCallResult(ok=ok, info=info, verified=ok, dispatch_status=d_status)

        return run_youtube_to_whatsapp(
            youtube=self.youtube,
            topic=topic,
            contact_name=contact_name,
            search_chats_fn=_search_chats,
            fill_draft_fn=_fill_draft,
            channel=channel,
            title_keywords=title_keywords,
            position=position,
            original_user_prompt=original_user_prompt,
            used_llm=used_llm,
            runner=self.dynamic_workflow_runner,
            cancel_event=cancel_event,
            browser_timeout_sec=self.settings.browser_bridge.request_timeout_sec,
            confirm_timeout_sec=self.settings.confirm_timeout_sec,
        )

    def handle_command(self, raw: str) -> str:
        parts = raw.strip().split()
        if not parts:
            return ""

        cmd = parts[0].lower()
        args = parts[1:]

        if cmd == "help":
            return (
                "Commands:\n"
                "  awake on              - Enable OS Stay Awake (zero fake input)\n"
                "  awake off             - Disable OS Stay Awake\n"
                "  active on [mins]      - Enable opt-in Input-Activity mode (hook-isolated)\n"
                "  active off            - Disable Input-Activity mode\n"
                "  index [sources...]    - Index local files (default: downloads)\n"
                "  find <q> [--ext .xlsx] [--date yesterday] [--created] - Search offline FTS5 index\n"
                "  find-folder <q>       - Find folders containing matching files/code\n"
                "  open-file <path>      - Open an indexed local file with its default app\n"
                "  open-folder <path>    - Open a folder in File Explorer\n"
                "  open-app <name>       - Launch a configured desktop app (vscode, chrome, brave, ...)\n"
                "  open-code <folder>    - Open VS Code with a project folder\n"
                "  windows               - List visible desktop windows\n"
                "  focus <title>         - Focus a window by title substring\n"
                "  ask <prompt>          - Route natural language via local 4B Ollama\n"
                "  summarize <query>     - Offline 4B summary of non-sensitive file hits\n"
                "  yt <query>            - Search YouTube (READ_ONLY_WEB, 0% GPU)\n"
                "  yt-wa <contact> | <topic> [--channel <ch>] [--pos <n>] - Draft YouTube link in WhatsApp (draft-only)\n"
                "  mail <query>          - Search inbox read-only (IMAP EXAMINE)\n"
                "  wa <alias> <msg>      - Draft WhatsApp message (mandatory ASK)\n"
                "  contacts              - List configured WhatsApp contact aliases\n"
                "  supervisor on|off     - Start/stop IDE Permission Supervisor (Shadow by default)\n"
                "  supervisor shadow|live- Switch supervisor Shadow vs Live (Live requires ASK)\n"
                "  workflows             - List loaded workflows/*.yaml and any schema errors\n"
                "  run <id> [--shadow]   - Run a deterministic YAML workflow\n"
                "  status                - Show active modes, hook counters, index & Phase 3 status\n"
                "  bridge-ping           - Send Native Messaging ping to connected browser extension\n"
                "  chatgpt-readonly-check- Read-only ChatGPT identity & DOM selector check\n"
                "  logs [n]              - Show last n audit log entries (default 10)\n"
                "  test-ask              - Test PolicyEngine ASK flow\n"
                "  test-deny             - Test PolicyEngine DENY flow\n"
                "  exit                  - Clean shutdown"
            )

        if cmd == "awake" and args:
            sub = args[0].lower()
            if sub == "on":
                req = ActionRequest(
                    skill="keep_awake",
                    action="stay_awake",
                    tier=ExecutionTier.TIER_0_OS_API,
                    effect=EffectType.OS_STATE,
                    target_summary="Enable SetThreadExecutionState",
                )
                pol = self.policy.evaluate(req)
                if not pol.allowed:
                    return f"[{pol.decision.value}] {pol.reason}"
                return self.keep_awake.enable_stay_awake().message
            if sub == "off":
                req = ActionRequest(
                    skill="keep_awake",
                    action="stay_awake_off",
                    tier=ExecutionTier.TIER_0_OS_API,
                    effect=EffectType.OS_STATE,
                    target_summary="Disable SetThreadExecutionState",
                )
                pol = self.policy.evaluate(req)
                if not pol.allowed:
                    return f"[{pol.decision.value}] {pol.reason}"
                return self.keep_awake.disable_stay_awake().message

        if cmd == "active" and args:
            sub = args[0].lower()
            if sub == "on":
                mins = int(args[1]) if len(args) > 1 and args[1].isdigit() else None
                req = ActionRequest(
                    skill="keep_awake",
                    action="input_activity",
                    tier=ExecutionTier.TIER_0_OS_API,
                    effect=EffectType.UI_INPUT,
                    target_summary=(
                        f"Enable opt-in Input-Activity mode for "
                        f"{mins or self.settings.input_activity_default_duration_min} min"
                    ),
                )
                pol = self.policy.evaluate(req)
                if not pol.allowed:
                    return f"[{pol.decision.value}] {pol.reason}"
                return self.keep_awake.enable_input_activity(duration_min=mins).message
            if sub == "off":
                req = ActionRequest(
                    skill="keep_awake",
                    action="input_activity_off",
                    tier=ExecutionTier.TIER_0_OS_API,
                    effect=EffectType.OS_STATE,
                    target_summary="Disable Input-Activity mode",
                )
                pol = self.policy.evaluate(req)
                if not pol.allowed:
                    return f"[{pol.decision.value}] {pol.reason}"
                return self.keep_awake.disable_input_activity().message

        if cmd == "index":
            sources = [a.lower() for a in args if a.lower() in {"downloads", "local_files", "whatsapp", "projects"}]
            if not sources:
                sources = ["downloads"]
            req = ActionRequest(
                skill="local_finder",
                action="index",
                tier=ExecutionTier.TIER_0_OS_API,
                effect=EffectType.READ_ONLY_LOCAL,
                target_summary=f"Index local sources: {', '.join(sources)}",
            )
            pol = self.policy.evaluate(req)
            if not pol.allowed:
                return f"[{pol.decision.value}] {pol.reason}"
            summary = self.local_finder.index_sources(sources)
            return (
                f"Indexed {summary.indexed} new/changed files (scanned={summary.scanned}, "
                f"unchanged={summary.skipped_unchanged}, ocr={summary.ocr_processed}, "
                f"deferred={summary.ocr_deferred}, dep_missing={summary.dep_missing}, "
                f"secret_skipped={summary.skipped_secret_file}, "
                f"pointer_only_ids={summary.sensitive_pointer_only}) in {summary.elapsed_ms}ms."
            )

        if cmd == "find" and args:
            q_parts: list[str] = []
            ext_arg: str | None = None
            date_arg: str | None = None
            date_field = "mtime"
            src_args: list[str] = []
            i = 0
            while i < len(args):
                tok = args[i]
                if tok == "--ext" and i + 1 < len(args):
                    ext_arg = args[i + 1]
                    i += 2
                elif tok == "--date" and i + 1 < len(args):
                    date_arg = args[i + 1]
                    i += 2
                elif tok == "--created":
                    date_field = "ctime"
                    i += 1
                elif tok == "--source" and i + 1 < len(args):
                    src_args.append(args[i + 1].lower())
                    i += 2
                else:
                    q_parts.append(tok)
                    i += 1
            query = " ".join(q_parts).strip()
            req = ActionRequest(
                skill="local_finder",
                action="search",
                tier=ExecutionTier.TIER_0_OS_API,
                effect=EffectType.READ_ONLY_LOCAL,
                target_summary=f"Offline FTS5 search: q='{query}' ext={ext_arg} date={date_arg} field={date_field}",
            )
            pol = self.policy.evaluate(req)
            if not pol.allowed:
                return f"[{pol.decision.value}] {pol.reason}"
            hits = self.local_finder.search(
                query=query,
                enabled_sources=src_args or None,
                limit=8,
                ext=ext_arg,
                date_filter=date_arg,
                date_field=date_field,
            )
            fallback_used = False
            if not hits and not date_arg:
                hits = self.local_finder.fallback_search(
                    query=query,
                    enabled_sources=src_args or None,
                    ext=ext_arg,
                    limit=8,
                )
                fallback_used = bool(hits)
            if not hits:
                return f"No matches (q='{query}', ext={ext_arg}, date={date_arg})."
            lines = []
            if fallback_used:
                lines.append("(Live fallback scan across approved roots:)")
            for idx_n, h in enumerate(hits, 1):
                tag_s = f" [{','.join(h.doc_tags)}]" if h.doc_tags else ""
                lines.append(f"{idx_n}. {h.filename} ({h.source}){tag_s}\n   {h.path}")
            return "\n".join(lines)

        if cmd == "find-folder" and args:
            query = " ".join(args).strip()
            folders = self.local_finder.search_folders(query=query, limit=8)
            if not folders:
                return f"No folders matched '{query}'."
            lines = []
            for idx_n, f in enumerate(folders, 1):
                samples = ", ".join(f.sample_files[:3])
                lines.append(f"{idx_n}. {f.name} ({f.match_count} matches: {samples})\n   {f.path}")
            return "\n".join(lines)

        if cmd == "open-file" and args:
            gw = self.boundary_gateway.execute(
                {"operation": "desktop.open_file", "params": {"path": " ".join(args).strip()}},
                used_llm=False,
            )
            return gw.get("results", {}).get("message", "") if isinstance(gw.get("results"), dict) else str(gw.get("results"))

        if cmd == "open-folder" and args:
            gw = self.boundary_gateway.execute(
                {"operation": "desktop.open_folder", "params": {"path": " ".join(args).strip()}},
                used_llm=False,
            )
            return gw.get("results", {}).get("message", "") if isinstance(gw.get("results"), dict) else str(gw.get("results"))

        if cmd == "open-app" and args:
            params = {"app_name": args[0]}
            if len(args) > 1:
                params["arg"] = " ".join(args[1:])
            gw = self.boundary_gateway.execute(
                {"operation": "desktop.open_app", "params": params},
                used_llm=False,
            )
            return gw.get("results", {}).get("message", "") if isinstance(gw.get("results"), dict) else str(gw.get("results"))

        if cmd == "open-code" and args:
            gw = self.boundary_gateway.execute(
                {"operation": "desktop.open_app", "params": {"app_name": "vscode", "arg": " ".join(args).strip()}},
                used_llm=False,
            )
            return gw.get("results", {}).get("message", "") if isinstance(gw.get("results"), dict) else str(gw.get("results"))

        if cmd == "windows":
            gw = self.boundary_gateway.execute(
                {"operation": "desktop.list_windows", "params": {}},
                used_llm=False,
            )
            wins = gw.get("results", []) if isinstance(gw.get("results"), list) else []
            if not wins:
                return "No visible windows detected."
            return "\n".join(f"- {w['title']}" for w in wins[:25])

        if cmd == "focus" and args:
            gw = self.boundary_gateway.execute(
                {"operation": "desktop.focus_window", "params": {"title_substring": " ".join(args).strip()}},
                used_llm=False,
            )
            return gw.get("results", {}).get("message", "") if isinstance(gw.get("results"), dict) else str(gw.get("results"))

        if cmd == "ask" and args:
            prompt = " ".join(args)
            res = self.llm_router.ask(prompt)
            header = (
                f"[{res.intent} | {res.decision} | {res.latency_ms}ms | "
                f"llm={res.used_llm} | vram_free={res.vram_free_mb}MB] {res.message}"
            )
            lines = [header]
            for idx_n, h in enumerate(res.search_hits, 1):
                tag_s = f" [{','.join(h.doc_tags)}]" if h.doc_tags else ""
                lines.append(f"{idx_n}. {h.filename} ({h.source}){tag_s}\n   {h.path}")
            for idx_n, v in enumerate(res.youtube_hits, 1):
                lines.append(f"YT {idx_n}. {v.title} ({v.channel}, {v.duration})\n   {v.url}")
            for idx_n, m in enumerate(res.mail_hits, 1):
                lines.append(f"MAIL {idx_n}. {m.subject} — {m.sender} ({m.date})\n   {m.snippet}")
            return "\n".join(lines)

        if cmd == "summarize" and args:
            query = " ".join(args).strip()
            hits = self.local_finder.search(query=query, limit=6)
            if not hits:
                return f"No local files matched '{query}'."
            ok, msg = self.llm_router.summarize_search_hits(query, hits)
            prefix = "[SUMMARY]" if ok else "[SUMMARY_BLOCKED]"
            return f"{prefix} {msg}"

        if cmd == "yt-wa" and args:
            raw_arg = " ".join(args)
            if "|" not in raw_arg:
                return "Usage: yt-wa <contact> | <topic> [--channel <ch>] [--pos <n>]"
            left, right = raw_arg.split("|", 1)
            contact = left.strip()
            topic_tokens = right.strip().split()
            channel: str | None = None
            position: int | None = None
            topic_parts: list[str] = []
            i = 0
            while i < len(topic_tokens):
                tok = topic_tokens[i]
                if tok == "--channel" and i + 1 < len(topic_tokens):
                    channel = topic_tokens[i + 1]
                    i += 2
                elif tok == "--pos" and i + 1 < len(topic_tokens) and topic_tokens[i + 1].isdigit():
                    position = int(topic_tokens[i + 1])
                    i += 2
                else:
                    topic_parts.append(tok)
                    i += 1
            topic = " ".join(topic_parts).strip()
            if not contact or not topic:
                return "Usage: yt-wa <contact> | <topic> [--channel <ch>] [--pos <n>]"
            report = self.run_youtube_to_whatsapp_draft(
                topic=topic,
                contact_name=contact,
                channel=channel,
                position=position,
                original_user_prompt=raw_arg,
                used_llm=False,
            )
            return report.format_progress()

        if cmd == "yt" and args:
            from core.llm_router import RoutedIntent

            query = " ".join(args).strip()
            res = self.llm_router.execute_intent(
                RoutedIntent("youtube.search", {"query": query, "open_first": False, "limit": 5}),
                used_llm=False,
            )
            lines = [f"[{res.decision}] {res.message}"]
            for idx_n, v in enumerate(res.youtube_hits, 1):
                lines.append(f"{idx_n}. {v.title} ({v.channel}, {v.duration})\n   {v.url}")
            return "\n".join(lines)

        if cmd == "mail" and args:
            from core.llm_router import RoutedIntent

            query = " ".join(args).strip()
            res = self.llm_router.execute_intent(
                RoutedIntent("mail.search", {"query": query, "summarize": False, "limit": 5}),
                used_llm=False,
            )
            lines = [f"[{res.decision}] {res.message}"]
            for idx_n, m in enumerate(res.mail_hits, 1):
                lines.append(f"{idx_n}. {m.subject} — {m.sender} ({m.date})\n   {m.snippet}")
            return "\n".join(lines)

        if cmd == "wa" and len(args) >= 2:
            from core.llm_router import RoutedIntent

            alias = args[0]
            msg_text = " ".join(args[1:]).strip()
            res = self.llm_router.execute_intent(
                RoutedIntent("whatsapp.draft", {"recipient": alias, "message": msg_text}),
                used_llm=False,
                original_user_prompt=f"{alias} {msg_text}",
            )
            return f"[{res.decision}] {res.message}"

        if cmd == "contacts":
            entries = self.whatsapp.list_contacts()
            if not entries:
                return f"No contacts configured in {self.whatsapp.contacts_path}."
            return "\n".join(
                f"- {c.alias}: {c.display_name} ({c.masked_phone})" for c in entries
            )

        if cmd == "supervisor" and args:
            sub = args[0].lower()
            if sub == "on":
                req = ActionRequest(
                    skill="permission_supervisor",
                    action="start",
                    tier=ExecutionTier.TIER_0_OS_API,
                    effect=EffectType.OS_STATE,
                    target_summary="Start IDE Permission Supervisor",
                )
                pol = self.policy.evaluate(req)
                if not pol.allowed:
                    return f"[{pol.decision.value}] {pol.reason}"
                return self.permission_supervisor.start().message
            if sub == "off":
                req = ActionRequest(
                    skill="permission_supervisor",
                    action="stop",
                    tier=ExecutionTier.TIER_0_OS_API,
                    effect=EffectType.OS_STATE,
                    target_summary="Stop IDE Permission Supervisor",
                )
                pol = self.policy.evaluate(req)
                if not pol.allowed:
                    return f"[{pol.decision.value}] {pol.reason}"
                self.permission_supervisor.stop()
                return "IDE Permission Supervisor stopped."
            if sub == "shadow":
                return self.permission_supervisor.set_shadow_mode(True).message
            if sub == "live":
                req = ActionRequest(
                    skill="permission_supervisor",
                    action="disable_shadow",
                    tier=ExecutionTier.TIER_0_OS_API,
                    effect=EffectType.UI_INPUT,
                    target_summary="Disable Shadow Mode on IDE Permission Supervisor (enable live clicks)",
                )
                pol = self.policy.evaluate(req)
                if not pol.allowed:
                    return f"[{pol.decision.value}] {pol.reason}"
                return self.permission_supervisor.set_shadow_mode(False).message

        if cmd == "workflows":
            specs, errs = self.workflows.reload()
            lines = [f"Workflows loaded ({len(specs)}):"]
            for sp in specs:
                mode = "SHADOW" if sp.shadow_mode else "LIVE"
                en = "ON" if sp.enabled else "OFF"
                lines.append(f"  - {sp.workflow_id} [{en}/{mode}] ({len(sp.steps)} steps) - {sp.name}")
            if errs:
                lines.append("Load errors:")
                for fn, err in errs.items():
                    lines.append(f"  ! {fn}: {err}")
            return "\n".join(lines)

        if cmd == "run" and args:
            wf_id = args[0]
            shadow = "--shadow" in args[1:]
            res = self.workflows.run_workflow(wf_id, shadow_override=shadow)
            return res.summary

        if cmd == "status":
            st = self.keep_awake.status()
            lf = self.local_finder.status()
            ps = self.permission_supervisor.status()
            wf = self.workflows.status()
            llm = self.llm_router.status()
            yt = self.youtube.status()
            ml = self.mail_reader.status()
            wa = self.whatsapp.status()
            bb = self.browser_bridge.status()
            return (
                f"Phase: {self.settings.phase} | FTS5: {AuditStore.check_fts5_available()}\n"
                f"Stay Awake: {st['stay_awake_active']}\n"
                f"Input-Activity: {st['input_activity_active']} "
                f"(remaining={st['input_activity_remaining_sec']}s, nudges={st['nudges_sent']})\n"
                f"Input Hook Counters: physical={st['physical_events_seen']}, "
                f"synthetic={st['synthetic_events_seen']}\n"
                f"Local Finder Index: total={lf['indexed_total']}, "
                f"pointer_only_ids={lf['sensitive_pointer_only']}, ocr={lf['ocr_indexed']}, "
                f"deferred={lf['deferred_count']}, missing_deps={lf['missing_deps']}\n"
                f"Permission Supervisor: running={ps['running']}, shadow={ps['shadow_mode']}, "
                f"uia={ps['uia_available']}, seen={ps['prompts_seen']}, auto={ps['auto_clicked']}, "
                f"toctou_aborted={ps['toctou_aborted']}, gemini_dirs={ps['gemini_dirs']}\n"
                f"YAML Workflows: loaded={wf['loaded_count']}, errors={wf['error_count']}, "
                f"running={wf['is_running']}\n"
                f"Local 4B Router: enabled={llm['enabled']}, model={llm['model']}, "
                f"keep_alive={llm['keep_alive']}, vram_free={llm['vram_free_mb']}MB/{llm['vram_total_mb']}MB\n"
                f"Connected Skills: YT={yt['enabled']}, MailRO={ml['configured']}, "
                f"WhatsApp(ASK/Draft)={wa['contacts_count']} contact(s)\n"
                f"Browser Bridge: enabled={bb['enabled']}, connected={bb['connected']}, port={bb['port']}"
            )

        if cmd == "bridge-ping":
            ok, detail = self.browser_bridge.ping()
            if ok:
                return "Browser bridge ping: PONG"
            return f"Browser bridge ping: FAILED — {detail}"

        if cmd == "chatgpt-readonly-check":
            _ok, report = self.browser_bridge.chatgpt_readonly_check()
            return report

        if cmd == "logs":
            limit = int(args[0]) if args and args[0].isdigit() else 10
            rows = self.audit.recent(limit=limit)
            if not rows:
                return "No audit entries yet."
            lines = [
                f"#{r['id']} [{r['timestamp']}] {r['skill']}.{r['action']} -> "
                f"{r['decision']} ({r['reason']})"
                for r in rows
            ]
            return "\n".join(lines)

        if cmd == "test-ask":
            req = ActionRequest(
                skill="demo",
                action="dialog_approve",
                tier=ExecutionTier.TIER_1_UIA_DOM,
                effect=EffectType.UI_INPUT,
                target_summary="Simulated approval dialog test",
            )
            pol = self.policy.evaluate(req)
            return f"[{pol.decision.value}] {pol.reason}"

        if cmd == "test-deny":
            req = ActionRequest(
                skill="demo",
                action="destructive",
                tier=ExecutionTier.TIER_0_OS_API,
                effect=EffectType.SHELL_EXEC,
                command="rm -rf /",
                target_summary="Simulated destructive command test",
            )
            pol = self.policy.evaluate(req)
            return f"[{pol.decision.value}] {pol.reason}"

        return "Unknown command. Type 'help' for available commands."

    def run_cli(self) -> None:
        self.start_background()
        if sys.stdout is not None and not getattr(sys.stdout, "closed", False):
            print(f"Local OS Agent (Phase {self.settings.phase}) running.")
            print(f"Global Kill Switch: {self.kill_switch_label} | Type 'help' for commands.\n")

        try:
            while not self._shutdown_event.is_set():
                try:
                    raw = input("agent> ").strip()
                except (EOFError, KeyboardInterrupt, RuntimeError):
                    break
                if raw.lower() in {"exit", "quit"}:
                    break
                out = self.handle_command(raw)
                if out and sys.stdout is not None and not getattr(sys.stdout, "closed", False):
                    print(out)
        finally:
            self.shutdown()
            if sys.stdout is not None and not getattr(sys.stdout, "closed", False):
                print("Daemon stopped cleanly.")


def main() -> None:
    AgentDaemon().run_cli()


if __name__ == "__main__":
    main()
