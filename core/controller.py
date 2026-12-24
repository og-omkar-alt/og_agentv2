from __future__ import annotations

from dataclasses import dataclass
import queue
import threading
from typing import Any, Callable

from core.daemon import AgentDaemon
from core.file_index import SearchHit
from core.models import ActionRequest, EffectType, ExecutionTier
from core.storage import AuditStore
from core.ui_state import UIState, UIStateStore


@dataclass(frozen=True)
class UISnapshot:
    phase: str
    kill_switch_label: str
    kill_switch_running: bool
    fts5_available: bool
    ui_state: UIState
    stay_awake_active: bool
    input_activity_active: bool
    input_activity_remaining_sec: int
    nudges_sent: int
    physical_events: int
    synthetic_events: int
    indexed_total: int
    sensitive_pointer_only: int
    deferred_count: int
    missing_deps: tuple[str, ...]
    is_indexing: bool
    search_results: tuple[SearchHit, ...]
    supervisor_running: bool
    supervisor_shadow: bool
    supervisor_uia_available: bool
    supervisor_prompts_seen: int
    supervisor_auto_clicked: int
    workflow_ids: tuple[str, ...]
    workflow_error_count: int
    workflow_running: bool
    llm_model: str
    llm_busy: bool
    youtube_hits: tuple[Any, ...]
    mail_hits: tuple[Any, ...]
    mail_configured: bool
    whatsapp_contacts_count: int
    browser_bridge_connected: bool
    busy: bool
    pending_tasks: int
    last_message: str
    recent_logs: list[dict[str, Any]]
    workflow_progress: tuple[str, ...] = ()


@dataclass(frozen=True)
class _Task:
    kind: str
    payload: dict[str, Any]
    done_cb: Callable[[UISnapshot], None] | None


class AgentController:
    """Pure-Python off-GUI worker controller wrapping AgentDaemon + UIStateStore.

    Concurrency invariants:
    - Fast control tasks run on `_worker`.
    - Slow `finder_index` runs on `_index_thread`.
    - Slow `workflow_run` runs on `_workflow_thread`.
    - `Master OFF` immediately signals stop on `local_finder`, `permission_supervisor`,
      and `workflows` before disabling `keep_awake`.
    """

    def __init__(
        self,
        daemon: AgentDaemon,
        ui_state_store: UIStateStore | None = None,
        on_snapshot: Callable[[UISnapshot], None] | None = None,
        log_limit: int = 8,
    ) -> None:
        self.daemon = daemon
        self.ui_state = ui_state_store or UIStateStore(daemon.settings.ui_state_file)
        self._on_snapshot = on_snapshot
        self._log_limit = max(1, int(log_limit))
        self._fts5_available = AuditStore.check_fts5_available()

        self._queue: queue.Queue[_Task | None] = queue.Queue()
        self._worker: threading.Thread | None = None
        self._index_thread: threading.Thread | None = None
        self._index_lock = threading.Lock()
        self._workflow_thread: threading.Thread | None = None
        self._workflow_lock = threading.Lock()
        self._llm_thread: threading.Thread | None = None
        self._llm_lock = threading.Lock()
        self._stop_event = threading.Event()
        self._state_lock = threading.Lock()
        self._busy = False
        self._pending_tasks = 0
        self._last_message = "Ready"
        self._cached_logs: list[dict[str, Any]] = []
        self._cached_index_stats: dict[str, int] = {
            "total": 0,
            "sensitive": 0,
            "ocr": 0,
            "deferred": 0,
        }
        self._cached_missing_deps: tuple[str, ...] = tuple(
            self.daemon.local_finder._missing_deps_provider()
        )
        self._cached_hits: tuple[SearchHit, ...] = ()
        self._cached_yt_hits: tuple[Any, ...] = ()
        self._cached_mail_hits: tuple[Any, ...] = ()
        self._workflow_progress: list[str] = []
        self._running = False
        if hasattr(self.daemon, "dynamic_workflow_runner"):
            self.daemon.dynamic_workflow_runner._on_step_update = self._on_workflow_step_update

    def _on_workflow_step_update(self, step_exec: Any) -> None:
        line = step_exec.format_line()
        with self._state_lock:
            if step_exec.index == 1 and step_exec.retries == 0:
                self._workflow_progress = [line]
            else:
                self._workflow_progress.append(line)
                if len(self._workflow_progress) > 20:
                    self._workflow_progress = self._workflow_progress[-20:]
            self._last_message = line
        self._emit_snapshot(self.get_snapshot(), None)

    def start(self) -> None:
        with self._state_lock:
            if self._running:
                return
            self._stop_event.clear()
            self._running = True
            self._worker = threading.Thread(
                target=self._run_worker, name="agent-policy-worker", daemon=True
            )
            self._worker.start()
        self.submit("refresh_logs")

    def stop(self, timeout_sec: float = 2.0) -> None:
        with self._state_lock:
            if not self._running:
                return
            self._running = False
            self._stop_event.set()
            worker = self._worker
        self.daemon.workflows.request_stop_nowait()
        self.daemon.permission_supervisor.request_stop_nowait()
        self.daemon.local_finder.request_stop()
        self._queue.put(None)
        if worker is not None and worker is not threading.current_thread():
            worker.join(timeout=timeout_sec)
        with self._index_lock:
            idx_thread = self._index_thread
        if idx_thread is not None and idx_thread is not threading.current_thread():
            idx_thread.join(timeout=1.5)
        with self._workflow_lock:
            wf_thread = self._workflow_thread
        if wf_thread is not None and wf_thread is not threading.current_thread():
            wf_thread.join(timeout=1.5)
        with self._llm_lock:
            llm_thread = self._llm_thread
        if llm_thread is not None and llm_thread is not threading.current_thread():
            llm_thread.join(timeout=1.0)

    def _set_message(self, msg: str) -> None:
        with self._state_lock:
            self._last_message = msg

    def _refresh_cached_db_state_on_worker(self) -> None:
        rows = self.daemon.audit.recent(limit=self._log_limit)
        idx_stats = self.daemon.file_index.stats()
        with self._state_lock:
            self._cached_logs = rows
            self._cached_index_stats = idx_stats

    def _enabled_finder_sources(self) -> list[str]:
        fs = self.ui_state.get().finder_sources
        sources: list[str] = []
        if fs.downloads:
            sources.append("downloads")
        if fs.local_files:
            sources.append("local_files")
        if fs.whatsapp:
            sources.append("whatsapp")
        return sources

    def get_snapshot(self) -> UISnapshot:
        ka = self.daemon.keep_awake.status()
        ps = self.daemon.permission_supervisor.status()
        wf = self.daemon.workflows.status()
        with self._index_lock:
            indexing = bool(
                self.daemon.local_finder._is_indexing
                or (self._index_thread is not None and self._index_thread.is_alive())
            )
        with self._workflow_lock:
            wf_running = bool(
                wf["is_running"]
                or (self._workflow_thread is not None and self._workflow_thread.is_alive())
            )
        with self._llm_lock:
            llm_busy = bool(self._llm_thread is not None and self._llm_thread.is_alive())
        with self._state_lock:
            busy = self._busy
            pending = self._pending_tasks
            last_msg = self._last_message
            logs = list(self._cached_logs)
            idx_stats = dict(self._cached_index_stats)
            missing_deps = self._cached_missing_deps
            hits = self._cached_hits
            cached_yt = self._cached_yt_hits
            cached_mail = self._cached_mail_hits
            wf_progress = tuple(self._workflow_progress)
        return UISnapshot(
            phase=self.daemon.settings.phase,
            kill_switch_label=self.daemon.kill_switch_label,
            kill_switch_running=self.daemon.kill_switch_running,
            fts5_available=self._fts5_available,
            ui_state=self.ui_state.get(),
            stay_awake_active=bool(ka["stay_awake_active"]),
            input_activity_active=bool(ka["input_activity_active"]),
            input_activity_remaining_sec=int(ka["input_activity_remaining_sec"]),
            nudges_sent=int(ka["nudges_sent"]),
            physical_events=int(ka["physical_events_seen"]),
            synthetic_events=int(ka["synthetic_events_seen"]),
            indexed_total=int(idx_stats.get("total", 0)),
            sensitive_pointer_only=int(idx_stats.get("sensitive", 0)),
            deferred_count=int(idx_stats.get("deferred", 0)),
            missing_deps=missing_deps,
            is_indexing=indexing,
            search_results=hits,
            supervisor_running=bool(ps["running"]),
            supervisor_shadow=bool(ps["shadow_mode"]),
            supervisor_uia_available=bool(ps["uia_available"]),
            supervisor_prompts_seen=int(ps["prompts_seen"]),
            supervisor_auto_clicked=int(ps["auto_clicked"]),
            workflow_ids=tuple(wf["workflow_ids"]),
            workflow_error_count=int(wf["error_count"]),
            workflow_running=wf_running,
            llm_model=self.daemon.llm_router.model,
            llm_busy=llm_busy,
            youtube_hits=cached_yt,
            mail_hits=cached_mail,
            mail_configured=self.daemon.mail_reader.is_configured,
            whatsapp_contacts_count=len(self.daemon.whatsapp.list_contacts()),
            browser_bridge_connected=self.daemon.browser_bridge.is_connected,
            busy=busy,
            pending_tasks=pending,
            last_message=last_msg,
            recent_logs=logs,
            workflow_progress=wf_progress,
        )

    def submit(
        self,
        kind: str,
        payload: dict[str, Any] | None = None,
        done_cb: Callable[[UISnapshot], None] | None = None,
    ) -> None:
        p = dict(payload or {})
        if kind == "set_master" and not bool(p.get("enabled", False)):
            self.daemon.workflows.request_stop_nowait()
            self.daemon.permission_supervisor.request_stop_nowait()
            self.daemon.local_finder.request_stop()
        with self._state_lock:
            self._pending_tasks += 1
        self._queue.put(_Task(kind=kind, payload=p, done_cb=done_cb))

    def _emit_snapshot(self, snap: UISnapshot, done_cb: Callable[[UISnapshot], None] | None) -> None:
        if done_cb is not None:
            try:
                done_cb(snap)
            except Exception:
                pass
        if self._on_snapshot is not None:
            try:
                self._on_snapshot(snap)
            except Exception:
                pass

    def _spawn_index_thread(
        self,
        sources: list[str],
        done_cb: Callable[[UISnapshot], None] | None,
    ) -> str:
        with self._index_lock:
            if self._index_thread is not None and self._index_thread.is_alive():
                return "Index already running in background."

            def _run_index() -> None:
                try:
                    s = self.daemon.local_finder.index_sources(sources)
                    self._set_message(
                        f"Indexed {s.indexed} files (scanned {s.scanned}, ocr {s.ocr_processed}, "
                        f"deferred {s.ocr_deferred}, missing {s.dep_missing}, "
                        f"secret_skipped {s.skipped_secret_file}, "
                        f"IDs pointer-only: {s.sensitive_pointer_only}) in {s.elapsed_ms}ms."
                    )
                except Exception as exc:
                    self._set_message(f"Index error: {exc}")
                finally:
                    try:
                        self._refresh_cached_db_state_on_worker()
                    except Exception:
                        pass
                    self._emit_snapshot(self.get_snapshot(), done_cb)

            t = threading.Thread(target=_run_index, name="local-finder-indexer", daemon=True)
            self._index_thread = t
            t.start()
            return f"Indexing {', '.join(sources)} in background..."

    def _spawn_workflow_thread(
        self,
        workflow_id: str,
        shadow_override: bool,
        done_cb: Callable[[UISnapshot], None] | None,
    ) -> str:
        with self._workflow_lock:
            if self._workflow_thread is not None and self._workflow_thread.is_alive():
                return "A workflow is already running."

            def _run_wf() -> None:
                try:
                    res = self.daemon.workflows.run_workflow(
                        workflow_id, shadow_override=shadow_override
                    )
                    self._set_message(res.summary)
                except Exception as exc:
                    self._set_message(f"Workflow error: {exc}")
                finally:
                    try:
                        self._refresh_cached_db_state_on_worker()
                    except Exception:
                        pass
                    self._emit_snapshot(self.get_snapshot(), done_cb)

            t = threading.Thread(
                target=_run_wf, name=f"workflow-{workflow_id}", daemon=True
            )
            self._workflow_thread = t
            t.start()
            return f"Running workflow '{workflow_id}'..."

    def _spawn_llm_thread(
        self,
        prompt: str,
        done_cb: Callable[[UISnapshot], None] | None,
    ) -> str:
        with self._llm_lock:
            if self._llm_thread is not None and self._llm_thread.is_alive():
                return "Local 4B router is already processing a request."

            def _run_llm() -> None:
                try:
                    res = self.daemon.llm_router.ask(prompt)
                    with self._state_lock:
                        if res.search_hits:
                            self._cached_hits = res.search_hits
                        elif res.youtube_hits or res.mail_hits:
                            self._cached_hits = ()
                        if res.youtube_hits:
                            self._cached_yt_hits = res.youtube_hits
                        if res.mail_hits:
                            self._cached_mail_hits = res.mail_hits
                    tag = f"{self.daemon.llm_router.model} · {res.latency_ms}ms"
                    self._set_message(f"[{tag}] {res.message}")
                except Exception as exc:
                    self._set_message(f"Local 4B error: {exc}")
                finally:
                    try:
                        self._refresh_cached_db_state_on_worker()
                    except Exception:
                        pass
                    self._emit_snapshot(self.get_snapshot(), done_cb)

            t = threading.Thread(target=_run_llm, name="local-llm-router", daemon=True)
            self._llm_thread = t
            t.start()
            return f"Asking {self.daemon.llm_router.model}..."

    def _run_worker(self) -> None:
        while True:
            task = self._queue.get()
            if task is None:
                break
            if self._stop_event.is_set():
                with self._state_lock:
                    self._pending_tasks = max(0, self._pending_tasks - 1)
                break

            with self._state_lock:
                self._busy = True
            defer_done_cb = False
            try:
                msg, defer_done_cb = self._execute_task(task.kind, task.payload, task.done_cb)
                if msg is not None:
                    self._set_message(msg)
                self._refresh_cached_db_state_on_worker()
            except Exception as exc:
                self._set_message(f"Error: {exc}")
            finally:
                with self._state_lock:
                    self._busy = False
                    self._pending_tasks = max(0, self._pending_tasks - 1)

            snap = self.get_snapshot()
            self._emit_snapshot(snap, None if defer_done_cb else task.done_cb)

    def _execute_task(
        self,
        kind: str,
        payload: dict[str, Any],
        done_cb: Callable[[UISnapshot], None] | None = None,
    ) -> tuple[str | None, bool]:
        if kind == "refresh_logs":
            return None, False

        if kind == "set_master":
            enabled = bool(payload.get("enabled", False))
            self.ui_state.set_master_enabled(enabled)
            if not enabled:
                self.daemon.workflows.request_stop_nowait()
                self.daemon.permission_supervisor.stop()
                self.daemon.local_finder.request_stop()
                st = self.daemon.keep_awake.status()
                if st["input_activity_active"]:
                    self._execute_task("set_input_activity", {"enabled": False})
                if st["stay_awake_active"]:
                    self._execute_task("set_stay_awake", {"enabled": False})
                return "All automations paused (kill switch remains armed).", False
            return "Master toggle ON.", False

        if kind == "set_stay_awake":
            enabled = bool(payload.get("enabled", False))
            if enabled:
                if not self.ui_state.get().master_enabled:
                    return "Blocked: turn Master toggle ON first.", False
                req = ActionRequest(
                    skill="keep_awake",
                    action="stay_awake",
                    tier=ExecutionTier.TIER_0_OS_API,
                    effect=EffectType.OS_STATE,
                    target_summary="Enable SetThreadExecutionState via tray",
                )
                pol = self.daemon.policy.evaluate(req)
                if not pol.allowed:
                    return f"[{pol.decision.value}] {pol.reason}", False
                return self.daemon.keep_awake.enable_stay_awake().message, False

            req = ActionRequest(
                skill="keep_awake",
                action="stay_awake_off",
                tier=ExecutionTier.TIER_0_OS_API,
                effect=EffectType.OS_STATE,
                target_summary="Disable SetThreadExecutionState via tray",
            )
            pol = self.daemon.policy.evaluate(req)
            if not pol.allowed:
                return f"[{pol.decision.value}] {pol.reason}", False
            return self.daemon.keep_awake.disable_stay_awake().message, False

        if kind == "set_input_activity":
            enabled = bool(payload.get("enabled", False))
            if enabled:
                if not self.ui_state.get().master_enabled:
                    return "Blocked: turn Master toggle ON first.", False
                mins = int(
                    payload.get(
                        "duration_min",
                        self.ui_state.get().input_activity_duration_min,
                    )
                )
                mins = max(1, min(mins, self.daemon.settings.input_activity_max_duration_min))
                req = ActionRequest(
                    skill="keep_awake",
                    action="input_activity",
                    tier=ExecutionTier.TIER_0_OS_API,
                    effect=EffectType.UI_INPUT,
                    target_summary=f"Enable opt-in Input-Activity mode for {mins} min",
                )
                pol = self.daemon.policy.evaluate(req)
                if not pol.allowed:
                    return f"[{pol.decision.value}] {pol.reason}", False
                return self.daemon.keep_awake.enable_input_activity(duration_min=mins).message, False

            req = ActionRequest(
                skill="keep_awake",
                action="input_activity_off",
                tier=ExecutionTier.TIER_0_OS_API,
                effect=EffectType.OS_STATE,
                target_summary="Disable Input-Activity mode via tray",
            )
            pol = self.daemon.policy.evaluate(req)
            if not pol.allowed:
                return f"[{pol.decision.value}] {pol.reason}", False
            return self.daemon.keep_awake.disable_input_activity().message, False

        if kind == "set_duration":
            mins = int(payload.get("duration_min", 60))
            st = self.ui_state.set_input_activity_duration(mins)
            return f"Default Input-Activity duration set to {st.input_activity_duration_min} min.", False

        if kind == "set_finder_source":
            source = str(payload["source"])
            enabled = bool(payload.get("enabled", False))
            self.ui_state.set_finder_source(source, enabled)
            state_txt = "ON" if enabled else "OFF"
            return f"Finder.{source} = {state_txt}.", False

        if kind == "finder_index":
            if not self.ui_state.get().master_enabled:
                return "Blocked: turn Master toggle ON first.", False
            sources = self._enabled_finder_sources()
            if not sources:
                return "Enable at least one Local Finder source first.", False
            req = ActionRequest(
                skill="local_finder",
                action="index",
                tier=ExecutionTier.TIER_0_OS_API,
                effect=EffectType.READ_ONLY_LOCAL,
                target_summary=f"Index sources: {', '.join(sources)}",
            )
            pol = self.daemon.policy.evaluate(req)
            if not pol.allowed:
                return f"[{pol.decision.value}] {pol.reason}", False
            msg = self._spawn_index_thread(sources, done_cb)
            return msg, msg.startswith("Indexing ")

        if kind == "finder_search":
            query = str(payload.get("query", "")).strip()
            ext_f = payload.get("ext")
            date_f = payload.get("date_filter")
            if not query and not ext_f and not date_f:
                with self._state_lock:
                    self._cached_hits = ()
                    self._cached_yt_hits = ()
                    self._cached_mail_hits = ()
                return "Search cleared.", False
            sources = self._enabled_finder_sources()
            req = ActionRequest(
                skill="local_finder",
                action="search",
                tier=ExecutionTier.TIER_0_OS_API,
                effect=EffectType.READ_ONLY_LOCAL,
                target_summary=f"Offline search: q='{query}' ext={ext_f} date={date_f}",
            )
            pol = self.daemon.policy.evaluate(req)
            if not pol.allowed:
                return f"[{pol.decision.value}] {pol.reason}", False
            if sources and int(self.daemon.local_finder.status().get("indexed_total", 0)) == 0:
                self.daemon.local_finder.index_sources(sources)
            hits = self.daemon.local_finder.search(
                query=query,
                enabled_sources=sources,
                limit=8,
                ext=ext_f,
                date_filter=date_f,
            )
            fallback_note = ""
            if not hits and date_f:
                hits = self.daemon.local_finder.search(
                    query=query,
                    enabled_sources=sources,
                    limit=8,
                    ext=ext_f,
                    date_filter=None,
                )
                if hits:
                    fallback_note = f" (none for '{date_f}'; showing {len(hits)} from Any time)"
            with self._state_lock:
                self._cached_hits = tuple(hits)
                self._cached_yt_hits = ()
                self._cached_mail_hits = ()
            return f"Found {len(hits)} match(es).{fallback_note}", False

        if kind == "llm_ask":
            if not self.ui_state.get().master_enabled:
                return "Blocked: turn Master toggle ON first.", False
            prompt = str(payload.get("prompt", "")).strip()
            if not prompt:
                return "Type a natural-language request first.", False
            msg = self._spawn_llm_thread(prompt, done_cb)
            return msg, msg.startswith("Asking ")

        if kind == "open_youtube":
            url = str(payload.get("url", "")).strip()
            req = ActionRequest(
                skill="youtube",
                action="open",
                tier=ExecutionTier.TIER_0_OS_API,
                effect=EffectType.READ_ONLY_WEB,
                target_summary=f"Open YouTube video: {url}",
                metadata={"web_host": "www.youtube.com"},
            )
            pol = self.daemon.policy.evaluate(req)
            if not pol.allowed:
                return f"[{pol.decision.value}] {pol.reason}", False
            _ok, msg = self.daemon.youtube.open_video(url)
            return msg, False

        if kind == "open_gmail":
            url = str(payload.get("url", "")).strip()
            return self.daemon.browser_bridge.open_gmail_url(url).message, False

        if kind == "finder_reveal":
            file_path = str(payload.get("path", ""))
            req = ActionRequest(
                skill="local_finder",
                action="reveal",
                tier=ExecutionTier.TIER_0_OS_API,
                effect=EffectType.READ_ONLY_LOCAL,
                target_summary=f"Reveal file in Explorer: {file_path}",
            )
            pol = self.daemon.policy.evaluate(req)
            if not pol.allowed:
                return f"[{pol.decision.value}] {pol.reason}", False
            return self.daemon.local_finder.reveal_in_explorer(file_path).message, False

        if kind == "set_supervisor":
            enabled = bool(payload.get("enabled", False))
            if enabled:
                if not self.ui_state.get().master_enabled:
                    return "Blocked: turn Master toggle ON first.", False
                req = ActionRequest(
                    skill="permission_supervisor",
                    action="start",
                    tier=ExecutionTier.TIER_0_OS_API,
                    effect=EffectType.OS_STATE,
                    target_summary="Start IDE Permission Supervisor via tray",
                )
                pol = self.daemon.policy.evaluate(req)
                if not pol.allowed:
                    return f"[{pol.decision.value}] {pol.reason}", False
                self.ui_state.set_other_work("ide_permission_supervisor", True)
                return self.daemon.permission_supervisor.start().message, False
            req = ActionRequest(
                skill="permission_supervisor",
                action="stop",
                tier=ExecutionTier.TIER_0_OS_API,
                effect=EffectType.OS_STATE,
                target_summary="Stop IDE Permission Supervisor via tray",
            )
            pol = self.daemon.policy.evaluate(req)
            if not pol.allowed:
                return f"[{pol.decision.value}] {pol.reason}", False
            self.ui_state.set_other_work("ide_permission_supervisor", False)
            self.daemon.permission_supervisor.stop()
            return "IDE Permission Supervisor stopped.", False

        if kind == "supervisor_set_shadow":
            shadow = bool(payload.get("shadow", True))
            if not shadow:
                req = ActionRequest(
                    skill="permission_supervisor",
                    action="disable_shadow",
                    tier=ExecutionTier.TIER_0_OS_API,
                    effect=EffectType.UI_INPUT,
                    target_summary="Switch IDE Permission Supervisor from SHADOW to LIVE clicking",
                )
                pol = self.daemon.policy.evaluate(req)
                if not pol.allowed:
                    return f"[{pol.decision.value}] {pol.reason}", False
            return self.daemon.permission_supervisor.set_shadow_mode(shadow).message, False

        if kind == "workflow_reload":
            specs, errs = self.daemon.workflows.reload()
            return f"Loaded {len(specs)} workflow(s) ({len(errs)} error(s)).", False

        if kind == "workflow_run":
            if not self.ui_state.get().master_enabled:
                return "Blocked: turn Master toggle ON first.", False
            if not self.ui_state.get().other_work.custom_workflows:
                return "Blocked: enable Custom YAML Workflows toggle first.", False
            wf_id = str(payload.get("workflow_id", "")).strip()
            shadow = bool(payload.get("shadow", False))
            if not wf_id:
                return "Select a workflow first.", False
            msg = self._spawn_workflow_thread(wf_id, shadow, done_cb)
            return msg, msg.startswith("Running workflow ")

        if kind == "set_other_work":
            key = str(payload["key"])
            enabled = bool(payload.get("enabled", False))
            if key == "ide_permission_supervisor":
                return self._execute_task("set_supervisor", {"enabled": enabled}, done_cb)
            self.ui_state.set_other_work(key, enabled)
            state_txt = "ON" if enabled else "OFF"
            return f"Custom YAML Workflows = {state_txt}.", False

        if kind == "test_ask":
            req = ActionRequest(
                skill="demo",
                action="dialog_approve",
                tier=ExecutionTier.TIER_1_UIA_DOM,
                effect=EffectType.UI_INPUT,
                target_summary="Simulated ASK dialog from tray panel",
            )
            pol = self.daemon.policy.evaluate(req)
            return f"[{pol.decision.value}] {pol.reason}", False

        return f"Unknown task: {kind}", False
