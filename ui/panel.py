from __future__ import annotations

from pathlib import Path
from typing import Callable

from PySide6.QtCore import QEvent, QPoint, QRect, Qt, QTimer, QUrl, Signal
from PySide6.QtGui import QDesktopServices, QGuiApplication
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QPlainTextEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from core.controller import AgentController, UISnapshot
from core.paths import resolve_project_path
from core.ui_state import VALID_DURATIONS_MIN
from ui.theme import ACCENT_ACTIVE, ACCENT_IDLE, ACCENT_WARN, DARK_QSS


def _make_card() -> tuple[QFrame, QVBoxLayout]:
    frame = QFrame()
    frame.setProperty("class", "Card")
    layout = QVBoxLayout(frame)
    layout.setContentsMargins(10, 9, 10, 9)
    layout.setSpacing(6)
    return frame, layout


def _format_mmss(seconds: int) -> str:
    mins, secs = divmod(max(0, int(seconds)), 60)
    return f"{mins:02d}:{secs:02d}"


class AgentTrayPanel(QWidget):
    """Frameless dark-mode tray popover (Phase 2: Live Local Finder + Screen-Active Controls)."""

    _snapshot_ready = Signal(object)
    snapshot_applied = Signal(object)

    def __init__(
        self,
        controller: AgentController,
        on_quit: Callable[[], None],
        on_emergency_stop: Callable[[], None],
        extension_dir: str | Path = "extensions/yt_ad_skipper",
        confirm_bridge=None,
    ) -> None:
        super().__init__()
        self._controller = controller
        self._on_quit = on_quit
        self._on_emergency_stop = on_emergency_stop
        self._extension_dir = resolve_project_path(extension_dir)
        self._confirm_bridge = confirm_bridge
        self._syncing = False

        self.setObjectName("PanelRoot")
        self.setWindowFlags(
            Qt.WindowType.Tool
            | Qt.WindowType.FramelessWindowHint
            | Qt.WindowType.WindowStaysOnTopHint
        )
        self.setFixedWidth(392)
        self.setStyleSheet(DARK_QSS)

        self._snapshot_ready.connect(self.apply_snapshot, Qt.ConnectionType.QueuedConnection)
        self._build_ui()

        self._poll_timer = QTimer(self)
        self._poll_timer.setInterval(1000)
        self._poll_timer.timeout.connect(self._poll_refresh)

        self.apply_snapshot(self._controller.get_snapshot())

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(12, 10, 12, 10)
        root.setSpacing(8)

        header = QHBoxLayout()
        header.setSpacing(6)

        self._status_dot = QLabel("●")
        self._status_dot.setStyleSheet(f"color: {ACCENT_IDLE}; font-size: 11px;")
        header.addWidget(self._status_dot)

        title = QLabel("LOCAL OS AGENT")
        title.setStyleSheet("font-weight: 700; font-size: 12px; letter-spacing: 0.7px;")
        header.addWidget(title)

        phase_badge = QLabel("PHASE 5")
        phase_badge.setProperty("class", "Badge")
        header.addWidget(phase_badge)

        header.addStretch()

        self._hk_badge = QLabel(self._controller.daemon.kill_switch_label)
        self._hk_badge.setProperty("class", "Badge")
        header.addWidget(self._hk_badge)

        close_btn = QPushButton("×")
        close_btn.setObjectName("CloseBtn")
        close_btn.clicked.connect(self.hide)
        header.addWidget(close_btn)
        root.addLayout(header)

        # ---- Master Toggle ----
        master_card, m_lay = _make_card()
        m_row = QHBoxLayout()
        m_txt = QVBoxLayout()
        m_txt.setSpacing(1)
        m_title = QLabel("All Automations")
        m_title.setStyleSheet("font-weight: 600; font-size: 12px;")
        m_sub = QLabel("OFF pauses Stay Awake & Input-Activity (kill switch stays armed)")
        m_sub.setProperty("class", "Muted")
        m_sub.setStyleSheet("font-size: 10px;")
        m_sub.setWordWrap(True)
        m_txt.addWidget(m_title)
        m_txt.addWidget(m_sub)
        m_row.addLayout(m_txt, 1)

        self._master_btn = QPushButton("ON")
        self._master_btn.setObjectName("ToggleBtn")
        self._master_btn.setCheckable(True)
        self._master_btn.toggled.connect(self._on_master_toggled)
        m_row.addWidget(self._master_btn)
        m_lay.addLayout(m_row)
        root.addWidget(master_card)

        # ---- Screen & Recording Card ----
        sa_card, sa_lay = _make_card()
        sa_hdr = QHBoxLayout()
        sa_lbl = QLabel("SCREEN & RECORDING")
        sa_lbl.setProperty("class", "SectionTitle")
        sa_hdr.addWidget(sa_lbl)
        sa_hdr.addStretch()
        sa_live = QLabel("LIVE")
        sa_live.setProperty("class", "Badge")
        sa_hdr.addWidget(sa_live)
        sa_lay.addLayout(sa_hdr)

        awake_row = QHBoxLayout()
        awake_txt = QVBoxLayout()
        awake_txt.setSpacing(1)
        awake_txt.addWidget(QLabel("Stay Awake (OS)"))
        awake_sub = QLabel("SetThreadExecutionState · zero synthetic input")
        awake_sub.setProperty("class", "Muted")
        awake_sub.setStyleSheet("font-size: 10px;")
        awake_sub.setWordWrap(True)
        awake_txt.addWidget(awake_sub)
        awake_row.addLayout(awake_txt, 1)

        self._awake_btn = QPushButton("OFF")
        self._awake_btn.setObjectName("ToggleBtn")
        self._awake_btn.setCheckable(True)
        self._awake_btn.toggled.connect(self._on_stay_awake_toggled)
        awake_row.addWidget(self._awake_btn)
        sa_lay.addLayout(awake_row)

        ia_row = QHBoxLayout()
        ia_txt = QVBoxLayout()
        ia_txt.setSpacing(1)
        ia_title_row = QHBoxLayout()
        ia_title_row.addWidget(QLabel("Input-Activity Mode"))
        ia_warn = QLabel("ASK")
        ia_warn.setProperty("class", "BadgeWarn")
        ia_title_row.addWidget(ia_warn)
        ia_title_row.addStretch()
        ia_txt.addLayout(ia_title_row)

        ia_sub = QLabel("Isolated hook process · pauses on physical input")
        ia_sub.setProperty("class", "Muted")
        ia_sub.setStyleSheet("font-size: 10px;")
        ia_sub.setWordWrap(True)
        ia_txt.addWidget(ia_sub)
        ia_row.addLayout(ia_txt, 1)

        self._duration_combo = QComboBox()
        for mins in VALID_DURATIONS_MIN:
            self._duration_combo.addItem(f"{mins}m", mins)
        self._duration_combo.currentIndexChanged.connect(self._on_duration_changed)
        ia_row.addWidget(self._duration_combo)

        self._input_btn = QPushButton("OFF")
        self._input_btn.setObjectName("InputToggleBtn")
        self._input_btn.setCheckable(True)
        self._input_btn.toggled.connect(self._on_input_activity_toggled)
        ia_row.addWidget(self._input_btn)
        sa_lay.addLayout(ia_row)

        self._metrics_lbl = QLabel("Rem: 00:00  |  Nudges: 0  |  Phys: 0  |  Synth: 0")
        self._metrics_lbl.setProperty("class", "Mono")
        sa_lay.addWidget(self._metrics_lbl)
        root.addWidget(sa_card)

        # ---- Ask Local 4B Ollama Router (Phase 4A) ----
        llm_card, l_lay = _make_card()
        l_hdr = QHBoxLayout()
        l_title = QLabel("ASK LOCAL 4B (OLLAMA)")
        l_title.setProperty("class", "SectionTitle")
        l_hdr.addWidget(l_title)
        l_hdr.addStretch()
        self._llm_badge = QLabel("qwen3:4b · 70s")
        self._llm_badge.setProperty("class", "Badge")
        l_hdr.addWidget(self._llm_badge)
        l_lay.addLayout(l_hdr)

        ask_row = QHBoxLayout()
        ask_row.setSpacing(5)
        self._ask_input = QLineEdit()
        self._ask_input.setObjectName("AskInput")
        self._ask_input.setPlaceholderText("e.g. find striver linked list on yt & send to nimish")
        self._ask_input.returnPressed.connect(self._on_llm_ask)
        ask_row.addWidget(self._ask_input, 1)
        self._ask_btn = QPushButton("Ask")
        self._ask_btn.setStyleSheet("padding: 4px 10px; font-size: 11px;")
        self._ask_btn.clicked.connect(self._on_llm_ask)
        ask_row.addWidget(self._ask_btn)
        l_lay.addLayout(ask_row)

        conn_row = QHBoxLayout()
        conn_row.setSpacing(6)
        self._conn_lbl = QLabel("YT · Mail(RO) · WhatsApp(ASK)")
        self._conn_lbl.setProperty("class", "Muted")
        conn_row.addWidget(self._conn_lbl, 1)
        contacts_btn = QPushButton("Contacts")
        contacts_btn.setStyleSheet("padding: 2px 7px; font-size: 10px;")
        contacts_btn.clicked.connect(self._open_contacts_file)
        conn_row.addWidget(contacts_btn)
        l_lay.addLayout(conn_row)
        root.addWidget(llm_card)

        # ---- Local Finder Card (LIVE Phase 2 + 4A Excel/Date Filters) ----
        f_card, f_lay = _make_card()
        f_hdr = QHBoxLayout()
        f_lbl = QLabel("LOCAL FINDER (OFFLINE FTS5 + OCR)")
        f_lbl.setProperty("class", "SectionTitle")
        f_hdr.addWidget(f_lbl)
        f_hdr.addStretch()
        self._index_badge = QLabel("0 FILES")
        self._index_badge.setProperty("class", "Badge")
        f_hdr.addWidget(self._index_badge)
        f_lay.addLayout(f_hdr)

        f_row = QHBoxLayout()
        self._chk_whatsapp = QCheckBox("WhatsApp")
        self._chk_downloads = QCheckBox("Downloads")
        self._chk_local_files = QCheckBox("Local Files")
        self._chk_whatsapp.toggled.connect(
            lambda v: self._submit_if_interactive("set_finder_source", {"source": "whatsapp", "enabled": v})
        )
        self._chk_downloads.toggled.connect(
            lambda v: self._submit_if_interactive("set_finder_source", {"source": "downloads", "enabled": v})
        )
        self._chk_local_files.toggled.connect(
            lambda v: self._submit_if_interactive("set_finder_source", {"source": "local_files", "enabled": v})
        )
        f_row.addWidget(self._chk_whatsapp)
        f_row.addWidget(self._chk_downloads)
        f_row.addWidget(self._chk_local_files)
        f_lay.addLayout(f_row)

        search_row = QHBoxLayout()
        search_row.setSpacing(5)
        self._search_input = QLineEdit()
        self._search_input.setObjectName("SearchInput")
        self._search_input.setPlaceholderText("Find Aadhaar, ticket, PDF, screenshot...")
        self._search_input.returnPressed.connect(self._on_search_submitted)
        search_row.addWidget(self._search_input, 1)

        search_btn = QPushButton("Find")
        search_btn.setStyleSheet("padding: 4px 8px; font-size: 10px;")
        search_btn.clicked.connect(self._on_search_submitted)
        search_row.addWidget(search_btn)

        self._index_btn = QPushButton("Index")
        self._index_btn.setStyleSheet("padding: 4px 8px; font-size: 10px;")
        self._index_btn.clicked.connect(lambda: self._submit_if_interactive("finder_index", {}))
        search_row.addWidget(self._index_btn)
        f_lay.addLayout(search_row)

        filt_row = QHBoxLayout()
        filt_row.setSpacing(5)
        self._ext_combo = QComboBox()
        for lbl, val in (
            ("All types", None),
            (".xlsx (Excel)", ".xlsx"),
            (".pdf", ".pdf"),
            (".docx", ".docx"),
            ("Images", "images"),
        ):
            self._ext_combo.addItem(lbl, val)
        self._ext_combo.currentIndexChanged.connect(lambda _i: self._on_search_submitted())
        filt_row.addWidget(self._ext_combo, 1)

        self._date_combo = QComboBox()
        for lbl, val in (
            ("Any time", None),
            ("Today", "today"),
            ("Yesterday", "yesterday"),
            ("Last 7 days", "last_7_days"),
            ("Last 30 days", "last_30_days"),
        ):
            self._date_combo.addItem(lbl, val)
        self._date_combo.currentIndexChanged.connect(lambda _i: self._on_search_submitted())
        filt_row.addWidget(self._date_combo, 1)
        f_lay.addLayout(filt_row)

        self._results_list = QListWidget()
        self._results_list.setObjectName("SearchResults")
        self._results_list.setFixedHeight(132)
        self._results_list.setVisible(False)
        self._results_list.itemClicked.connect(self._on_result_clicked)
        self._results_list.itemDoubleClicked.connect(self._on_result_double_clicked)
        f_lay.addWidget(self._results_list)
        self._deps_lbl = QLabel("")
        self._deps_lbl.setProperty("class", "Muted")
        self._deps_lbl.setStyleSheet("font-size: 9px; color: #C9933B;")
        self._deps_lbl.setWordWrap(True)
        self._deps_lbl.setVisible(False)
        f_lay.addWidget(self._deps_lbl)
        root.addWidget(f_card)

        # ---- Other Work Card ----
        o_card, o_lay = _make_card()
        o_hdr = QHBoxLayout()
        o_lbl = QLabel("OTHER WORK")
        o_lbl.setProperty("class", "SectionTitle")
        o_hdr.addWidget(o_lbl)
        o_hdr.addStretch()
        o_lay.addLayout(o_hdr)

        yt_row = QHBoxLayout()
        yt_lbl = QLabel("YouTube Ad Skipper")
        yt_lbl.setStyleSheet("font-size: 11px;")
        yt_row.addWidget(yt_lbl)
        yt_row.addStretch()
        yt_badge = QLabel("BROWSER EXT")
        yt_badge.setProperty("class", "Badge")
        yt_row.addWidget(yt_badge)
        open_ext_btn = QPushButton("Open")
        open_ext_btn.setStyleSheet("padding: 2px 7px; font-size: 10px;")
        open_ext_btn.clicked.connect(self._open_extension_folder)
        yt_row.addWidget(open_ext_btn)
        o_lay.addLayout(yt_row)

        ide_row = QHBoxLayout()
        self._chk_ide = QCheckBox("IDE Permission Supervisor")
        self._chk_ide.toggled.connect(
            lambda v: self._submit_if_interactive("set_supervisor", {"enabled": v})
        )
        ide_row.addWidget(self._chk_ide)
        ide_row.addStretch()
        self._sup_mode_btn = QPushButton("SHADOW")
        self._sup_mode_btn.setStyleSheet("padding: 2px 7px; font-size: 10px;")
        self._sup_mode_btn.clicked.connect(self._on_toggle_supervisor_mode)
        ide_row.addWidget(self._sup_mode_btn)
        o_lay.addLayout(ide_row)

        self._sup_meta_lbl = QLabel("Supervisor: idle · Seen: 0 · Auto: 0")
        self._sup_meta_lbl.setProperty("class", "Mono")
        o_lay.addWidget(self._sup_meta_lbl)

        wf_row = QHBoxLayout()
        self._chk_wf = QCheckBox("YAML Workflows")
        self._chk_wf.toggled.connect(
            lambda v: self._submit_if_interactive("set_other_work", {"key": "custom_workflows", "enabled": v})
        )
        wf_row.addWidget(self._chk_wf)
        wf_row.addStretch()
        open_wf_btn = QPushButton("Dir")
        open_wf_btn.setStyleSheet("padding: 2px 6px; font-size: 10px;")
        open_wf_btn.clicked.connect(self._open_workflows_folder)
        wf_row.addWidget(open_wf_btn)
        reload_wf_btn = QPushButton("↻")
        reload_wf_btn.setStyleSheet("padding: 2px 6px; font-size: 10px;")
        reload_wf_btn.clicked.connect(lambda: self._submit_if_interactive("workflow_reload", {}))
        wf_row.addWidget(reload_wf_btn)
        o_lay.addLayout(wf_row)

        wf_run_row = QHBoxLayout()
        wf_run_row.setSpacing(5)
        self._wf_combo = QComboBox()
        wf_run_row.addWidget(self._wf_combo, 1)
        self._wf_run_btn = QPushButton("Run")
        self._wf_run_btn.setStyleSheet("padding: 3px 8px; font-size: 10px;")
        self._wf_run_btn.clicked.connect(self._on_run_workflow)
        wf_run_row.addWidget(self._wf_run_btn)
        o_lay.addLayout(wf_run_row)
        root.addWidget(o_card)

        self._log_view = QPlainTextEdit()
        self._log_view.setObjectName("LogView")
        self._log_view.setReadOnly(True)
        self._log_view.setFixedHeight(100)
        self._log_view.setVisible(False)
        root.addWidget(self._log_view)

        self._wf_progress_view = QPlainTextEdit()
        self._wf_progress_view.setObjectName("WorkflowProgressView")
        self._wf_progress_view.setReadOnly(True)
        self._wf_progress_view.setFixedHeight(84)
        self._wf_progress_view.setVisible(False)
        root.addWidget(self._wf_progress_view)

        self._status_line = QLabel("Ready")
        self._status_line.setProperty("class", "Mono")
        self._status_line.setWordWrap(True)
        root.addWidget(self._status_line)

        footer = QHBoxLayout()
        footer.setSpacing(6)

        self._logs_btn = QPushButton("Logs")
        self._logs_btn.setCheckable(True)
        self._logs_btn.toggled.connect(self._toggle_logs)
        footer.addWidget(self._logs_btn)

        test_ask_btn = QPushButton("Test Ask")
        test_ask_btn.clicked.connect(lambda: self._submit_if_interactive("test_ask", {}))
        footer.addWidget(test_ask_btn)

        footer.addStretch()

        stop_btn = QPushButton("Stop Now")
        stop_btn.setObjectName("DangerBtn")
        stop_btn.clicked.connect(self._on_emergency_stop)
        footer.addWidget(stop_btn)

        quit_btn = QPushButton("Quit")
        quit_btn.clicked.connect(self._on_quit)
        footer.addWidget(quit_btn)

        root.addLayout(footer)

    def notify_snapshot(self, snap: UISnapshot) -> None:
        self._snapshot_ready.emit(snap)

    def _submit_if_interactive(self, kind: str, payload: dict) -> None:
        if self._syncing:
            return
        self._controller.submit(kind, payload)

    def _on_master_toggled(self, checked: bool) -> None:
        self._master_btn.setText("ON" if checked else "OFF")
        self._submit_if_interactive("set_master", {"enabled": checked})

    def _on_stay_awake_toggled(self, checked: bool) -> None:
        self._awake_btn.setText("ON" if checked else "OFF")
        self._submit_if_interactive("set_stay_awake", {"enabled": checked})

    def _on_input_activity_toggled(self, checked: bool) -> None:
        self._input_btn.setText("ON" if checked else "OFF")
        mins = int(self._duration_combo.currentData() or 60)
        self._submit_if_interactive(
            "set_input_activity", {"enabled": checked, "duration_min": mins}
        )

    def _on_duration_changed(self, _index: int) -> None:
        mins = int(self._duration_combo.currentData() or 60)
        self._submit_if_interactive("set_duration", {"duration_min": mins})

    def _on_search_submitted(self) -> None:
        self._submit_if_interactive(
            "finder_search",
            {
                "query": self._search_input.text().strip(),
                "ext": self._ext_combo.currentData(),
                "date_filter": self._date_combo.currentData(),
            },
        )

    def _on_llm_ask(self) -> None:
        prompt = self._ask_input.text().strip()
        if prompt:
            self._submit_if_interactive("llm_ask", {"prompt": prompt})

    def _on_result_clicked(self, item: QListWidgetItem) -> None:
        data = item.data(Qt.ItemDataRole.UserRole)
        if not data:
            return
        val = str(data)
        if val.startswith("https://mail.google.com/mail/u/"):
            self._submit_if_interactive("open_gmail", {"url": val})

    def _on_result_double_clicked(self, item: QListWidgetItem) -> None:
        data = item.data(Qt.ItemDataRole.UserRole)
        if not data:
            return
        val = str(data)
        if val.startswith("https://www.youtube.com/watch?v="):
            self._submit_if_interactive("open_youtube", {"url": val})
        elif val.startswith("https://mail.google.com/mail/u/"):
            self._submit_if_interactive("open_gmail", {"url": val})
        elif not val.startswith("mail:"):
            self._submit_if_interactive("finder_reveal", {"path": val})

    def _open_contacts_file(self) -> None:
        cpath = self._controller.daemon.whatsapp.contacts_path
        cpath.parent.mkdir(parents=True, exist_ok=True)
        QDesktopServices.openUrl(QUrl.fromLocalFile(str(cpath)))

    def _toggle_logs(self, checked: bool) -> None:
        self._log_view.setVisible(checked)
        self.adjustSize()
        if checked:
            self._controller.submit("refresh_logs")

    def _open_extension_folder(self) -> None:
        if self._extension_dir.exists():
            QDesktopServices.openUrl(QUrl.fromLocalFile(str(self._extension_dir)))

    def _open_workflows_folder(self) -> None:
        wf_dir = self._controller.daemon.workflows.workflows_dir
        wf_dir.mkdir(parents=True, exist_ok=True)
        QDesktopServices.openUrl(QUrl.fromLocalFile(str(wf_dir)))

    def _on_toggle_supervisor_mode(self) -> None:
        currently_shadow = self._controller.daemon.permission_supervisor.shadow_mode
        self._submit_if_interactive("supervisor_set_shadow", {"shadow": not currently_shadow})

    def _on_run_workflow(self) -> None:
        wf_id = str(self._wf_combo.currentText() or "").strip()
        if wf_id:
            self._submit_if_interactive("workflow_run", {"workflow_id": wf_id})

    def _poll_refresh(self) -> None:
        snap = self._controller.get_snapshot()
        if snap.pending_tasks > 0 or snap.busy:
            return
        self.apply_snapshot(snap)

    def apply_snapshot(self, snap: UISnapshot) -> None:
        self._syncing = True
        try:
            st = snap.ui_state
            self._master_btn.setChecked(st.master_enabled)
            self._master_btn.setText("ON" if st.master_enabled else "OFF")

            self._awake_btn.setChecked(snap.stay_awake_active)
            self._awake_btn.setText("ON" if snap.stay_awake_active else "OFF")
            self._awake_btn.setEnabled(st.master_enabled and not snap.busy)

            self._input_btn.setChecked(snap.input_activity_active)
            self._input_btn.setText("ON" if snap.input_activity_active else "OFF")
            self._input_btn.setEnabled(st.master_enabled and not snap.busy)

            idx = self._duration_combo.findData(st.input_activity_duration_min)
            if idx >= 0:
                self._duration_combo.setCurrentIndex(idx)
            self._duration_combo.setEnabled(not snap.input_activity_active)

            self._chk_whatsapp.setChecked(st.finder_sources.whatsapp)
            self._chk_downloads.setChecked(st.finder_sources.downloads)
            self._chk_local_files.setChecked(st.finder_sources.local_files)

            self._chk_ide.setChecked(snap.supervisor_running)
            self._chk_ide.setEnabled(st.master_enabled and not snap.busy)
            self._sup_mode_btn.setText("SHADOW" if snap.supervisor_shadow else "LIVE")
            self._sup_mode_btn.setEnabled(st.master_enabled and not snap.busy)
            uia_tag = "UIA" if snap.supervisor_uia_available else "NO-UIA"
            self._sup_meta_lbl.setText(
                f"Supervisor ({uia_tag}): {'ON' if snap.supervisor_running else 'OFF'} · "
                f"Seen: {snap.supervisor_prompts_seen} · Auto: {snap.supervisor_auto_clicked}"
            )

            self._chk_wf.setChecked(st.other_work.custom_workflows)
            current_wf = self._wf_combo.currentText()
            existing_items = [self._wf_combo.itemText(i) for i in range(self._wf_combo.count())]
            if existing_items != list(snap.workflow_ids):
                self._wf_combo.clear()
                for wid in snap.workflow_ids:
                    self._wf_combo.addItem(wid)
                if current_wf in snap.workflow_ids:
                    self._wf_combo.setCurrentText(current_wf)
            self._wf_run_btn.setEnabled(
                st.master_enabled
                and st.other_work.custom_workflows
                and bool(snap.workflow_ids)
                and not snap.workflow_running
            )

            self._index_badge.setText(
                "INDEXING..." if snap.is_indexing else f"{snap.indexed_total} FILES"
            )
            self._index_btn.setEnabled(st.master_enabled and not snap.is_indexing)
            self._ask_btn.setEnabled(st.master_enabled and not snap.llm_busy)
            self._llm_badge.setText(
                f"{snap.llm_model} · BUSY" if snap.llm_busy else f"{snap.llm_model} · 70s"
            )
            if snap.missing_deps:
                self._deps_lbl.setText(
                    f"Optional deps missing: {', '.join(snap.missing_deps)} "
                    "(some extractors / CPU gate inactive)"
                )
                self._deps_lbl.setVisible(True)
            else:
                self._deps_lbl.setVisible(False)

            bridge_tag = "Chrome: LIVE" if snap.browser_bridge_connected else "Chrome: OFF"
            mail_tag = "Web" if snap.browser_bridge_connected else ("IMAP" if snap.mail_configured else "Setup")
            self._conn_lbl.setText(
                f"{bridge_tag} · Mail(RO): {mail_tag} · WA(Draft/ASK)"
            )
            if snap.search_results or snap.youtube_hits or snap.mail_hits:
                self._results_list.clear()
                for v in snap.youtube_hits[:4]:
                    item = QListWidgetItem(f"[YT] {v.title} · {v.duration}")
                    item.setToolTip(f"{v.channel}\n{v.url}\nDouble-click to open in browser")
                    item.setData(Qt.ItemDataRole.UserRole, v.url)
                    self._results_list.addItem(item)
                for m in snap.mail_hits[:4]:
                    acct_tag = f" {m.account}" if getattr(m, "account", "") else ""
                    item = QListWidgetItem(f"[MAIL{acct_tag}] {m.subject} · {m.sender}")
                    tip_action = "Click to open in Gmail" if getattr(m, "url", "") else "Preview only"
                    item.setToolTip(f"{m.date}\n{m.snippet}\n{tip_action}")
                    item.setData(Qt.ItemDataRole.UserRole, m.url if getattr(m, "url", "") else f"mail:{m.uid}")
                    self._results_list.addItem(item)
                for hit in snap.search_results[:5]:
                    tag_str = f" [{','.join(hit.doc_tags).upper()}]" if hit.doc_tags else ""
                    label = f"{hit.filename}{tag_str} · {hit.source}"
                    item = QListWidgetItem(label)
                    item.setToolTip(f"{hit.path}\nDouble-click to reveal in Explorer")
                    item.setData(Qt.ItemDataRole.UserRole, hit.path)
                    self._results_list.addItem(item)
                if not self._results_list.isVisible():
                    self._results_list.setVisible(True)
                    self.adjustSize()
            elif self._results_list.isVisible():
                self._results_list.clear()
                self._results_list.setVisible(False)
                self.adjustSize()

            self._metrics_lbl.setText(
                f"Rem: {_format_mmss(snap.input_activity_remaining_sec)}  |  "
                f"Nudges: {snap.nudges_sent}  |  "
                f"Phys: {snap.physical_events}  |  "
                f"Synth: {snap.synthetic_events}"
            )

            if snap.input_activity_active:
                self._status_dot.setStyleSheet(f"color: {ACCENT_WARN}; font-size: 11px;")
            elif snap.stay_awake_active and st.master_enabled:
                self._status_dot.setStyleSheet(f"color: {ACCENT_ACTIVE}; font-size: 11px;")
            else:
                self._status_dot.setStyleSheet(f"color: {ACCENT_IDLE}; font-size: 11px;")

            if snap.workflow_progress:
                self._wf_progress_view.setPlainText("\n".join(snap.workflow_progress))
                if not self._wf_progress_view.isVisible():
                    self._wf_progress_view.setVisible(True)
                    self.adjustSize()
            elif self._wf_progress_view.isVisible():
                self._wf_progress_view.clear()
                self._wf_progress_view.setVisible(False)
                self.adjustSize()

            self._status_line.setText(snap.last_message)
            self._hk_badge.setText(
                snap.kill_switch_label if snap.kill_switch_running else "HK OFF"
            )

            if self._log_view.isVisible():
                lines = [
                    f"#{r['id']} {r['skill']}.{r['action']} -> {r['decision']}"
                    for r in snap.recent_logs
                ]
                self._log_view.setPlainText("\n".join(lines) if lines else "No audit entries yet.")
        finally:
            self._syncing = False
        self.snapshot_applied.emit(snap)

    def show_near_tray(self, tray_geometry: QRect | None = None) -> None:
        self.apply_snapshot(self._controller.get_snapshot())
        self.adjustSize()
        screen = QGuiApplication.primaryScreen()
        if tray_geometry is not None and tray_geometry.isValid():
            maybe_screen = QGuiApplication.screenAt(tray_geometry.center())
            if maybe_screen is not None:
                screen = maybe_screen

        if screen is not None:
            avail = screen.availableGeometry()
            if tray_geometry is not None and tray_geometry.isValid():
                x = tray_geometry.center().x() - self.width() // 2
                y = tray_geometry.top() - self.height() - 8
                if y < avail.top():
                    y = tray_geometry.bottom() + 8
            else:
                x = avail.right() - self.width() - 12
                y = avail.bottom() - self.height() - 12

            x = max(avail.left() + 8, min(x, avail.right() - self.width() - 8))
            y = max(avail.top() + 8, min(y, avail.bottom() - self.height() - 8))
            self.move(QPoint(x, y))

        self.show()
        self.raise_()
        self.activateWindow()

    def changeEvent(self, event) -> None:
        if event.type() == QEvent.Type.WindowDeactivate and self.isVisible():
            if self._confirm_bridge is not None and getattr(self._confirm_bridge, "has_active_dialog", False):
                super().changeEvent(event)
                return
            self.hide()
        super().changeEvent(event)

    def showEvent(self, event) -> None:
        self._poll_timer.start()
        super().showEvent(event)

    def hideEvent(self, event) -> None:
        self._poll_timer.stop()
        super().hideEvent(event)
