from __future__ import annotations

import ctypes
from dataclasses import dataclass
import sys
import threading
from typing import Callable

from PySide6.QtCore import QObject, Qt, QTimer, Signal
from PySide6.QtGui import QCursor, QGuiApplication
from PySide6.QtWidgets import (
    QApplication,
    QDialog,
    QHBoxLayout,
    QLabel,
    QListWidget,
    QListWidgetItem,
    QPlainTextEdit,
    QPushButton,
    QVBoxLayout,
)

from core.models import ActionRequest, ConfirmOutcome, PolicyDecision
from ui.theme import DARK_QSS

_DIALOG_FLAGS = (
    Qt.WindowType.Window
    | Qt.WindowType.WindowStaysOnTopHint
    | Qt.WindowType.WindowTitleHint
    | Qt.WindowType.WindowCloseButtonHint
)


def _bring_dialog_to_front(dlg: QDialog, anchor_widget=None) -> None:
    """Position dialog visibly on the active screen and raise it above dark-mode apps."""
    dlg.adjustSize()
    screen = QGuiApplication.screenAt(QCursor.pos())
    if screen is None and anchor_widget is not None:
        try:
            screen = anchor_widget.screen()
        except Exception:
            screen = None
    if screen is None:
        screen = QGuiApplication.primaryScreen()

    if screen is not None:
        avail = screen.availableGeometry()
        w = max(dlg.width(), dlg.sizeHint().width())
        h = max(dlg.height(), dlg.sizeHint().height())
        x = avail.center().x() - w // 2
        y = avail.center().y() - h // 2
        x = max(avail.left() + 8, min(x, avail.right() - w - 8))
        y = max(avail.top() + 8, min(y, avail.bottom() - h - 8))
        dlg.move(x, y)

    dlg.show()
    dlg.raise_()
    dlg.activateWindow()
    try:
        QApplication.alert(dlg, 0)
    except Exception:
        pass

    if sys.platform == "win32":
        try:
            hwnd = int(dlg.winId())
            user32 = ctypes.windll.user32
            # HWND_TOPMOST=-1, SWP_NOSIZE=0x0001 | SWP_NOMOVE=0x0002 | SWP_SHOWWINDOW=0x0040
            user32.SetWindowPos(hwnd, -1, 0, 0, 0, 0, 0x0001 | 0x0002 | 0x0040)
            user32.SetForegroundWindow(hwnd)
        except Exception:
            pass


@dataclass
class _PendingPrompt:
    request_id: int
    skill_action: str
    reason: str
    effect: str
    timeout_sec: float
    done: threading.Event
    outcome: ConfirmOutcome | None = None


class ConfirmDialog(QDialog):
    """Compact always-on-top dark confirmation dialog (Deny is default)."""

    def __init__(self, prompt: _PendingPrompt, parent=None) -> None:
        super().__init__(parent)
        self.setObjectName("ConfirmDialog")
        self.setWindowTitle("Local OS Agent — Approval Required")
        self.setWindowFlags(_DIALOG_FLAGS)
        self.setFixedWidth(440)
        self.setStyleSheet(DARK_QSS)

        self._remaining = max(1, int(round(prompt.timeout_sec)))
        self.timed_out = False

        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 12, 14, 12)
        layout.setSpacing(8)

        hdr = QLabel("APPROVAL REQUIRED")
        hdr.setProperty("class", "SectionTitle")
        layout.addWidget(hdr)

        action_lbl = QLabel(prompt.skill_action)
        action_lbl.setStyleSheet("font-weight: 600; font-size: 13px;")
        action_lbl.setWordWrap(True)
        layout.addWidget(action_lbl)

        # Scrollable read-only envelope view: NEVER truncates review content.
        self._envelope_view = QPlainTextEdit()
        self._envelope_view.setReadOnly(True)
        self._envelope_view.setLineWrapMode(QPlainTextEdit.LineWrapMode.WidgetWidth)
        self._envelope_view.setPlainText(prompt.reason)
        self._envelope_view.setMinimumHeight(140)
        self._envelope_view.setMaximumHeight(320)
        layout.addWidget(self._envelope_view)

        meta_lbl = QLabel(f"Effect: {prompt.effect}  |  Auto-deny in {self._remaining}s")
        meta_lbl.setProperty("class", "Mono")
        layout.addWidget(meta_lbl)
        self._meta_lbl = meta_lbl
        self._effect = prompt.effect

        btn_row = QHBoxLayout()
        btn_row.addStretch()

        self._deny_btn = QPushButton("Deny")
        self._deny_btn.setDefault(True)
        self._deny_btn.setAutoDefault(True)
        self._deny_btn.clicked.connect(self.reject)
        btn_row.addWidget(self._deny_btn)

        self._approve_btn = QPushButton("Approve")
        self._approve_btn.setObjectName("ApproveBtn")
        self._approve_btn.clicked.connect(self.accept)
        btn_row.addWidget(self._approve_btn)

        layout.addLayout(btn_row)

        self._timer = QTimer(self)
        self._timer.setInterval(1000)
        self._timer.timeout.connect(self._tick)
        self._timer.start()

    def _tick(self) -> None:
        self._remaining -= 1
        if self._remaining <= 0:
            self._timer.stop()
            self.timed_out = True
            self.reject()
            return
        self._meta_lbl.setText(f"Effect: {self._effect}  |  Auto-deny in {self._remaining}s")

    def closeEvent(self, event) -> None:
        self._timer.stop()
        super().closeEvent(event)




@dataclass
class _PendingDisambig:
    request_id: int
    alias: str
    candidates: list
    timeout_sec: float
    done: threading.Event
    selected: object | None = None


class DisambiguateChatDialog(QDialog):
    """Dark-mode human disambiguation picker showing real chat names + scrubbed last snippets."""

    def __init__(self, pending: _PendingDisambig, parent=None) -> None:
        super().__init__(parent)
        self.setObjectName("ConfirmDialog")
        self.setWindowTitle("Select WhatsApp Chat")
        self.setWindowFlags(_DIALOG_FLAGS)
        self.setFixedWidth(380)
        self.setStyleSheet(DARK_QSS)

        self._candidates = pending.candidates
        self.selected_chat = None

        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 12, 14, 12)
        layout.setSpacing(8)

        hdr = QLabel(f"SELECT CHAT FOR '{pending.alias.upper()}'")
        hdr.setProperty("class", "SectionTitle")
        layout.addWidget(hdr)

        sub = QLabel("Multiple WhatsApp chats matched. Pick the exact recipient (you still approve & press Enter):")
        sub.setProperty("class", "Muted")
        sub.setWordWrap(True)
        layout.addWidget(sub)

        self._list = QListWidget()
        self._list.setFixedHeight(130)
        for c in self._candidates:
            snip = getattr(c, "last_message_snippet", "") or "(no preview)"
            item = QListWidgetItem(f"{c.display_name}  —  {snip[:60]}")
            item.setData(Qt.ItemDataRole.UserRole, c)
            self._list.addItem(item)
        if self._list.count() > 0:
            self._list.setCurrentRow(0)
        layout.addWidget(self._list)

        btn_row = QHBoxLayout()
        btn_row.addStretch()
        cancel_btn = QPushButton("Cancel")
        cancel_btn.setDefault(True)
        cancel_btn.setAutoDefault(True)
        cancel_btn.clicked.connect(self.reject)
        btn_row.addWidget(cancel_btn)

        pick_btn = QPushButton("Select")
        pick_btn.setObjectName("ApproveBtn")
        pick_btn.clicked.connect(self._on_pick)
        btn_row.addWidget(pick_btn)
        layout.addLayout(btn_row)

        self._timer = QTimer(self)
        self._timer.setSingleShot(True)
        self._timer.timeout.connect(self.reject)
        self._timer.start(max(1000, int(pending.timeout_sec * 1000)))

    def _on_pick(self) -> None:
        item = self._list.currentItem()
        if item is not None:
            self.selected_chat = item.data(Qt.ItemDataRole.UserRole)
            self.accept()
        else:
            self.reject()

    def closeEvent(self, event) -> None:
        self._timer.stop()
        super().closeEvent(event)


class QtConfirmBridge(QObject):
    """Marshals worker-thread ASK prompts onto the Qt GUI thread without blocking Ctrl+Alt+K."""

    _prompt_requested = Signal(int)
    _cancel_requested = Signal()
    _disambig_requested = Signal(int)

    def __init__(
        self,
        timeout_sec: float = 45.0,
        on_prompt_shown: Callable[[str, str], None] | None = None,
    ) -> None:
        super().__init__()
        self._timeout_sec = max(1.0, float(timeout_sec))
        self._on_prompt_shown = on_prompt_shown
        self._anchor_widget = None
        self._lock = threading.Lock()
        self._next_id = 1
        self._pending: dict[int, _PendingPrompt] = {}
        self._pending_disambig: dict[int, _PendingDisambig] = {}
        self._active_dialogs: list[QDialog] = []
        self._cancelled = False

        self._prompt_requested.connect(self._show_prompt_on_gui, Qt.ConnectionType.QueuedConnection)
        self._cancel_requested.connect(self._close_dialogs_on_gui, Qt.ConnectionType.QueuedConnection)
        self._disambig_requested.connect(self._show_disambig_on_gui, Qt.ConnectionType.QueuedConnection)

    def set_anchor_widget(self, widget) -> None:
        self._anchor_widget = widget

    @property
    def has_active_dialog(self) -> bool:
        with self._lock:
            return bool(self._active_dialogs)

    def _notify_prompt_shown(self, title: str, body: str) -> None:
        if self._on_prompt_shown is not None:
            try:
                self._on_prompt_shown(title, body)
            except Exception:
                pass

    def confirm(self, req: ActionRequest, reason: str) -> ConfirmOutcome:
        """Called strictly from the off-GUI policy worker thread."""
        with self._lock:
            if self._cancelled:
                return ConfirmOutcome(
                    approved=False,
                    decision=PolicyDecision.DENY_USER,
                    reason="Denied: application shutting down",
                )
            req_id = self._next_id
            self._next_id += 1
            prompt = _PendingPrompt(
                request_id=req_id,
                skill_action=req.qualified_name,
                reason=reason,
                effect=req.effect.value,
                timeout_sec=self._timeout_sec,
                done=threading.Event(),
            )
            self._pending[req_id] = prompt

        self._prompt_requested.emit(req_id)

        finished = prompt.done.wait(timeout=self._timeout_sec + 1.0)
        with self._lock:
            self._pending.pop(req_id, None)

        if not finished or prompt.outcome is None:
            return ConfirmOutcome(
                approved=False,
                decision=PolicyDecision.DENY_TIMEOUT,
                reason=f"Denied: confirmation timed out after {self._timeout_sec:.0f}s",
            )
        return prompt.outcome

    def cancel_all(self) -> None:
        """Unblock all waiting policy workers and close any open dialogs during shutdown."""
        with self._lock:
            self._cancelled = True
            for prompt in list(self._pending.values()):
                if prompt.outcome is None:
                    prompt.outcome = ConfirmOutcome(
                        approved=False,
                        decision=PolicyDecision.DENY_USER,
                        reason="Denied: application shutting down",
                    )
                    prompt.done.set()
            for pd in list(self._pending_disambig.values()):
                pd.selected = None
                pd.done.set()
        self._cancel_requested.emit()

    def _close_dialogs_on_gui(self) -> None:
        with self._lock:
            dialogs = list(self._active_dialogs)
            self._active_dialogs.clear()
        for dlg in dialogs:
            dlg.reject()

    def _show_prompt_on_gui(self, req_id: int) -> None:
        with self._lock:
            prompt = self._pending.get(req_id)
            if prompt is None or prompt.done.is_set() or self._cancelled:
                return

        dlg = ConfirmDialog(prompt)
        with self._lock:
            self._active_dialogs.append(dlg)
        try:
            _bring_dialog_to_front(dlg, self._anchor_widget)
            QTimer.singleShot(0, lambda d=dlg: _bring_dialog_to_front(d, self._anchor_widget))
            self._notify_prompt_shown(
                "Local OS Agent — Approval Required",
                f"{prompt.skill_action}: review and click Approve or Deny.",
            )
            dlg.exec()
            if prompt.done.is_set():
                return
            if dlg.result() == QDialog.DialogCode.Accepted:
                outcome = ConfirmOutcome(
                    approved=True,
                    decision=PolicyDecision.ALLOW_USER,
                    reason="Approved by user via tray dialog",
                )
            elif dlg.timed_out:
                outcome = ConfirmOutcome(
                    approved=False,
                    decision=PolicyDecision.DENY_TIMEOUT,
                    reason=f"Denied: confirmation timed out after {prompt.timeout_sec:.0f}s",
                )
            else:
                outcome = ConfirmOutcome(
                    approved=False,
                    decision=PolicyDecision.DENY_USER,
                    reason="Denied by user via tray dialog",
                )
            prompt.outcome = outcome
            prompt.done.set()
        finally:
            with self._lock:
                if dlg in self._active_dialogs:
                    self._active_dialogs.remove(dlg)

    def disambiguate_chat(self, alias: str, candidates: list):
        """Marshal worker-thread WhatsApp chat disambiguation onto the Qt GUI thread."""
        with self._lock:
            if self._cancelled or not candidates:
                return None
            req_id = self._next_id
            self._next_id += 1
            pending = _PendingDisambig(
                request_id=req_id,
                alias=alias,
                candidates=list(candidates),
                timeout_sec=self._timeout_sec,
                done=threading.Event(),
            )
            self._pending_disambig[req_id] = pending

        self._disambig_requested.emit(req_id)
        finished = pending.done.wait(timeout=self._timeout_sec + 1.0)
        with self._lock:
            self._pending_disambig.pop(req_id, None)
        return pending.selected if finished else None

    def _show_disambig_on_gui(self, req_id: int) -> None:
        with self._lock:
            pending = self._pending_disambig.get(req_id)
            if pending is None or pending.done.is_set() or self._cancelled:
                return
        dlg = DisambiguateChatDialog(pending)
        with self._lock:
            self._active_dialogs.append(dlg)
        try:
            _bring_dialog_to_front(dlg, self._anchor_widget)
            QTimer.singleShot(0, lambda d=dlg: _bring_dialog_to_front(d, self._anchor_widget))
            self._notify_prompt_shown(
                "Local OS Agent — Select Chat",
                f"Multiple chats matched '{pending.alias}'. Pick the exact recipient.",
            )
            dlg.exec()
            if not pending.done.is_set():
                pending.selected = dlg.selected_chat if dlg.result() == QDialog.DialogCode.Accepted else None
                pending.done.set()
        finally:
            with self._lock:
                if dlg in self._active_dialogs:
                    self._active_dialogs.remove(dlg)
