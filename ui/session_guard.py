"""Session-bound Qt delivery; no changes to authentication or presentation."""
from functools import wraps
from PySide6.QtCore import QObject, QEvent, Slot, QTimer
from PySide6.QtWidgets import QDialog, QLineEdit, QPlainTextEdit, QTextEdit, QMessageBox
from crypto_core.session_guard import SessionLease, using_session, current_session


def owner(widget):
    while widget is not None:
        if hasattr(widget, '_module_session'):
            return widget
        widget = widget.parentWidget()
    return None


def session_valid(widget):
    root = owner(widget)
    inherited = current_session()
    if root is None:
        return inherited is None or inherited.active
    lease = root._module_session
    return (lease is not None and lease.active and root.isEnabled() and root.isVisible()
            and (inherited is None or inherited is lease))


def session_entry(fn):
    @wraps(fn)
    def guarded(self, *args, **kwargs):
        root = owner(self)
        session = root._module_session if root is not None else current_session()
        inherited = current_session()
        if inherited is not None and session is not inherited:
            return
        if root is not None and (session is None or not session.active or not root.isEnabled() or not root.isVisible()):
            return
        if session is not None and not session.active:
            return
        with using_session(session):
            return fn(self, *args, **kwargs)
    return guarded


def session_job(cls):
    original_init, original_run = cls.__init__, cls.run
    @wraps(original_init)
    def initialize(self, *args, **kwargs):
        original_init(self, *args, **kwargs)
        self.session = current_session()
    @wraps(original_run)
    def run(self):
        try:
            if self.session is None or self.session.active:
                with using_session(self.session):
                    original_run(self)
        finally:
            for name in ('args', 'source', 'key', 'password', 'reference', 'result'):
                if hasattr(self, name):
                    setattr(self, name, None)
    cls.__init__, cls.run = initialize, run
    return cls


class Delivery(QObject):
    def __init__(self, callback, session, once=True):
        super().__init__(callback.__self__)
        self.callback, self.session, self.once = callback, session, once

    @Slot(object)
    @Slot(str)
    def deliver(self, payload):
        root = owner(self.parent())
        valid = self.session is None or self.session.active
        if root is not None:
            valid = valid and root._module_session is self.session and root.isEnabled() and root.isVisible()
        try:
            if valid:
                with using_session(self.session):
                    self.callback(payload)
            elif isinstance(payload, dict):
                payload.clear()  # Drop references, not a forensic memory erasure.
        finally:
            if self.once:
                self.deleteLater()


def session_callback(callback, session, once=True):
    return Delivery(callback, session, once).deliver


class ModuleSessionBoundary(QObject):
    def __init__(self, window, page):
        super().__init__(window)
        self.window, self.page = window, page
        window._module_session = SessionLease()
        window.installEventFilter(self)

    def eventFilter(self, watched, event):
        if watched is self.window:
            if (event.type() == QEvent.Type.EnabledChange and not watched.isEnabled()) or event.type() == QEvent.Type.Hide:
                self.revoke()
            elif event.type() in (QEvent.Type.Show, QEvent.Type.EnabledChange) and watched.isEnabled() and watched.isVisible():
                if watched._module_session is None:
                    watched._module_session = SessionLease()
                QTimer.singleShot(0, self.resume)
        return False

    @Slot()
    def resume(self):
        lease = self.window._module_session
        if lease is None or not lease.active or not self.window.isEnabled() or not self.window.isVisible():
            return
        if self.page.tabs.currentIndex() == 4:
            self.page.blockchain_page.open_store()
        elif self.page.tabs.currentIndex() == 2:
            db = self.page.database_page
            if not db.ready and not db.busy:
                db.start("initialize")

    def revoke(self):
        lease = self.window._module_session
        if lease is None:
            return
        lease.request_revoke()  # Reject callbacks before waiting for disk I/O.
        self.window._module_session = None
        self.window.hide()  # Hide sensitive content before the completion barrier.
        try:
            cp = self.page
            for page in (cp, cp.file_page, cp.database_page, cp.stego_page, cp.blockchain_page):
                if getattr(page, "job", None) is not None and hasattr(page.job, "cancel"):
                    page.job.cancel.set()
                page.pool.clear()
                page.busy = False
                page.job = None
            cp.active_credentials = cp.original_snapshot = cp.reference = None
            cp.set_busy(False)
            for mode in (cp.encryption, cp.decryption):
                cp.clear(mode)
            fp = cp.file_page
            for mode in (fp.encryption, fp.decryption):
                fp.cancel(mode)
                mode.progress.hide()
            db = cp.database_page
            db.ready = False
            db._integrity_selection = None
            db.clear_inputs()
            db.populate([])
            db.update_controls()
            db.result_panel.show_result("Belum Ada Proses", "Masukkan pesan penting untuk dienkripsi dan disimpan.")
            sp = cp.stego_page
            for mode in (sp.embedding, sp.extraction):
                sp.reset(mode)
                mode.progress.hide()
            bc = cp.blockchain_page
            bc.chain = bc.document = bc.last_copy = bc.migration = bc.last_selection = None
            bc.session_paths.clear()
            bc.started = bc.had_loaded = False
            bc.table.setRowCount(0)
            bc.progress.hide()
            bc.file_info.clear()
            bc.selected_label.clear()
            bc.record_status.clear()
            bc.record_status.setToolTip('')
            bc.copy_status.clear()
            bc.copy_status.setToolTip('')
            bc.reset_document_result()
            bc.document_panel.setToolTip('')
            bc.chain_panel.setToolTip('')
            bc.chain_panel.show_result('Rantai Belum Divalidasi', 'Catatan tidak dapat dimuat; periksa data dan akses penyimpanan.')
            bc.refresh()
            # Clear already open plaintext/detail dialogs, including busy integrity
            # dialogs whose reject() may intentionally refuse normal user closing.
            for dialog in cp.findChildren(QDialog):
                dialog.hide()
                for field in dialog.findChildren(QLineEdit):
                    field.clear()
                for kind in (QPlainTextEdit, QTextEdit):
                    for field in dialog.findChildren(kind):
                        field.clear()
                if hasattr(dialog, 'record_title'):
                    dialog.record_title.clear()
                if hasattr(dialog, 'set_rows'):
                    dialog.set_rows([])
                elif hasattr(dialog, 'rows'):
                    dialog.rows = []
                    dialog.table.setRowCount(0)
                if hasattr(dialog, 'original'):
                    dialog.original = b''
                if isinstance(dialog, QMessageBox):
                    dialog.setText('')
        finally:
            # Only an already entered commit may finish before lock completes.
            lease.wait_for_commits()
