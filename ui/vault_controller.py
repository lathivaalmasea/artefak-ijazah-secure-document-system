"""Brankas GUI adapter; reads admission state, never grants authentication."""
import secrets
import sqlite3

from cryptography.exceptions import InvalidTag
from PySide6.QtCore import QObject, QRunnable, QThreadPool, QTimer, Signal, Slot, QEvent
from PySide6.QtWidgets import QMessageBox
from PySide6.QtCore import Qt
from crypto_core.vault import VaultStore, VaultError
from crypto_core.file_crypto import FileCryptoError
from .pdf_preview import PdfPreviewPage


def authenticated_session(controller):
    """Only read plain controller state here: safe to call from a worker.

    The GUI adapter also requires the already admitted MainWindow to be shown
    and enabled. Creation/show of that window stays under the existing gate.
    """
    if (controller.stopped or controller.factor_revoked.is_set()
            or controller.passkey_waiting or not controller.factors_current()
            or controller.runtime is None or not controller.runtime.alive()):
        return None
    return controller.generation


class _Signals(QObject):
    finished = Signal(object)


class _Job(QRunnable):
    def __init__(self, store, identity, operation, values=None):
        super().__init__()
        self.signals = _Signals()
        # Bind every backend checkpoint to this job's original admission. A
        # revoked worker cannot silently adopt a newly authenticated session.
        def bound_authorization():
            current = store.authorize()
            return current if current == identity else None
        self.store = VaultStore(bound_authorization, store.folder)
        self.identity = identity
        self.operation, self.values = operation, values

    def run(self):
        result = dict(identity=self.identity, operation=self.operation, rows=None, error=None, saved=False, deleted=False, pdf=None)
        try:
            self.store._session(self.identity)
            if self.operation == 'load':
                self.store.initialize()
            elif self.operation == 'open':
                result['pdf'] = self.store.read(self.values[0])
            elif self.operation == 'delete':
                self.store.delete(self.values[0])
                result['deleted'] = True
            else:
                self.store.save(*self.values)
                result['saved'] = True
            self.store._session(self.identity)
            if self.operation != 'open':
                result['rows'] = self.store.list_documents()
        except (VaultError, FileCryptoError) as error:
            result['error'] = str(error)
        except InvalidTag:
            result['error'] = 'Autentikasi data Brankas gagal; periksa kunci dan data tersimpan.'
        except (sqlite3.Error, OSError):
            result['error'] = 'Penyimpanan Brankas tidak dapat diakses. Periksa folder, ruang penyimpanan, dan data.'
        except Exception:
            result['error'] = 'Operasi Brankas tidak dapat diselesaikan. Data tidak direset.'
        if result['error']:
            result['pdf'] = None
        if self.operation == 'open' and result['error']:
            result['error'] = 'Dokumen tidak dapat dibuka. File mungkin hilang, rusak, atau akses tidak tersedia.'
        if self.operation == 'delete' and result['error']:
            try:
                result['rows'] = self.store.list_documents()
            except Exception:
                result['rows'] = None
        self.values = None
        self.signals.finished.emit(result)


class VaultUiController(QObject):
    def __init__(self, window, session_source, folder=None):
        super().__init__(window)
        self.window, self.session_source = window, session_source
        self.active = None
        self.busy = False
        self.ready = False
        self.job = None
        self.open_request = 0
        self.open_context = None
        self.confirmation = None
        self.store = VaultStore(self.authorization, folder)
        self.pool = QThreadPool(self)
        self.pool.setMaxThreadCount(1)
        self.form, self.documents = window.add_document_page, window.documents_page
        self.preview = PdfPreviewPage()
        window.pages.addWidget(self.preview)
        self.preview.back_requested.connect(window._go_vault)
        self.preview.failed.connect(self.preview_failed)
        window.pages.currentChanged.connect(self.page_changed)
        self.documents.open_requested.connect(self.open_document)
        self.documents.delete_requested.connect(self.delete_document)
        self.form.save_button.clicked.connect(self.save)
        self.form.input_changed.connect(self.refresh_controls)
        self.documents.add_button.clicked.connect(self.refresh_controls)
        window.installEventFilter(self)
        self.timer = QTimer(self)
        self.timer.setInterval(100)
        self.timer.timeout.connect(self.check_session)
        self.timer.start()
        self.refresh_controls()

    def authorization(self):
        # No QWidget access on this path; worker calls it before/after I/O.
        active = self.active
        if active is not None and self.session_source() == active[0]:
            return active
        return None

    def eventFilter(self, watched, event):
        if watched is getattr(self, 'window', None):
            if (event.type() == QEvent.Type.Hide and not self.window.isVisible()) or (
                    event.type() == QEvent.Type.EnabledChange and not self.window.isEnabled()):
                self.clear_session()
            elif event.type() in (QEvent.Type.Show, QEvent.Type.EnabledChange):
                QTimer.singleShot(0, self.check_session)
        return super().eventFilter(watched, event)

    def clear_session(self):
        self.active = None  # Revoke before touching widgets or queued callbacks.
        self.window.set_document_count()
        if self.confirmation is not None:
            self.confirmation.reject()
        self.ready = False
        self.open_request += 1
        self.open_context = None
        self.preview.clear_document()
        self.documents.clear_private()
        self.form.reset()
        if self.window.pages.currentWidget() is self.preview:
            self.window._go_vault()
        self.refresh_controls()

    @Slot()
    def check_session(self):
        source = self.session_source()
        if source is None or not self.window.isEnabled() or not self.window.isVisible():
            if self.active is not None:
                self.clear_session()
            return
        if self.active is not None and self.active[0] != source:
            self.clear_session()
        if self.active is None:
            self.active = (source, secrets.token_hex(16))
            self.ready = False
            self.documents.notice.setText('Memuat dokumen…')
            if not self.busy:
                self.launch('load')

    def refresh_controls(self):
        permitted = self.authorization() is not None
        available = permitted and self.ready and not self.busy and self.confirmation is None
        valid = (self.form.selected_path is not None and bool(self.form.owner.text().strip())
                 and bool(self.form.nim.text().strip()) and self.form.kind.currentIndex() > 0)
        self.form.save_button.setEnabled(available and valid)
        self.documents.add_button.setEnabled(available)
        self.documents.search.setEnabled(available)
        self.documents.set_open_enabled(available)
        for widget in (self.form.choose_button, self.form.owner, self.form.nim,
                       self.form.kind, self.form.notes, self.form.cancel_button):
            widget.setEnabled(permitted and not self.busy)

    @Slot()
    def save(self):
        if self.busy or not self.ready or self.authorization() is None:
            self.form.status.setText('Sesi tidak tersedia atau penyimpanan belum siap.')
            return
        valid = [self.form.validate_field(key) for key in ('owner', 'nim', 'kind')]
        if not all(valid) or self.form.selected_path is None:
            return
        values = (self.form.selected_path, self.form.owner.text().strip(),
                  self.form.nim.text().strip(), self.form.kind.currentText(), self.form.notes.toPlainText())
        self.form.status.setText('Mengenkripsi dan menyimpan dokumen…')
        self.launch('save', values)

    def launch(self, operation, values=None):
        self.busy = True
        self.job = _Job(self.store, self.active, operation, values)
        self.job.signals.finished.connect(self.completed)
        self.refresh_controls()
        self.pool.start(self.job)

    @Slot(str)
    def open_document(self, identity):
        if self.busy or not self.ready or self.authorization() is None:
            return
        row = next((row for row in self.documents.records if row['id'] == identity), None)
        if row is None or self.window.pages.currentWidget() is not self.documents:
            return
        self.open_request += 1
        self.open_context = (self.open_request, self.active, row['name'])
        self.documents.notice.setText('Membuka dan memeriksa integritas dokumen…')
        self.launch('open', (identity,))

    @Slot(str)
    def delete_document(self, identity):
        session = self.authorization()
        if self.busy or not self.ready or session is None or self.confirmation is not None:
            return
        row = next((row for row in self.documents.records if row['id'] == identity), None)
        if row is None or self.window.pages.currentWidget() is not self.documents:
            return
        dialog = QMessageBox(self.window)
        dialog.setWindowTitle('Hapus Dokumen')
        dialog.setTextFormat(Qt.TextFormat.PlainText)
        dialog.setText(f'Hapus dokumen “{row["name"]}” dari Brankas?')
        dialog.setInformativeText('PDF sumber asli tidak akan dihapus.')
        cancel = dialog.addButton('Batal', QMessageBox.ButtonRole.RejectRole)
        confirm = dialog.addButton('Hapus', QMessageBox.ButtonRole.DestructiveRole)
        cancel.setObjectName('secondaryButton')
        confirm.setObjectName('modulePrimary')
        cancel.setMinimumHeight(40)
        confirm.setMinimumHeight(40)
        dialog.setDefaultButton(cancel)
        dialog.setEscapeButton(cancel)
        self.confirmation = dialog
        self.refresh_controls()
        try:
            dialog.exec()
            accepted = dialog.clickedButton() is confirm
        finally:
            self.confirmation = None
            dialog.deleteLater()
            self.refresh_controls()
        if (not accepted or self.authorization() != session
                or self.window.pages.currentWidget() is not self.documents):
            return
        self.documents.notice.setText('Menghapus dokumen dari Brankas…')
        self.launch('delete', (identity,))

    @Slot(int)
    def page_changed(self, index):
        if self.window.pages.currentWidget() is not self.preview:
            self.preview.clear_document()
        # Leaving the list while a read is pending cancels its presentation.
        if self.busy and self.job is not None and self.job.operation == 'open':
            self.open_request += 1

    @Slot()
    def preview_failed(self):
        self.window._go_vault()
        self.documents.notice.setText('Pratinjau PDF tidak dapat ditampilkan.')

    @Slot(object)
    def completed(self, result):
        self.busy = False
        self.job = None
        if self.authorization() != result['identity'] or self.active is None:
            result['rows'] = None  # Never publish metadata from a revoked session.
            result['pdf'] = None
            if self.authorization() is not None:
                self.launch('load')
            else:
                self.clear_session()
            return
        if result['operation'] == 'open':
            context, self.open_context = self.open_context, None
            if (context is not None and context[0] == self.open_request
                    and self.window.pages.currentWidget() is self.documents):
                if result['error']:
                    self.documents.notice.setText(result['error'])
                else:
                    session = result['identity']
                    self.window.pages.setCurrentWidget(self.preview)
                    if self.preview.load_pdf(result['pdf'], context[2], lambda: self.authorization() == session):
                        self.window.setWindowTitle('Artefak Ijazah — Pratinjau Dokumen')
                        self.documents.notice.setText('')
            result['pdf'] = None
            self.refresh_controls()
            return
        self.window.set_document_count(len(result['rows']) if result['rows'] is not None else None)
        if result['operation'] == 'delete':
            if result['rows'] is not None:
                self.documents.set_records(result['rows'])
            else:
                self.documents.set_records([])
                self.ready = False
            if result['error']:
                prefix = 'Dokumen dihapus, tetapi daftar belum dapat dimuat. ' if result.get('deleted') else ''
                self.documents.notice.setText(prefix + result['error'])
            else:
                self.documents.notice.setText('Dokumen berhasil dihapus dari Brankas.')
            self.refresh_controls()
            return
        if result['error']:
            message = result['error']
            if result['saved']:
                message = 'Dokumen tersimpan, tetapi daftar belum dapat dimuat. ' + message
                self.ready = False  # Prevent an accidental duplicate retry after commit.
            if result['operation'] == 'load':
                self.documents.set_records([])
                self.documents.notice.setText(message)
                self.ready = False
            else:
                self.form.status.setText(message)
        else:
            self.ready = True
            self.documents.set_records(result['rows'])
            if result['operation'] == 'save':
                self.window._go_vault()
                self.documents.search.clear()
                self.documents.notice.setText('Dokumen berhasil dienkripsi dan disimpan.')
            else:
                self.documents.notice.setText('Dokumen disimpan terenkripsi di Brankas.')
        self.refresh_controls()


def create_vault_window(controller):
    from .window import MainWindow
    window = MainWindow()
    window.vault_controller = VaultUiController(window, lambda: authenticated_session(controller))
    return window
