from .session_guard import session_job, session_entry, session_callback, session_valid
"""Important messages GUI backed by encrypted SQLite storage."""
import base64
from PySide6.QtCore import Qt, QObject, QRunnable, QThreadPool, Signal, Slot, QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (
    QAbstractItemView, QBoxLayout, QDialog, QFrame, QHeaderView, QHBoxLayout, QGridLayout,
    QLineEdit, QMessageBox, QScrollArea, QSizePolicy, QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget,
)
from .crypto import button, editor
from .documents import text
from .module_layout import ModuleColumns
from .blockchain import ResultPanel
from .file_crypto import results_root
from crypto_core.database import MessageStore, DatabaseError, DatabaseCommittedError
from pathlib import Path


class _Signals(QObject):
    done = Signal(object)


@session_job
class _DatabaseJob(QRunnable):
    def __init__(self, store, operation, args):
        super().__init__()
        self.store, self.operation, self.args = store, operation, args
        self.signals = _Signals()

    @Slot()
    def run(self):
        payload = {'operation': self.operation}
        try:
            result = getattr(self.store, self.operation)(*self.args)
        except DatabaseCommittedError as error:
            payload.update(result=error.record_id, rows=None, committed=True,
                           post_commit_error=str(error), error_code=error.code)
        except DatabaseError as error:
            payload.update(error=str(error), error_code=error.code)
        except Exception:
            payload.update(error='Operasi pesan gagal; periksa data dan akses penyimpanan.', error_code='operation')
        else:
            payload.update(result=result, rows=None)
            if self.operation in ('save', 'delete'):
                payload['committed'] = True
                try:
                    payload['rows'] = self.store.list_messages()
                except DatabaseError as error:
                    payload.update(refresh_error=str(error), refresh_error_code=error.code)
                except Exception:
                    payload.update(refresh_error='Daftar pesan tidak dapat dimuat ulang.', refresh_error_code='operation')
        self.args = None
        self.signals.done.emit(payload)


class _MessageActions(QWidget):
    """Keep all actions in one row; wrap captions at narrow window widths."""
    def __init__(self, controls):
        super().__init__()
        self.controls = controls
        self.captions = [control.text() for control in controls]
        self.compact = None
        row = QGridLayout(self)
        self.row = row
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(10)
        for index, control in enumerate(controls):
            control.setMinimumWidth(0)
            control.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Fixed)
            row.addWidget(control, 0, index)

    def resizeEvent(self, event):
        super().resizeEvent(event)
        compact = self.width() < 700
        extra_row = len(self.controls) > 4 and self.width() < 560
        if (compact, extra_row) != self.compact:
            self.compact = (compact, extra_row)
            while self.row.count():
                self.row.takeAt(0)
            captions = ['Buka\nPesan', 'Hapus\nPesan', 'Lihat Data\nTerenkripsi', 'Lihat\nPenyimpanan\nSQLite', 'Uji\nIntegritas'] if compact else self.captions
            for index, (control, caption) in enumerate(zip(self.controls, captions)):
                self.row.setColumnStretch(index, 0 if extra_row and index == 4 else 1 if compact else (10, 10, 15, 17, 11)[index])
                control.setText(caption)
                control.setFixedHeight(76 if compact else 40)
                control.setStyleSheet('padding: 6px 8px;')
                if extra_row and index == 4:
                    control.setText(self.captions[index])
                    control.setFixedHeight(40)
                    control.setMinimumWidth(130)
                    self.row.addWidget(control, 1, 0, 1, 4, Qt.AlignmentFlag.AlignLeft)
                else:
                    control.setMinimumWidth(0)
                    self.row.addWidget(control, 0, index)


class EncryptedDataDialog(QDialog):
    def __init__(self, record, parent=None):
        super().__init__(parent)
        self.setWindowTitle('Data Terenkripsi di SQLite')
        self.setWindowModality(Qt.WindowModality.WindowModal)
        self.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        self.resize(580, 360)
        self.setMinimumSize(380, 300)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(12)
        self.record_title = text(record['title'], 'fieldLabel', True)
        self.record_title.setTextFormat(Qt.TextFormat.PlainText)
        layout.addWidget(self.record_title)
        layout.addWidget(text('Algoritma: AES-256-GCM  ·  Penyimpanan: SQLite', 'small', True))
        layout.addWidget(text('Isi terenkripsi (Base64)', 'fieldLabel'))
        self.ciphertext = editor('Isi terenkripsi (Base64)', '')
        self.ciphertext.setMinimumHeight(96)
        self.ciphertext.setMaximumHeight(16777215)
        self.ciphertext.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        self.ciphertext.setReadOnly(True)
        self.ciphertext.setPlainText(base64.b64encode(record['ciphertext']).decode('ascii'))
        layout.addWidget(self.ciphertext, 1)
        close = button('Tutup')
        close.clicked.connect(self.close)
        layout.addWidget(close, 0, Qt.AlignmentFlag.AlignRight)


class SQLiteStorageDialog(QDialog):
    def __init__(self, snapshot, parent=None):
        super().__init__(parent)
        self.setWindowTitle('Penyimpanan SQLite')
        self.setWindowModality(Qt.WindowModality.WindowModal)
        self.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        self.resize(740, 580)
        self.setMinimumSize(520, 480)
        self.rows = snapshot['rows']
        self.folder = str(Path(snapshot['path']).parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(10)
        layout.addWidget(text(snapshot['name'], 'sectionTitle'))
        self.location = QLineEdit(snapshot['path'])
        self.location.setObjectName('formInput')
        self.location.setAccessibleName('Lokasi database')
        self.location.setReadOnly(True)
        self.location.setToolTip(snapshot['path'])
        layout.addWidget(self.location)
        self.summary = text(f"Jumlah record: {snapshot['count']}  ·  Algoritma: AES-256-GCM", 'small', True)
        layout.addWidget(self.summary)
        self.table = QTableWidget(len(self.rows), 4)
        self.table.setHorizontalHeaderLabels(['ID record', 'Judul (Base64)', 'Isi (Base64)', 'Waktu (UTC)'])
        self.table.verticalHeader().hide()
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setWordWrap(False)
        self.table.setTextElideMode(Qt.TextElideMode.ElideRight)
        self.table.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.table.horizontalHeader().setMinimumSectionSize(50)
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.table.setMinimumHeight(105)
        self.table.setStyleSheet(
            'QTableWidget{background:white;border:1px solid #DCE5F0;border-radius:8px;color:#203B59;}'
            'QHeaderView::section{background:#F5F8FC;border:none;padding:6px;color:#31506F;}'
        )
        for index, row in enumerate(self.rows):
            values = (row['id'], self.encoded(row['title']), self.encoded(row['ciphertext']), row['created'])
            for column, value in enumerate(values):
                # Long values are abbreviated in the table, never drive its width.
                shown = value if len(value) <= 24 else value[:21] + '…'
                item = QTableWidgetItem(shown)
                if column in (0, 3):
                    item.setToolTip(value)
                self.table.setItem(index, column, item)
        layout.addWidget(self.table, 1)
        self.hint = text('Pilih record untuk melihat ciphertext lengkap.' if self.rows else 'Belum ada record tersimpan di SQLite.', 'small', True)
        layout.addWidget(self.hint)
        layout.addWidget(text('Ciphertext judul (Base64)', 'fieldLabel'))
        self.title_ciphertext = editor('Ciphertext judul lengkap', '')
        self.title_ciphertext.setReadOnly(True)
        layout.addWidget(self.title_ciphertext)
        layout.addWidget(text('Ciphertext isi pesan (Base64)', 'fieldLabel'))
        self.body_ciphertext = editor('Ciphertext isi pesan lengkap', '')
        self.body_ciphertext.setReadOnly(True)
        layout.addWidget(self.body_ciphertext)
        actions = QHBoxLayout()
        self.folder_button = button('Buka Folder Database')
        self.folder_button.clicked.connect(self.open_folder)
        actions.addWidget(self.folder_button)
        actions.addStretch()
        close = button('Tutup')
        close.clicked.connect(self.close)
        actions.addWidget(close)
        layout.addLayout(actions)
        self.table.itemSelectionChanged.connect(self.show_record)

    @staticmethod
    def encoded(value):
        return base64.b64encode(value).decode('ascii')

    def show_record(self):
        index = self.table.currentRow()
        row = self.rows[index] if 0 <= index < len(self.rows) and self.table.selectedItems() else None
        self.title_ciphertext.setPlainText(self.encoded(row['title']) if row else '')
        self.body_ciphertext.setPlainText(self.encoded(row['ciphertext']) if row else '')

    def open_folder(self):
        if not QDesktopServices.openUrl(QUrl.fromLocalFile(self.folder)):
            QMessageBox.warning(self, 'Folder Database', 'Folder database tidak dapat dibuka melalui aplikasi sistem.')


class IntegrityDialog(QDialog):
    verified = Signal(object)

    def __init__(self, store, message_id, record, parent=None):
        super().__init__(parent)
        self.store, self.message_id = store, message_id
        self.original = record['ciphertext']
        self.busy = False
        self.pool = QThreadPool(self)
        self.pool.setMaxThreadCount(1)
        self.setWindowTitle('Uji Integritas Pesan')
        self.setWindowModality(Qt.WindowModality.WindowModal)
        self.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        self.resize(620, 310)
        self.setMinimumSize(440, 270)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(12)
        heading = self.record_title = text(record['title'], 'fieldLabel', True)
        heading.setTextFormat(Qt.TextFormat.PlainText)
        layout.addWidget(heading)
        layout.addWidget(text('Gunakan Ubah Salinan untuk mengedit ciphertext; data SQLite tetap utuh.', 'small', True))
        self.ciphertext = editor('Salinan ciphertext untuk pengujian', '')
        self.ciphertext.setMinimumHeight(96)
        self.ciphertext.setMaximumHeight(16777215)
        self.ciphertext.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        layout.addWidget(self.ciphertext, 1)
        actions = QHBoxLayout()
        self.reset_button = button('Reset')
        self.edit_button = button('Ubah Salinan')
        self.verify_button = button('Verifikasi', True)
        actions.addWidget(self.reset_button)
        actions.addStretch()
        actions.addWidget(self.edit_button)
        actions.addWidget(self.verify_button)
        layout.addLayout(actions)
        self.reset_button.clicked.connect(self.reset)
        self.edit_button.clicked.connect(self.enable_edit)
        self.verify_button.clicked.connect(self.verify)
        self.reset()

    def reset(self):
        self.ciphertext.setPlainText(base64.b64encode(self.original).decode('ascii'))
        self.ciphertext.setReadOnly(True)
        self.edit_button.setEnabled(True)

    def enable_edit(self):
        self.ciphertext.setReadOnly(False)
        self.edit_button.setEnabled(False)
        self.ciphertext.setFocus()

    @session_entry
    def verify(self):
        if self.busy:
            return
        self.busy = True
        for widget in (self.ciphertext, self.reset_button, self.edit_button, self.verify_button):
            widget.setEnabled(False)
        self.job = _DatabaseJob(self.store, 'verify_integrity_copy', (self.message_id, self.ciphertext.toPlainText(), self.original))
        self.job.signals.done.connect(session_callback(self.completed, self.job.session))
        self.pool.start(self.job)

    @Slot(object)
    @session_entry
    def completed(self, payload):
        self.busy = False
        self.job = None
        self.accept()
        self.verified.emit(payload)

    def closeEvent(self, event):
        if self.busy:
            event.ignore()
        else:
            super().closeEvent(event)

    def reject(self):
        if not self.busy:
            super().reject()


class DatabasePage(QScrollArea):
    def __init__(self, store=None):
        super().__init__()
        self.store = store if store is not None else MessageStore(results_root() / 'Database')
        self.busy = False
        self.ready = False
        self.job = None
        self.pool = QThreadPool(self)
        self.pool.setMaxThreadCount(1)
        self.setWidgetResizable(True)
        self.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOn)
        content = QWidget()
        content.setObjectName('workspace')
        layout = QVBoxLayout(content)
        layout.setContentsMargins(0, 16, 0, 8)
        layout.setSpacing(12)

        main_column = QWidget()
        main_column.setMinimumWidth(0)
        main_column.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        main_layout = QVBoxLayout(main_column)
        main_layout.setContentsMargins(0, 0, 0, 0)
        main_layout.setSpacing(12)

        input_card = QFrame()
        input_card.setObjectName('panel')
        input_card.setMinimumWidth(0)
        input_card.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        form = QVBoxLayout(input_card)
        form.setContentsMargins(20, 20, 20, 20)
        form.setSpacing(12)
        form.addWidget(text('Pesan Penting', 'sectionTitle'))
        title_label = text('Judul Pesan', 'fieldLabel')
        self.title_input = QLineEdit()
        self.title_input.setObjectName('formInput')
        self.title_input.setAccessibleName('Judul Pesan')
        self.title_input.setPlaceholderText('Masukkan judul pesan')
        self.title_input.setMinimumWidth(0)
        self.title_input.setMinimumHeight(40)
        title_label.setBuddy(self.title_input)
        form.addWidget(title_label)
        form.addWidget(self.title_input)
        message_label = text('Isi Pesan', 'fieldLabel')
        self.message_input = editor('Isi Pesan', 'Masukkan isi pesan penting')
        self.message_input.setFixedHeight(112)
        message_label.setBuddy(self.message_input)
        form.addWidget(message_label)
        form.addWidget(self.message_input)
        actions = QHBoxLayout()
        actions.setSpacing(12)
        self.clear_button = button('Bersihkan')
        self.save_button = button('Enkripsi && Simpan', True)
        self.save_button.setEnabled(False)
        self.save_button.setToolTip('Judul dan isi pesan dienkripsi sebelum disimpan.')
        actions.addWidget(self.clear_button)
        actions.addStretch()
        actions.addWidget(self.save_button)
        form.addLayout(actions)
        self.clear_button.clicked.connect(self.clear_inputs)

        summary = QFrame()
        summary.setObjectName('panel')
        summary.setMinimumWidth(0)
        summary.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Preferred)
        summary_layout = QVBoxLayout(summary)
        summary_layout.setContentsMargins(20, 20, 20, 20)
        summary_layout.setSpacing(12)
        summary_layout.addWidget(text('Ringkasan', 'sectionTitle'))
        for heading, value in (
            ('Enkripsi', 'AES-256-GCM'),
            ('Penyimpanan', 'Judul dan isi pesan disimpan terenkripsi di SQLite.'),
            ('Perlindungan kunci', 'Windows DPAPI pada akun pengguna saat ini.'),
        ):
            summary_layout.addWidget(text(heading, 'fieldLabel'))
            summary_layout.addWidget(text(value, 'small', True))
        main_layout.addWidget(input_card)
        list_card = QFrame()
        list_card.setObjectName('panel')
        list_card.setMinimumWidth(0)
        listing = QVBoxLayout(list_card)
        listing.setContentsMargins(20, 20, 20, 20)
        listing.setSpacing(12)
        listing.addWidget(text('Daftar Pesan Tersimpan', 'sectionTitle'))
        self.message_list = QTableWidget(0, 2)
        self.message_list.setHorizontalHeaderLabels(['Judul Pesan', 'Status'])
        self.message_list.setFixedHeight(144)
        self.message_list.setMinimumWidth(0)
        self.message_list.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Fixed)
        self.message_list.verticalHeader().hide()
        self.message_list.horizontalHeader().setMinimumSectionSize(40)
        self.message_list.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        self.message_list.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Fixed)
        self.message_list.setColumnWidth(1, 90)
        self.message_list.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.message_list.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.message_list.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.message_list.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.message_list.setStyleSheet(
            'QTableWidget{background:white;border:1px solid #DCE5F0;border-radius:8px;color:#203B59;}'
            'QHeaderView::section{background:#F5F8FC;border:none;padding:6px;color:#31506F;}'
        )
        empty_layout = QVBoxLayout(self.message_list.viewport())
        empty_layout.setContentsMargins(12, 8, 12, 8)
        self.empty_state = text('Belum ada pesan tersimpan.', 'small', True)
        self.empty_state.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.empty_state.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
        empty_layout.addWidget(self.empty_state)
        listing.addWidget(self.message_list)
        self.open_button = button('Buka Pesan')
        self.delete_button = button('Hapus Pesan')
        for control in (self.open_button, self.delete_button):
            control.setEnabled(False)
        self.view_encrypted_button = button('Lihat Data Terenkripsi')
        self.view_encrypted_button.setEnabled(False)
        self.view_storage_button = button('Lihat Penyimpanan SQLite')
        self.view_storage_button.setEnabled(False)
        self.integrity_button = button('Uji Integritas')
        self.integrity_button.setEnabled(False)
        self.record_actions = _MessageActions((self.open_button, self.delete_button, self.view_encrypted_button, self.view_storage_button, self.integrity_button))
        listing.addWidget(self.record_actions)
        self.result_panel = ResultPanel()
        self.result_panel.setMaximumHeight(16777215)
        self.result_panel.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self.result_panel.show_result('Belum Ada Proses', 'Masukkan pesan penting untuk dienkripsi dan disimpan.')
        listing.addWidget(self.result_panel)
        main_layout.addWidget(list_card)
        self.columns = ModuleColumns(main_column, summary)
        layout.addWidget(self.columns)
        layout.addStretch()
        self.setWidget(content)
        self.columns.bind_viewport(self.viewport())
        self.title_input.textChanged.connect(self.update_controls)
        self.message_input.textChanged.connect(self.update_controls)
        self.message_list.itemSelectionChanged.connect(self.update_controls)
        self.save_button.clicked.connect(self.save_message)
        self.open_button.clicked.connect(self.open_message)
        self.delete_button.clicked.connect(self.delete_message)
        self.view_encrypted_button.clicked.connect(self.view_encrypted)
        self.view_storage_button.clicked.connect(lambda: self.start('storage_snapshot'))
        self.integrity_button.clicked.connect(self.test_integrity)

    def showEvent(self, event):
        super().showEvent(event)
        if not self.busy:
            self.start('initialize')

    def selected_id(self):
        row = self.message_list.currentRow()
        item = self.message_list.item(row, 0) if row >= 0 else None
        return item.data(Qt.ItemDataRole.UserRole) if item and self.message_list.selectedItems() else None

    def update_controls(self):
        available = self.ready and not self.busy
        self.save_button.setEnabled(available and bool(self.title_input.text().strip()) and bool(self.message_input.toPlainText().strip()))
        selected = available and self.selected_id() is not None
        self.open_button.setEnabled(selected)
        self.delete_button.setEnabled(selected)
        self.view_encrypted_button.setEnabled(selected)
        self.view_storage_button.setEnabled(available)
        self.integrity_button.setEnabled(selected)
        for widget in (self.title_input, self.message_input, self.clear_button, self.message_list):
            widget.setEnabled(not self.busy)

    def populate(self, rows):
        self.message_list.setRowCount(0)
        for row in rows:
            index = self.message_list.rowCount()
            self.message_list.insertRow(index)
            title = QTableWidgetItem(row['title'])
            title.setData(Qt.ItemDataRole.UserRole, row['id'])
            title.setToolTip(row['title'])
            self.message_list.setItem(index, 0, title)
            self.message_list.setItem(index, 1, QTableWidgetItem('Terenkripsi'))
        self.message_list.clearSelection()
        self.message_list.setCurrentItem(None)
        self.empty_state.setVisible(not rows)

    @session_entry
    def start(self, operation, *args):
        if self.busy:
            return
        self.busy = True
        self.update_controls()
        if operation not in ('initialize', 'encrypted_record', 'storage_snapshot'):
            self.result_panel.show_result('Sedang Diproses', 'Mohon tunggu hingga proses pesan selesai.')
        self.job = _DatabaseJob(self.store, operation, args)
        self.job.signals.done.connect(session_callback(self.completed, self.job.session))
        self.pool.start(self.job)

    @Slot(object)
    @session_entry
    def completed(self, payload):
        operation = payload['operation']
        self.result_panel.setToolTip('')
        if 'error' in payload:
            if operation == 'open':
                self.clear_inputs()
            self.result_panel.show_result(self.error_title(payload.get('error_code')), payload['error'], 'error')
            if operation == 'initialize':
                self.ready = False
                self.populate([])
                self.empty_state.setText('Data pesan tidak dapat dibaca.')
        else:
            if operation == 'initialize':
                self.ready = True
                self.empty_state.setText('Belum ada pesan tersimpan.')
                self.populate(payload['result'])
            elif operation == 'open':
                title, message = payload['result']
                self.title_input.setText(title)
                self.message_input.setPlainText(message)
                self.result_panel.show_result('Pesan Berhasil Dibuka', 'Autentikasi AES-GCM valid dan isi pesan berhasil didekripsi.', 'success')
            elif operation == 'encrypted_record':
                if getattr(self, '_integrity_selection', None) is not None:
                    self.integrity_dialog = IntegrityDialog(self.store, self._integrity_selection, payload['result'], self)
                    self.integrity_dialog.verified.connect(self.show_integrity_result)
                    self._integrity_selection = None
                    self.integrity_dialog.open()
                else:
                    self.ciphertext_dialog = EncryptedDataDialog(payload['result'], self)
                    self.ciphertext_dialog.open()
            elif operation == 'storage_snapshot':
                self.storage_dialog = SQLiteStorageDialog(payload['result'], self)
                self.storage_dialog.open()
            else:
                if 'refresh_error' in payload or 'post_commit_error' in payload:
                    # Do not leave stale rows actionable or encourage resaving.
                    # Re-entering this page uses the existing initialize/reload.
                    self.ready = False
                    self.populate([])
                    self.empty_state.setText('Daftar pesan belum dapat diperbarui.')
                    if 'post_commit_error' in payload:
                        self.result_panel.show_result('Pesan Sudah Disimpan', 'COMMIT berhasil, tetapi pemeriksaan lanjutan gagal. Jangan simpan ulang.', 'neutral')
                        self.result_panel.setToolTip(payload['post_commit_error'])
                    else:
                        reason = {'busy': ' karena database terkunci', 'auth': ' karena autentikasi data gagal',
                                  'corrupt': ' karena data tidak valid'}.get(payload.get('refresh_error_code'), '')
                        action = 'tersimpan' if operation == 'save' else 'dihapus'
                        title = 'Pesan Tersimpan' if operation == 'save' else 'Pesan Berhasil Dihapus'
                        caution = ' Jangan simpan ulang.' if operation == 'save' else ''
                        self.result_panel.show_result(title, f'Pesan {action}; daftar gagal diperbarui{reason}.{caution}', 'success')
                        self.result_panel.setToolTip(payload['refresh_error'])
                else:
                    self.populate(payload['rows'])
                    if operation == 'save':
                        self.result_panel.show_result('Pesan Terenkripsi & Tersimpan', 'Pesan berhasil dienkripsi menggunakan AES-256-GCM dan disimpan ke SQLite.', 'success')
                    else:
                        self.result_panel.show_result('Pesan Berhasil Dihapus', 'Hanya catatan pesan yang dipilih telah dihapus.', 'success')
        self.busy = False
        self._integrity_selection = None
        self.job = None
        self.update_controls()

    @staticmethod
    def error_title(code, fallback='Proses Gagal'):
        return {'busy': 'Database Terkunci', 'auth': 'Autentikasi Gagal',
                'corrupt': 'Data Tidak Valid'}.get(code, fallback)

    def save_message(self):
        self.start('save', self.title_input.text(), self.message_input.toPlainText())

    def open_message(self):
        message_id = self.selected_id()
        if message_id is not None:
            self.start('open', message_id)

    def view_encrypted(self):
        message_id = self.selected_id()
        if message_id is not None:
            self.start('encrypted_record', message_id)

    def test_integrity(self):
        message_id = self.selected_id()
        if message_id is not None and not self.busy:
            self._integrity_selection = message_id
            self.start('encrypted_record', message_id)

    @Slot(object)
    @session_entry
    def show_integrity_result(self, payload):
        if 'error' in payload:
            self.result_panel.show_result(self.error_title(payload.get('error_code'), 'Pemeriksaan Gagal'), payload['error'], 'error')
        else:
            statuses = {
                'unchanged': ('Verifikasi Berhasil', 'Isi pesan terpilih beserta data autentikasinya valid; bukan pemeriksaan seluruh database.', 'success'),
                'detected': ('Perubahan Terdeteksi', 'Autentikasi isi pesan terpilih gagal karena integritas data tidak valid.', 'error'),
                'format': ('Format Tidak Valid', 'Ciphertext bukan Base64 yang valid. Periksa kembali data yang dimasukkan.', 'error'),
                'authenticated_change': ('Autentikasi Berhasil', 'Ciphertext berbeda, tetapi autentikasi AES-GCM berhasil; dekripsi tidak ditolak.', 'neutral'),
            }
            self.result_panel.show_result(*statuses[payload['result']])
        self.ensureWidgetVisible(self.result_panel, 0, 12)

    @session_entry
    def delete_message(self):
        message_id = self.selected_id()
        if message_id is None:
            return
        answer = QMessageBox.question(self, 'Hapus Pesan', 'Hapus pesan yang dipilih secara permanen?',
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No, QMessageBox.StandardButton.No)
        if not session_valid(self):
            return
        if answer == QMessageBox.StandardButton.Yes:
            self.start('delete', message_id)

    def clear_inputs(self):
        self.title_input.clear()
        self.message_input.clear()
        self.title_input.setFocus()
