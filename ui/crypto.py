from .session_guard import session_job, session_entry, session_callback
"""Dua mode super enkripsi; tidak ada database atau penulisan data otomatis."""
import secrets
from PySide6.QtCore import Qt, QObject, QRunnable, QThreadPool, Signal, Slot, QRectF, QTimer
from PySide6.QtGui import QAction, QColor, QIcon, QPainter, QPen, QPixmap, QTextOption
from PySide6.QtWidgets import (
    QApplication, QCheckBox, QFrame, QHBoxLayout, QLineEdit, QPlainTextEdit,
    QPushButton, QScrollArea, QTabWidget, QVBoxLayout, QWidget, QSizePolicy,
)
from .documents import text
from .module_layout import HelpPanel, ModuleColumns, status_tone
from crypto_core.super_text import encrypt, decrypt, CryptoError


def compact(package):
    return ''.join(c for c in package if c not in ' \r\n\t')


def eye_icon():
    pixmap = QPixmap(20, 20)
    pixmap.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    painter.setPen(QPen(QColor('#526984'), 1.6))
    painter.drawEllipse(QRectF(2, 5, 16, 10))
    painter.setBrush(QColor('#526984'))
    painter.drawEllipse(QRectF(7, 7, 6, 6))
    painter.end()
    return QIcon(pixmap)


class WrappedTextEdit(QPlainTextEdit):
    def wheelEvent(self, event):
        # Wheel menggulir halaman, kecuali bidang teks dipilih dan masih bisa
        # digulir ke arah tersebut. Pada batas teks, wheel kembali ke halaman.
        bar = self.verticalScrollBar()
        delta = event.angleDelta().y() or event.pixelDelta().y()
        if (not self.hasFocus() or bar.maximum() == 0
                or delta > 0 and bar.value() == bar.minimum()
                or delta < 0 and bar.value() == bar.maximum()):
            event.ignore()
            return
        super().wheelEvent(event)


class PackageInput(WrappedTextEdit):
    """Pecah baris Base64 panjang saat ditempel; isi Base64 tidak berubah."""
    @staticmethod
    def formatted(value):
        normalized = compact(value)
        if normalized.startswith('AIJ2.') and len(normalized) > 100:
            return normalized[:5] + '\n'.join(normalized[i:i+96] for i in range(5, len(normalized), 96))
        return value

    def setPlainText(self, value):
        super().setPlainText(self.formatted(value))

    def insertFromMimeData(self, source):
        self.insertPlainText(self.formatted(source.text()))


def editor(name, placeholder, package=False):
    field = PackageInput() if package else WrappedTextEdit()
    field.setObjectName('formInput')
    field.setAccessibleName(name)
    field.setPlaceholderText(placeholder)
    field.setFixedHeight(76)
    field.setLineWrapMode(QPlainTextEdit.LineWrapMode.WidgetWidth)
    field.setWordWrapMode(QTextOption.WrapMode.WrapAnywhere)
    field.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
    field.setToolTip('Klik area teks untuk menggulir isinya. Di luar area aktif, roda mouse menggulir halaman.')
    return field


def button(caption, primary=False):
    item = QPushButton(caption)
    item.setObjectName('modulePrimary' if primary else 'moduleSecondary')
    item.setMinimumHeight(40)
    return item


class ModePage(QScrollArea):
    def __init__(self, decrypting=False):
        super().__init__()
        self.decrypting = decrypting
        self.result = None
        self.setWidgetResizable(True)
        self.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        content = QWidget()
        content.setObjectName('workspace')
        layout = QVBoxLayout(content)
        layout.setContentsMargins(0, 16, 0, 8)
        layout.setSpacing(12)
        card = QFrame()
        card.setObjectName('panel')
        form = QVBoxLayout(card)
        form.setContentsMargins(20, 20, 20, 20)
        form.setSpacing(10)
        form.addWidget(text('1. Paket ciphertext' if decrypting else '1. Pesan asli', 'fieldLabel'))
        self.source = editor('Paket ciphertext' if decrypting else 'Pesan asli',
                             'Masukkan atau tempel hasil Super Enkripsi' if decrypting else 'Masukkan pesan yang ingin dienkripsi', decrypting)
        form.addWidget(self.source)
        key_row = QHBoxLayout()
        key_row.setSpacing(16)
        self.vig_key = QLineEdit()
        self.vig_key.setMaxLength(256)
        self.vig_key.setPlaceholderText('Masukkan kunci Vigenère (A–Z)')
        self.aes_password = QLineEdit()
        self.aes_password.setEchoMode(QLineEdit.EchoMode.Password)
        self.aes_password.setMaxLength(1024)
        self.aes_password.setPlaceholderText('Masukkan kata sandi AES')
        self.aes_password.setToolTip('Minimal 8 karakter. Gunakan ikon mata, pilih teks, lalu Ctrl+C untuk menyalin bila diperlukan.')
        self.eye = QAction(eye_icon(), 'Tampilkan Kata Sandi AES', self.aes_password)
        self.eye.setCheckable(True)
        self.eye.toggled.connect(self.toggle_password)
        self.aes_password.addAction(self.eye, QLineEdit.ActionPosition.TrailingPosition)
        for caption, field in (('Kunci Vigenère', self.vig_key), ('Kata Sandi AES', self.aes_password)):
            column = QVBoxLayout()
            column.setSpacing(6)
            caption_label = text(caption, 'fieldLabel')
            caption_label.setBuddy(field)
            column.addWidget(caption_label)
            field.setObjectName('formInput')
            field.setAccessibleName(caption)
            field.setMinimumWidth(80)
            field.setMinimumHeight(40)
            column.addWidget(field)
            key_row.addLayout(column, 1)
        form.addLayout(key_row)
        actions = QHBoxLayout()
        actions.setSpacing(12)
        self.run_button = button('Dekripsi' if decrypting else 'Enkripsi', True)
        self.clear_button = button('Bersihkan')
        actions.addWidget(self.run_button)
        actions.addStretch()
        if not decrypting:
            self.generate_button = button('Generate')
            self.generate_button.setToolTip('Buat Kata Sandi AES acak yang kuat. Kunci Vigenère tetap diisi manual.')
            self.generate_button.clicked.connect(self.generate_password)
            actions.addWidget(self.generate_button)
        form.addLayout(actions)
        self.status = text('', 'small', True)
        self.status.setMinimumHeight(32)
        form.addWidget(self.status)
        form.addWidget(text('2. Hasil dekripsi AES (ciphertext Vigenère)' if decrypting
                            else '2. Hasil Enkripsi Vigenère Cipher', 'fieldLabel', True))
        self.classical = editor('Hasil tahap kedua', 'Belum ada hasil.')
        self.classical.setReadOnly(True)
        self.classical.setUndoRedoEnabled(False)
        self.classical.setFixedHeight(64)
        form.addWidget(self.classical)
        form.addWidget(text('3. Hasil dekripsi Vigenère (plaintext)' if decrypting
                            else '3. Hasil Akhir Super Enkripsi (AES-256-GCM)', 'fieldLabel', True))
        self.output = editor('Plaintext hasil dekripsi' if decrypting else 'Paket akhir super enkripsi', 'Belum ada hasil.', not decrypting)
        self.output.setReadOnly(True)
        self.output.setUndoRedoEnabled(False)
        self.output.setFixedHeight(76)
        form.addWidget(self.output)
        if decrypting:
            self.use_reference = QCheckBox('Masukkan pesan asli untuk pembanding')
            self.use_reference.setToolTip('Aktifkan hanya jika Anda memiliki pesan asli yang benar. Mendukung pesan kosong.')
            form.addWidget(self.use_reference)
            self.reference_input = editor('Pesan asli pembanding', 'Tempel pesan asli yang Anda ketahui benar…')
            self.reference_input.hide()
            form.addWidget(self.reference_input)
            self.use_reference.toggled.connect(self.reference_input.setVisible)
            self.test_button = button('Uji Hasil',True)
            self.test_button.setEnabled(False)
            form.addWidget(self.test_button, 0, Qt.AlignmentFlag.AlignLeft)
            self.verification_panel = QFrame()
            self.verification_panel.setObjectName('textVerification')
            self.verification_panel.setFixedHeight(96)
            self.verification_panel.setMinimumWidth(0)
            self.verification_panel.setSizePolicy(QSizePolicy.Policy.Ignored,QSizePolicy.Policy.Fixed)
            self.verification_panel.setStyleSheet("""
                QFrame#textVerification {background:#F5F8FC;border:1px solid #DCE5F0;border-radius:8px;}
                QFrame#textVerification[state="success"] {background:#EFF8F2;border-color:#A9CFB7;}
                QFrame#textVerification[state="error"], QFrame#textVerification[state="mismatch"] {background:#FFF4F3;border-color:#E4B7B0;}
            """)
            verification = QVBoxLayout(self.verification_panel)
            verification.setContentsMargins(14,12,14,12);verification.setSpacing(6)
            verification.setAlignment(Qt.AlignmentFlag.AlignVCenter)
            self.verification_title=text('Belum Diuji','fieldLabel',True)
            self.verification_description=text('Jalankan pemeriksaan untuk melihat hasil.','small',True)
            for label in (self.verification_title,self.verification_description):
                label.setAlignment(Qt.AlignmentFlag.AlignHCenter | Qt.AlignmentFlag.AlignVCenter)
                label.setMinimumWidth(0)
                label.setSizePolicy(QSizePolicy.Policy.Ignored,QSizePolicy.Policy.Preferred)
                verification.addWidget(label)
            # Retain separate verification facts for existing controller/tests,
            # while the visible panel contains only the two concise labels.
            self.auth_status=text('Autentikasi AES-GCM: Belum diperiksa.','small',True)
            self.recovery_status=text('Kesesuaian plaintext: belum dipastikan.','small',True)
            self.test_status=text('Jalankan pemeriksaan untuk melihat hasil.','small',True)
            for label in (self.auth_status,self.recovery_status,self.test_status):
                label.setParent(self.verification_panel);label.hide()
            form.addWidget(self.verification_panel)
            self.verification_state='idle'
        else:
            self.copy_button = button('Salin Ciphertext')
            self.copy_button.setEnabled(False)
            form.addWidget(self.copy_button, 0, Qt.AlignmentFlag.AlignLeft)
        form.addSpacing(8)
        form.addWidget(self.clear_button,0,Qt.AlignmentFlag.AlignRight)
        self.help=HelpPanel(
            '1. Masukkan paket dan kedua kunci.\n2. Jalankan Dekripsi.\n3. Uji Hasil dengan pesan asli sebagai pembanding.' if decrypting else
            '1. Isi pesan dan Kunci Vigenère.\n2. Isi atau Generate Kata Sandi AES.\n3. Enkripsi, lalu salin paket hasil.',
            'Autentikasi AES tidak membuktikan kunci Vigenère benar. Gunakan pembanding asli untuk memastikan kesamaan pesan.' if decrypting else
            'Vigenère → AES-256-GCM. Hasil tahap pertama diteruskan otomatis; paket akhir dapat disalin untuk dekripsi.\nHuruf besar/kecil tetap; karakter di luar A–Z/a–z tidak diubah.')
        if decrypting:
            self.help.summary.hide()
        self.columns=ModuleColumns(card,self.help)
        layout.addWidget(self.columns)
        layout.addStretch()
        self.setWidget(content)
        self.columns.bind_viewport(self.viewport())

    def set_verification(self,state,title,auth,recovery,reason):
        self.verification_state=state
        title = {'success':'Pengujian Berhasil','mismatch':'Pengujian Gagal',
                 'unavailable':'Belum Dapat Diverifikasi','error':'Dekripsi Gagal',
                 'idle':'Belum Diuji','pending':'Sedang Memeriksa'}[state]
        descriptions = {
            'success':'Autentikasi AES-GCM valid dan hasil dekripsi identik dengan pesan asli.',
            'mismatch':'Pesan pembanding tidak sesuai dengan hasil dekripsi. Periksa kembali teks yang dimasukkan.',
            'unavailable':('Dekripsi berhasil, tetapi pesan asli belum tersedia sebagai pembanding.'
                           if auth=='Autentikasi AES-GCM: Valid.' else 'Pesan asli belum tersedia sebagai pembanding.'),
            'error':('Dekripsi tidak berhasil karena autentikasi AES-GCM tidak valid.'
                     if reason.startswith('Autentikasi gagal') else reason),
            'idle':'Jalankan Uji Hasil untuk memeriksa kesesuaian pesan.',
            'pending':'Dekripsi dan kesesuaian pesan sedang diperiksa.'}
        self.verification_title.setText(title)
        self.verification_description.setText(descriptions[state])
        self.auth_status.setText(auth);self.recovery_status.setText(recovery);self.test_status.setText(reason)
        tone='success' if state=='success' else 'error' if state in ('error','mismatch') else 'neutral'
        for label in (self.verification_title,self.verification_description):status_tone(label,tone)
        status_tone(self.auth_status,'success' if auth=='Autentikasi AES-GCM: Valid.' else 'neutral')
        status_tone(self.recovery_status,tone)
        self.verification_panel.setProperty('state',state)
        self.verification_panel.style().unpolish(self.verification_panel)
        self.verification_panel.style().polish(self.verification_panel)

    def reveal_verification(self):
        QTimer.singleShot(0,lambda:self.ensureWidgetVisible(self.verification_panel,0,8))

    def toggle_password(self, visible):
        self.aes_password.setEchoMode(QLineEdit.EchoMode.Normal if visible else QLineEdit.EchoMode.Password)
        self.eye.setText('Sembunyikan Kata Sandi AES' if visible else 'Tampilkan Kata Sandi AES')

    def generate_password(self):
        self.aes_password.setText(secrets.token_urlsafe(24))
        self.eye.setChecked(False)
        self.aes_password.setFocus()
        self.aes_password.selectAll()

    @staticmethod
    def display_result(field, value):
        field.setPlainText(value)
        field.setPlaceholderText('(Pesan kosong)' if not value else 'Belum ada hasil.')
        field.verticalScrollBar().setValue(0)


class JobSignals(QObject):
    done = Signal(object)


@session_job
class CryptoJob(QRunnable):
    def __init__(self, operation, source, key, password, reference=None):
        super().__init__()
        self.operation, self.source, self.key, self.password, self.reference = operation, source, key, password, reference
        self.signals = JobSignals()

    @Slot()
    def run(self):
        try:
            result = (encrypt if self.operation == 'encrypt' else decrypt)(self.source, self.key, self.password)
            if self.operation == 'test':
                result['match'] = result['plaintext'] == self.reference if self.reference is not None else None
            payload = {'operation': self.operation, 'result': result}
        except CryptoError as error:
            payload = {'operation': self.operation, 'error': str(error)}
        except Exception:
            payload = {'operation': self.operation, 'error': 'Proses gagal. Periksa input dan sumber daya komputer.'}
        self.source = self.key = self.password = self.reference = None
        self.signals.done.emit(payload)


class CryptoPage(QWidget):
    def __init__(self):
        super().__init__()
        self.pool = QThreadPool(self)
        self.pool.setMaxThreadCount(1)
        self.busy = False
        self.reference = None
        self.setObjectName('workspace')
        outer = QVBoxLayout(self)
        outer.setContentsMargins(32, 32, 32, 24)
        outer.setSpacing(12)
        outer.addWidget(text('Modul Kriptografi', 'pageTitle'))
        self.tabs = QTabWidget()
        self.tabs.setObjectName('cryptoTabs')
        self.tabs.setDocumentMode(True)
        self.tabs.setUsesScrollButtons(True)
        module = QWidget()
        module.setObjectName('workspace')
        body = QVBoxLayout(module)
        body.setContentsMargins(0, 12, 0, 0)
        body.setSpacing(10)
        self.modes = QTabWidget()
        self.modes.setObjectName('cryptoModes')
        self.modes.setDocumentMode(True)
        self.encryption = ModePage()
        self.decryption = ModePage(True)
        self.modes.addTab(self.encryption, 'Enkripsi')
        self.modes.addTab(self.decryption, 'Dekripsi')
        body.addWidget(self.modes)
        self.tabs.addTab(module, 'Super Enkripsi Teks')
        from .file_crypto import FileCryptoPage
        self.file_page = FileCryptoPage()
        self.tabs.addTab(self.file_page, 'Enkripsi File')
        from .database import DatabasePage
        self.database_page = DatabasePage()
        self.tabs.addTab(self.database_page, 'Enkripsi Database')
        from .steganography import SteganographyPage
        self.stego_page = SteganographyPage()
        self.tabs.addTab(self.stego_page, 'Steganografi')
        from .blockchain import BlockchainPage
        self.blockchain_page = BlockchainPage()
        self.tabs.addTab(self.blockchain_page, 'Blockchain')
        self.tabs.currentChanged.connect(lambda index:self.blockchain_page.open_store() if index==4 else None)
        outer.addWidget(self.tabs, 1)
        self.revisions={self.encryption:0,self.decryption:0}
        self._writing_outputs=False
        for mode in (self.encryption, self.decryption):
            for field in (mode.source, mode.vig_key, mode.aes_password):
                field.textChanged.connect(lambda *args, m=mode: self.invalidate(m))
            mode.clear_button.clicked.connect(lambda checked=False, m=mode: self.clear(m))
        self.encryption.run_button.clicked.connect(lambda: self.start('encrypt'))
        self.encryption.copy_button.clicked.connect(self.copy_ciphertext)
        self.decryption.run_button.clicked.connect(lambda: self.start('decrypt'))
        self.decryption.test_button.clicked.connect(lambda: self.start('test'))
        self.decryption.use_reference.toggled.connect(self.reference_changed)
        self.decryption.reference_input.textChanged.connect(self.reference_changed)
        self.decryption.output.textChanged.connect(self.output_changed)
        self.reset_comparison()

    @property
    def process_status(self):
        return self.modes.currentWidget().status

    def get_reference(self):
        mode = self.decryption
        if mode.use_reference.isChecked():
            return mode.reference_input.toPlainText()
        if self.reference and compact(mode.source.toPlainText()) == self.reference['package']:
            return self.reference['plaintext']
        return None

    def reference_changed(self,*args):
        self.revisions[self.decryption]+=1
        self.reset_comparison()

    def output_changed(self):
        if not self._writing_outputs:
            self.revisions[self.decryption]+=1
            self.decryption.result=None
            self.reset_comparison()

    def reset_comparison(self):
        mode = self.decryption
        if mode.result is not None:
            mode.result.pop('match',None)
            mode.status.setText('Dekripsi selesai. Gunakan Uji Hasil untuk memeriksa kesamaan pesan.')
        available = self.get_reference() is not None
        auth='Autentikasi AES-GCM: Valid.' if mode.result is not None else 'Autentikasi AES-GCM: Belum diperiksa.'
        mode.set_verification('idle' if available else 'unavailable',
            'Belum Diuji' if available else 'Belum Dapat Diverifikasi',auth,
            'Kesesuaian plaintext: belum dipastikan.',
            'Pembanding tersedia. Klik Uji Hasil untuk membandingkan pesan.' if available else 'Plaintext asli sebagai pembanding tidak tersedia.')
        mode.help.summary.setText('Dekripsi selesai; kesamaan data belum dipastikan.' if mode.result is not None else 'Belum ada hasil dekripsi.')
        status_tone(mode.help.summary)
        mode.test_button.setEnabled(not self.busy)

    def invalidate(self, mode):
        self.revisions[mode]+=1
        mode.result = None
        self._writing_outputs=True
        try:
            for field in (mode.classical, mode.output):
                field.clear();field.setPlaceholderText('Belum ada hasil.')
        finally:self._writing_outputs=False
        mode.status.setText('Jalankan ulang setelah mengubah input atau kunci.')
        status_tone(mode.help.summary)
        if not mode.decrypting:
            self.reference = None
            self.revisions[self.decryption]+=1
            mode.copy_button.setEnabled(False)
            mode.help.summary.setText('Belum ada hasil enkripsi.')
        self.reset_comparison()

    def clear(self, mode):
        if self.busy:
            return
        mode.source.clear()
        mode.vig_key.clear()
        mode.aes_password.clear()
        mode.eye.setChecked(False)
        if mode.decrypting:
            mode.reference_input.clear()
            mode.use_reference.setChecked(False)
        self.invalidate(mode)
        mode.status.setText('Isian dan hasil mode ini dibersihkan; clipboard Windows tidak dihapus.')
        mode.verticalScrollBar().setValue(0)

    def set_busy(self, busy):
        self.busy = busy
        self.modes.tabBar().setEnabled(not busy)
        for mode in (self.encryption, self.decryption):
            for control in (mode.source, mode.vig_key, mode.aes_password, mode.run_button, mode.clear_button):
                control.setEnabled(not busy)
        self.encryption.copy_button.setEnabled(not busy and self.encryption.result is not None)
        self.encryption.generate_button.setEnabled(not busy)
        self.decryption.use_reference.setEnabled(not busy)
        self.decryption.reference_input.setEnabled(not busy)
        self.decryption.test_button.setEnabled(not busy)

    @session_entry
    def start(self, operation):
        if self.busy:
            return
        mode = self.encryption if operation == 'encrypt' else self.decryption
        reference = self.get_reference() if operation == 'test' else None
        self.invalidate(mode)
        source = mode.source.toPlainText()
        self.original_snapshot = source if operation == 'encrypt' else None
        self.active_credentials = (mode.vig_key.text(),mode.aes_password.text()) if operation=='encrypt' else None
        self.active_mode = mode
        self.active_revision=self.revisions[mode]
        self.set_busy(True)
        mode.status.setText('Sedang mengenkripsi…' if operation == 'encrypt' else 'Sedang memeriksa AES dan mendekripsi…')
        mode.help.summary.setText('Sedang memproses…')
        if mode.decrypting:
            mode.set_verification('pending','Sedang Memeriksa','Autentikasi AES-GCM: Sedang diperiksa.',
                'Kesesuaian plaintext: Belum diperiksa.','Menjalankan dekripsi dan pemeriksaan hasil nyata.')
            mode.reveal_verification()
        self.job = CryptoJob(operation, source, mode.vig_key.text(), mode.aes_password.text(), reference)
        self.job.signals.done.connect(session_callback(self.completed, self.job.session))
        self.pool.start(self.job)

    @Slot(object)
    @session_entry
    def completed(self, payload):
        mode = self.active_mode
        if self.revisions[mode]!=self.active_revision:
            mode.result=None
            mode.status.setText('Input berubah selama proses. Jalankan ulang pemeriksaan.')
            self.reset_comparison()
        elif 'error' in payload:
            mode.status.setText(payload['error'])
            mode.help.summary.setText('Dekripsi gagal.' if mode.decrypting else 'Enkripsi gagal.')
            status_tone(mode.help.summary,'error')
            if mode.decrypting:
                mode.set_verification('error','Dekripsi Gagal','Autentikasi AES-GCM: Belum terverifikasi.',
                    'Kesesuaian plaintext: Belum diperiksa.',payload['error'])
        else:
            result = payload['result']
            mode.result = result
            self._writing_outputs=True
            try:
                ModePage.display_result(mode.classical, result['vigenere'])
                ModePage.display_result(mode.output, result['package'] if not mode.decrypting else result['plaintext'])
            finally:self._writing_outputs=False
            if not mode.decrypting:
                self.reference = {'package': compact(result['package']), 'plaintext': self.original_snapshot}
                self.decryption.vig_key.setText(self.active_credentials[0])
                self.decryption.aes_password.setText(self.active_credentials[1])
                self.decryption.eye.setChecked(False)
                mode.status.setText('Enkripsi selesai: Vigenère → AES-256-GCM. Salin paket lengkap untuk dekripsi.')
                mode.help.summary.setText('Enkripsi berhasil. Paket siap disalin.')
                status_tone(mode.help.summary,'success')
                self.reset_comparison()
            elif payload['operation'] == 'test':
                match=result['match']
                if match is None:
                    mode.set_verification('unavailable','Belum Dapat Diverifikasi','Autentikasi AES-GCM: Valid.',
                        'Kesesuaian plaintext: belum dipastikan.','Plaintext asli sebagai pembanding tidak tersedia.')
                    mode.status.setText('Dekripsi berhasil; kesesuaian plaintext belum dapat diverifikasi.')
                else:
                    mode.set_verification('success' if match else 'mismatch',
                        'Pengujian Berhasil' if match else 'Pengujian Gagal','Autentikasi AES-GCM: Valid.',
                        'Kesesuaian plaintext: Identik.' if match else 'Kesesuaian plaintext: Tidak identik.',
                        'Hasil dekripsi sama dengan plaintext asli.' if match else 'Hasil dekripsi berbeda dengan plaintext pembanding.')
                    mode.status.setText('Dekripsi berhasil — hasil identik dengan data asli.' if match else 'Autentikasi AES berhasil, tetapi hasil berbeda dari data asli.')
                    mode.help.summary.setText('Dekripsi berhasil.' if match else 'Hasil dekripsi berbeda dari data asli.')
            else:
                self.reset_comparison()
        self.original_snapshot = None
        self.active_credentials = None
        self.set_busy(False)
        self.job = None
        if mode.decrypting:mode.reveal_verification()

    @session_entry
    def copy_ciphertext(self):
        if self.encryption.result and not self.busy:
            QApplication.clipboard().setText(self.encryption.result['package'])
            self.encryption.status.setText('Paket lengkap disalin ke clipboard Windows.')
