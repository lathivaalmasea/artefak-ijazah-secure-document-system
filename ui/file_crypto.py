from .session_guard import session_job, session_entry, session_callback, session_valid
"""Enkripsi File mandiri dengan dialog Windows, worker, dan penyimpanan eksplisit."""
import threading
import hmac
import sys
from pathlib import Path

from PySide6.QtCore import Qt, QObject, QRunnable, QThreadPool, Signal, Slot, QStandardPaths, QSize
from PySide6.QtGui import QAction, QPainter, QTextOption
from PySide6.QtWidgets import (
    QLabel, QFrame, QFileDialog, QHBoxLayout, QBoxLayout, QGridLayout, QLineEdit, QProgressBar, QScrollArea,
    QSizePolicy, QTabWidget, QVBoxLayout, QWidget, QTextEdit, QFormLayout,
)
from .documents import text
from .crypto import button, eye_icon
from .module_layout import HelpPanel, ModuleColumns, TechnicalDetails, status_tone
from crypto_core.file_keys import valid_password
from crypto_core.file_crypto import (
    FileCryptoError, FileIntegrityError, OperationCancelled, EncryptedFile, inspect_file,
    encrypt_file_auto, decrypt_file, save_result, detect_key_mode, MEDIA_TYPES,
)


def results_root():
    # Source build: beside main.py. Frozen build: stable, writable per-user data,
    # never sys._MEIPASS or the executable extraction directory.
    if getattr(sys, 'frozen', False):
        base = QStandardPaths.writableLocation(QStandardPaths.StandardLocation.GenericDataLocation)
        if not base:
            raise FileCryptoError('Lokasi data aplikasi pengguna tidak tersedia.')
        return Path(base) / 'Artefak Ijazah' / 'Hasil'
    return Path(__file__).resolve().parents[1] / 'Hasil'


def result_folder(decrypting=False):
    root = results_root()
    try:
        for name in ('File Terenkripsi', 'File Didekripsi'):
            (root / name).mkdir(parents=True, exist_ok=True)
    except OSError:
        raise FileCryptoError('Folder Hasil tidak dapat dibuat atau diakses.') from None
    return root / ('File Didekripsi' if decrypting else 'File Terenkripsi')


class StableLabel(QLabel):
    """Fixed line budget; full value remains available through tooltip/text()."""
    def __init__(self, value='', lines=1):
        super().__init__()
        self.lines = lines
        self.setObjectName('small')
        self.setMinimumWidth(0)
        self.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Fixed)
        self.setFixedHeight(self.fontMetrics().lineSpacing() * lines + 4)
        self.setText(value)

    def setText(self, value):
        super().setText(value)
        self.setToolTip(value)

    def sizeHint(self):
        return QSize(80, self.height())

    def minimumSizeHint(self):
        return QSize(0, self.height())

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setPen(self.palette().windowText().color())
        metrics = self.fontMetrics()
        rows = self.text().splitlines()
        if len(rows) > self.lines:
            rows = rows[:self.lines-1] + [' '.join(rows[self.lines-1:])]
        rows = rows[:self.lines]
        text_height = len(rows) * metrics.lineSpacing()
        top = (self.height() - text_height) / 2
        for index, row in enumerate(rows):
            line = metrics.elidedText(row, Qt.TextElideMode.ElideMiddle, max(0,self.width()))
            painter.drawText(0, round(top + metrics.ascent() + index*metrics.lineSpacing()), line)


def size_text(size):
    return f'{size:,} byte ({size/1024:.1f} KiB)'.replace(',', '.')


def safe_label(value, style='small'):
    item = text(value,style,True)
    item.setMinimumWidth(0)
    item.setSizePolicy(QSizePolicy.Policy.Ignored,QSizePolicy.Policy.Preferred)
    return item


def readable_hash(digest):
    return ' '.join(digest[i:i+8] for i in range(0,len(digest),8))


class ActionStatusPanel(QWidget):
    """Keep actions beside results when space permits; stack on narrow windows."""
    def resizeEvent(self, event):
        super().resizeEvent(event)
        wide = event.size().width() >= 470
        self.layout().setDirection(QBoxLayout.Direction.LeftToRight if wide else QBoxLayout.Direction.TopToBottom)
        actions = self.layout().itemAt(0).widget()
        width = min(220, int(event.size().width() * .43)) if wide else event.size().width()
        actions.setFixedWidth(width)


def hash_comparison(reference, digest):
    valid = lambda value: isinstance(value,str) and len(value)==64 and all(c in '0123456789abcdef' for c in value)
    if not valid(reference) or not valid(digest):
        return 'unavailable'
    return 'matched' if hmac.compare_digest(reference,digest) else 'mismatch'


def integrity_failure(mode):
    message=mode.status.text() or mode.selection_status.text()
    if 'SHA-256 file tidak sesuai' in message:
        return ('Verifikasi Gagal','SHA-256 hasil dekripsi berbeda dari referensi file asli; hasil ditolak.','error','Tidak Identik','Berhasil; pemeriksaan SHA-256 gagal.')
    if 'Autentikasi gagal:' in message:
        return ('Verifikasi Gagal','Autentikasi atau integritas ciphertext gagal; dekripsi ditolak.','error','Belum Dapat Dibandingkan','Gagal; dekripsi ditolak.')
    if 'Metadata file terlindungi tidak lengkap' in message or 'Referensi SHA-256 tidak valid' in message:
        return ('Belum Dapat Diverifikasi','Referensi SHA-256 tidak lengkap atau tidak valid; hasil tidak ditampilkan.','neutral','Belum Dapat Dibandingkan','Berhasil; metadata referensi tidak memadai.')
    return ('Verifikasi Gagal','File atau kunci tidak dapat diproses; pemeriksaan integritas belum dapat diselesaikan.','error','Belum Dapat Dibandingkan','Belum dapat dipastikan.')


def integrity_detail_rows(mode):
    result=mode.result
    name=Path(mode.selected).name if mode.selected is not None else 'Belum tersedia'
    original=decrypted='Belum tersedia';comparison='Belum Dapat Dibandingkan';authentication='Belum diperiksa.'
    if isinstance(result,EncryptedFile):
        name=result.source.name;original=result.original_sha256;authentication='Berhasil pada pemeriksaan ulang paket enkripsi.'
    elif result is not None and mode.decrypting:
        name=result.name;original=result.reference_sha256 or 'Belum tersedia';decrypted=result.sha256
        state=hash_comparison(result.reference_sha256,result.sha256)
        comparison='Identik' if state=='matched' else 'Tidak Identik' if state=='mismatch' else 'Belum Dapat Dibandingkan'
        authentication='Berhasil; hasil dikembalikan setelah autentikasi ciphertext.'
    elif mode.process_state=='Gagal':
        _,_,_,comparison,authentication=integrity_failure(mode)
    rows=[('Nama file',name),('Algoritma enkripsi','ChaCha20-Poly1305'),('Algoritma hash','SHA-256'),
          ('SHA-256 File Asli',original),('SHA-256 Hasil Dekripsi',decrypted),
          ('Hasil Perbandingan',comparison),('Status autentikasi ciphertext',authentication)]
    if mode.process_state=='Gagal':rows.append(('Keterangan pemeriksaan',mode.status.text() or mode.selection_status.text()))
    return rows


class FileTechnicalDetails(TechnicalDetails):
    """Existing details dialog with full, wrapped, copyable SHA-256 values."""
    def __init__(self,parent):
        super().__init__(parent);self.hash_views={}

    def set_rows(self,rows):
        for field in self.hash_views.values():field.clear()
        self.hash_views={}
        super().set_rows(rows)
        for index,(name,value) in enumerate(self.rows):
            if name not in ('SHA-256 File Asli','SHA-256 Hasil Dekripsi') or hash_comparison(value,value)=='unavailable':continue
            old=self.form.itemAt(index,QFormLayout.ItemRole.FieldRole).widget()
            self.form.removeWidget(old);old.deleteLater()
            field=QTextEdit();field.setReadOnly(True);field.setMinimumWidth(220);field.setSizePolicy(QSizePolicy.Policy.Ignored,QSizePolicy.Policy.Fixed)
            field.setWordWrapMode(QTextOption.WrapMode.WrapAnywhere);field.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
            field.setStyleSheet('QTextEdit{background:#F5F8FC;border:1px solid #DCE5F0;border-radius:6px;font-size:12px;padding:4px;}')
            field.setAccessibleName(name);field.document().setDocumentMargin(4)
            field.document().documentLayout().documentSizeChanged.connect(lambda size,f=field:f.setFixedHeight(max(40,min(96,int(size.height()+11)))))
            field.setPlainText(str(value));field.setToolTip(str(value));self.form.setWidget(index,QFormLayout.ItemRole.FieldRole,field);self.hash_views[name]=field


class FileIntegrityPanel(QFrame):
    """Two labels only; reuse the existing result component shared by modules."""
    def __init__(self):
        super().__init__()
        from .blockchain import ResultPanel
        self.setMinimumWidth(0);self.setFixedHeight(96);self.setSizePolicy(QSizePolicy.Policy.Ignored,QSizePolicy.Policy.Fixed)
        layout=QVBoxLayout(self);layout.setContentsMargins(0,0,0,0)
        self.result_panel=ResultPanel(self);layout.addWidget(self.result_panel)
        self.indicator=self.result_panel.title;self.description=self.result_panel.description

    def render(self,mode):
        result=mode.result;title='Belum Diverifikasi';tone='neutral';description='Jalankan dekripsi untuk memeriksa integritas file.'
        if isinstance(result,EncryptedFile):
            description='Jalankan dekripsi untuk membandingkan hasil dengan referensi file asli.'
        elif result is not None and mode.decrypting:
            state=hash_comparison(result.reference_sha256,result.sha256)
            if state=='matched':
                title='Verifikasi Berhasil';tone='success';description='Integritas file terverifikasi. SHA-256 hasil dekripsi identik dengan referensi file asli.'
            elif state=='mismatch':
                title='Verifikasi Gagal';tone='error';description='SHA-256 hasil dekripsi berbeda dari referensi file asli.'
            else:
                title='Belum Dapat Diverifikasi';description='Referensi SHA-256 tidak tersedia; kesesuaian file belum dapat diperiksa.'
        elif mode.process_state=='Gagal' or (mode.decrypting and mode.selected is None and mode.selection_status.text()):
            title,description,tone,_,_=integrity_failure(mode)
        self.result_panel.show_result(title,description,tone)


class FileMode(QScrollArea):
    def __init__(self, decrypting=False):
        super().__init__()
        self.decrypting = decrypting
        self.selected = None
        self.result = None
        self.receipt = None
        self.key_mode = 'windows-dpapi-user'
        self.process_state = 'Belum dijalankan'
        self.integrity_state = 'Belum diperiksa'
        self.setWidgetResizable(True)
        self.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOn)
        self.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        content = QWidget()
        content.setObjectName('workspace')
        layout = QVBoxLayout(content)
        layout.setContentsMargins(0,16,0,8)
        layout.setSpacing(12)
        card = QFrame()
        card.setObjectName('panel')
        card.setMinimumWidth(0)
        card.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        card.setStyleSheet("""
            QFrame#fileStatus { background: #F5F8FC; border: 1px solid #DCE5F0; border-radius: 10px; }
            QFrame#fileStatusRow { background: #FFFFFF; border: 1px solid #E4EAF2; border-radius: 7px; }
            QFrame#fileStatusRow QLabel { border: none; background: transparent; }
        """)
        form = QVBoxLayout(card)
        form.setContentsMargins(16,16,16,16)
        form.setSpacing(14)
        form.addWidget(text('Enkripsi File' if not decrypting else 'Dekripsi File','sectionTitle'))
        self.inner = ActionStatusPanel()
        self.inner_box = QBoxLayout(QBoxLayout.Direction.LeftToRight, self.inner)
        self.inner_box.setContentsMargins(0,0,0,0)
        self.inner_box.setSpacing(16)
        actions = QWidget()
        actions.setMinimumWidth(0)
        action_layout = QVBoxLayout(actions)
        action_layout.setContentsMargins(0,0,0,0)
        action_layout.setSpacing(10)
        action_layout.addWidget(text('1. Pilih & proses','fieldLabel'))
        self.choose_button = button('Pilih File .artefak' if decrypting else 'Pilih File')
        action_layout.addWidget(self.choose_button)
        self.legacy_fields = QWidget()
        legacy_layout = QVBoxLayout(self.legacy_fields)
        legacy_layout.setContentsMargins(0,0,0,0)
        legacy_layout.setSpacing(8)
        caption = 'Kata sandi paket lama'
        label = text(caption,'fieldLabel')
        self.password = QLineEdit()
        self.password.setObjectName('formInput')
        self.password.setAccessibleName(caption)
        self.password.setMinimumWidth(0)
        self.password.setMinimumHeight(40)
        self.password.setMaxLength(1024)
        self.password.setPlaceholderText('Minimal 10 karakter')
        self.password.setEchoMode(QLineEdit.EchoMode.Password)
        label.setBuddy(self.password)
        legacy_layout.addWidget(label)
        self.eye = QAction(eye_icon(),'Tampilkan kata sandi',self.password)
        self.eye.setCheckable(True)
        self.eye.toggled.connect(self.toggle_password)
        self.password.addAction(self.eye,QLineEdit.ActionPosition.TrailingPosition)
        legacy_layout.addWidget(self.password)
        action_layout.addWidget(self.legacy_fields)
        self.legacy_fields.hide()
        self.run_button = button('Dekripsi File' if decrypting else 'Enkripsi File',True)
        self.cancel_button = button('Hapus Pilihan')
        action_layout.addWidget(self.run_button)
        action_layout.addWidget(self.cancel_button)
        self.progress = QProgressBar()
        self.progress.setRange(0,0)
        self.progress.setTextVisible(False)
        self.progress.setFixedHeight(6)
        policy = self.progress.sizePolicy()
        policy.setRetainSizeWhenHidden(True)
        self.progress.setSizePolicy(policy)
        self.progress.hide()
        action_layout.addWidget(self.progress)
        action_layout.addSpacing(12)
        action_layout.addWidget(text('2. Simpan hasil','fieldLabel'))
        self.save_button = button('Simpan Hasil Dekripsi' if decrypting else 'Simpan File Terenkripsi',True)
        self.save_button.setEnabled(False)
        action_layout.addWidget(self.save_button)
        self.details_toggle = button('Detail Teknis')
        self.details = FileTechnicalDetails(self)
        self.details_toggle.clicked.connect(self.details.open)
        action_layout.addWidget(self.details_toggle)
        action_layout.addStretch()
        self.status_panel = QFrame()
        self.status_panel.setObjectName('fileStatus')
        status_layout = QVBoxLayout(self.status_panel)
        status_layout.setContentsMargins(12,12,12,12)
        status_layout.setSpacing(8)
        status_layout.addWidget(text('Status & hasil','fieldLabel'))
        self.status_rows = []
        caption_width = self.fontMetrics().horizontalAdvance('Penyimpanan') + 8
        def block(title, value, lines=1):
            box = QFrame()
            box.setObjectName('fileStatusRow')
            body = QGridLayout(box)
            body.setContentsMargins(10,8,10,8)
            body.setHorizontalSpacing(12)
            body.setVerticalSpacing(0)
            caption = StableLabel(title)
            caption.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)
            caption.setFixedWidth(caption_width)
            body.setColumnMinimumWidth(0, caption_width)
            body.setColumnStretch(0, 0)
            body.setColumnStretch(1, 1)
            body.addWidget(caption, 0, 0, Qt.AlignmentFlag.AlignVCenter)
            values = QWidget()
            values.setMinimumWidth(0)
            values.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
            values_layout = QVBoxLayout(values)
            values_layout.setContentsMargins(0,0,0,0)
            values_layout.setSpacing(2)
            values_layout.setAlignment(Qt.AlignmentFlag.AlignVCenter)
            label = StableLabel(value, lines)
            values_layout.addWidget(label)
            body.addWidget(values, 0, 1, Qt.AlignmentFlag.AlignVCenter)
            self.status_rows.append((caption, label, box))
            status_layout.addWidget(box)
            return label
        self.info = block('Paket Sumber' if decrypting else 'File Sumber',
                          'Belum memilih paket.' if decrypting else 'Belum memilih file.', 1)
        self.selection_status = StableLabel('', 1)
        self.info.parentWidget().layout().addWidget(self.selection_status)
        self.process_label = block('Proses', 'Belum dijalankan')
        self.status = StableLabel('', 1)
        self.process_label.parentWidget().layout().addWidget(self.status)
        for primary, secondary in ((self.info,self.selection_status),(self.process_label,self.status)):
            primary.parentWidget().setFixedHeight(primary.height()+secondary.height()+2)
        self.summary = block('Hasil', 'Belum ada hasil.', 2)
        self.summary.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.integrity_label = block('Integritas', 'Belum diperiksa') if decrypting else safe_label('Belum diperiksa')
        self.saved_label = block('Penyimpanan', 'Belum disimpan')
        self.location = block('Lokasi', 'Belum tersedia')
        self.location_box = self.location.parentWidget().parentWidget()

        status_layout.addStretch()
        self.mechanism = safe_label('Kunci otomatis dilindungi Windows DPAPI pada akun/profil ini.')
        self.inner_box.addWidget(actions, 0, Qt.AlignmentFlag.AlignTop)
        self.inner_box.addWidget(self.status_panel, 1, Qt.AlignmentFlag.AlignTop)
        form.addWidget(self.inner)
        self.integrity_panel=FileIntegrityPanel();form.addWidget(self.integrity_panel)
        self.help=HelpPanel('1. Pilih paket .artefak.\n2. Dekripsi dan periksa integritas.\n3. Simpan file hasil ke nama baru.' if decrypting else
                            '1. Pilih dokumen atau audio.\n2. Jalankan Enkripsi File.\n3. Simpan paket .artefak.',
                            'File maksimal 10 MiB. DPAPI terikat akun/profil Windows; pemulihan lintas komputer belum tersedia.')
        self.help.statuses.addWidget(self.mechanism)
        self.help.summary.hide()
        self.columns=ModuleColumns(card,self.help)
        layout.addWidget(self.columns)
        layout.addStretch()
        self.setWidget(content)
        self.columns.bind_viewport(self.viewport())

    def toggle_password(self, visible):
        self.password.setEchoMode(QLineEdit.EchoMode.Normal if visible else QLineEdit.EchoMode.Password)
        self.eye.setText('Sembunyikan kata sandi' if visible else 'Tampilkan kata sandi')


class FileSignals(QObject):
    progress = Signal(str)
    done = Signal(object)


@session_job
class FileJob(QRunnable):
    def __init__(self, operation, path, password=None, result=None):
        super().__init__()
        self.operation,self.path,self.password,self.result = operation,path,password,result
        self.cancel = threading.Event()
        self.signals = FileSignals()

    @Slot()
    def run(self):
        try:
            options = {'cancel':self.cancel,'notify':self.signals.progress.emit}
            if self.operation=='save':
                result = save_result(self.result,self.path,**options)
            else:
                result = decrypt_file(self.path,self.password,**options) if self.operation=='decrypt' else encrypt_file_auto(self.path,**options)
            payload = {'operation':self.operation,'result':result}
        except OperationCancelled as error:
            payload = {'operation':self.operation,'cancelled':str(error)}
        except FileCryptoError as error:
            payload = {'operation':self.operation,'error':str(error),'integrity_failed':isinstance(error,FileIntegrityError)}
        except Exception:
            payload = {'operation':self.operation,'error':'Proses gagal. Periksa file, akses, dan sumber daya komputer.'}
        self.password = self.result = None
        self.signals.done.emit(payload)


class FileCryptoPage(QWidget):
    def __init__(self):
        super().__init__()
        self.setObjectName('workspace')
        self.busy = False
        self.pool = QThreadPool(self)
        self.pool.setMaxThreadCount(1)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0,12,0,0)
        layout.setSpacing(10)
        self.modes = QTabWidget()
        self.modes.setObjectName('cryptoModes')
        self.modes.setDocumentMode(True)
        self.encryption = FileMode()
        self.decryption = FileMode(True)
        self.modes.addTab(self.encryption,'Enkripsi')
        self.modes.addTab(self.decryption,'Dekripsi')
        layout.addWidget(self.modes,1)
        for mode in (self.encryption,self.decryption):
            mode.choose_button.clicked.connect(lambda checked=False,m=mode:self.choose(m))
            mode.password.textChanged.connect(lambda value,m=mode:self.input_changed(m))
            mode.run_button.clicked.connect(lambda checked=False,m=mode:self.start(m))
            mode.cancel_button.clicked.connect(lambda checked=False,m=mode:self.cancel(m))
            mode.save_button.clicked.connect(lambda checked=False,m=mode:self.save(m))
        self.refresh()

    @property
    def process_status(self):
        return self.modes.currentWidget().status

    def refresh(self):
        self.modes.tabBar().setEnabled(not self.busy)
        for mode in (self.encryption,self.decryption):
            mode.choose_button.setEnabled(not self.busy)
            mode.password.setEnabled(not self.busy)
            mode.eye.setEnabled(not self.busy)
            ready = mode.key_mode!='password' or valid_password(mode.password.text())
            mode.run_button.setEnabled(not self.busy and mode.selected is not None and ready)
            mode.save_button.setEnabled(not self.busy and mode.result is not None and mode.receipt is None)
            mode.save_button.setText('Tersimpan' if mode.receipt is not None else
                                     'Simpan Hasil Dekripsi' if mode.decrypting else 'Simpan File Terenkripsi')
            mode.details_toggle.setEnabled(not self.busy and bool(mode.details.rows))
            mode.process_label.setText(('Dekripsi ' if mode.decrypting else 'Enkripsi ')+mode.process_state.lower() if mode.process_state in ('Berhasil','Gagal') else mode.process_state)
            mode.integrity_label.setText('Integritas file terverifikasi.' if mode.integrity_state=='Terverifikasi' else 'Integritas: '+mode.integrity_state.lower())
            mode.saved_label.setText('Penyimpanan berhasil — Tersimpan' if mode.receipt else 'Belum disimpan')
            status_tone(mode.process_label,'success' if mode.process_state=='Berhasil' else 'error' if mode.process_state=='Gagal' else 'neutral')
            status_tone(mode.integrity_label,'success' if mode.integrity_state=='Terverifikasi' else 'error' if mode.integrity_state=='Gagal' else 'neutral')
            status_tone(mode.saved_label,'success' if mode.receipt else 'neutral')
            mode.integrity_panel.render(mode)
            mode.help.summary.hide()
            mode.cancel_button.setText('Batalkan Proses' if self.busy and mode is self.active_mode else 'Hapus Pilihan')
            mode.location_box.show()
            mode.selection_status.setVisible(bool(mode.selection_status.text()))
            mode.status.setVisible(bool(mode.status.text()))
            mode.location.setText('Lokasi: '+str(mode.receipt.path) if mode.receipt else 'Belum tersedia')
            mode.cancel_button.setEnabled(not self.busy or mode is self.active_mode)

    def input_changed(self, mode):
        mode.result = mode.receipt = None
        mode.process_state = 'Belum dijalankan'
        mode.integrity_state = 'Belum diperiksa'
        mode.details.set_rows([])
        mode.details.close()
        mode.summary.setText('Belum ada hasil.')
        mode.status.clear()
        self.refresh()

    @session_entry
    def choose(self, mode):
        if self.busy:
            return
        try:
            initial = str(result_folder()) if mode.decrypting else QStandardPaths.writableLocation(QStandardPaths.StandardLocation.DocumentsLocation)
        except FileCryptoError as error:
            mode.selection_status.setText(str(error))
            return
        filename,_ = QFileDialog.getOpenFileName(self,'Pilih file .artefak' if mode.decrypting else 'Pilih File', initial,
                                                'File Artefak (*.artefak)' if mode.decrypting else 'Dokumen dan audio (*.pdf *.txt *.docx *.mp3 *.wav *.m4a *.aac *.flac *.ogg *.opus *.wma);;Dokumen (*.pdf *.txt *.docx);;Audio (*.mp3 *.wav *.m4a *.aac *.flac *.ogg *.opus *.wma);;Semua File (*)')
        if not session_valid(self):
            return
        if filename:
            self.select_path(mode,filename)

    @session_entry
    def select_path(self, mode, filename):
        if self.busy:
            return False
        mode.selected = None
        mode.key_mode = 'windows-dpapi-user'
        mode.legacy_fields.hide()
        mode.mechanism.setText('Kunci otomatis dilindungi Windows DPAPI pada akun/profil ini.')
        mode.password.clear()
        self.input_changed(mode)
        try:
            info = inspect_file(filename,mode.decrypting)
            key_mode = detect_key_mode(filename) if mode.decrypting else 'windows-dpapi-user'
        except FileCryptoError as error:
            mode.info.setText('File terenkripsi tidak dapat diproses. Pilih file lain.' if mode.decrypting else 'File tidak dapat diproses. Pilih file lain.')
            mode.selection_status.setText(str(error))
            self.refresh()
            return False
        mode.selected = info.path
        mode.password.clear()
        mode.eye.setChecked(False)
        mode.key_mode = key_mode
        mode.legacy_fields.setVisible(mode.decrypting and key_mode=='password')
        mode.mechanism.setText('Paket lama berbasis kata sandi (Argon2id). Masukkan kata sandi yang sama.' if key_mode=='password'
                               else 'Kunci otomatis dilindungi Windows DPAPI pada akun/profil ini.')
        mode.info.setText(f'{info.path.name}\n{"ARTEFAK" if mode.decrypting else (info.path.suffix[1:].upper() or "TANPA EKSTENSI")} · {size_text(info.size)}')
        mode.selection_status.setText('Struktur paket diperiksa; autentikasi dilakukan saat dekripsi.' if mode.decrypting else 'Pemeriksaan awal lulus. Isi file dibaca saat enkripsi.')
        self.refresh()
        return True

    @session_entry
    def start(self, mode):
        if self.busy or mode.selected is None or (mode.key_mode=='password' and not valid_password(mode.password.text())):
            return
        mode.result = mode.receipt = None
        mode.summary.setText('Belum ada hasil.')
        mode.process_state = 'Sedang diproses'
        mode.integrity_state = 'Belum diperiksa'
        mode.details.set_rows([])
        mode.details.close()
        self.launch(mode,'decrypt' if mode.decrypting else 'encrypt',mode.selected,
                    mode.password.text() if mode.key_mode=='password' else None)

    @session_entry
    def launch(self, mode, operation, path, password=None):
        if operation=='save':
            mode.receipt = None
        self.active_mode = mode
        self.busy = True
        mode.progress.show()
        mode.status.setText('Menyiapkan proses…')
        self.job = FileJob(operation,path,password,mode.result if operation=='save' else None)
        self.job.signals.progress.connect(session_callback(self.update_progress, self.job.session, once=False))
        self.job.signals.done.connect(session_callback(self.completed, self.job.session))
        self.refresh()
        self.pool.start(self.job)

    @Slot(str)
    def update_progress(self, message):
        if self.busy and self.job is not None and not self.job.cancel.is_set():
            self.active_mode.status.setText(message)

    @session_entry
    def save(self, mode):
        if self.busy or mode.result is None or mode.receipt is not None:
            return
        try:
            name = mode.result.name if mode.decrypting else mode.result.source.with_suffix('.artefak').name
            suggested = str(result_folder(mode.decrypting) / Path(name).name)
        except FileCryptoError as error:
            mode.status.setText(str(error))
            return
        filename,_ = QFileDialog.getSaveFileName(self,'Simpan hasil dekripsi' if mode.decrypting else 'Simpan file terenkripsi',
                                                suggested,('File hasil (*'+Path(name).suffix.lower()+')' if Path(name).suffix.lower() in MEDIA_TYPES else 'Semua File (*)') if mode.decrypting else 'File Artefak (*.artefak)')
        if not session_valid(self):
            return
        if not filename:
            mode.status.setText('Penyimpanan dibatalkan. Hasil masih tersedia di memori.')
            return
        self.launch(mode,'save',Path(filename))

    def cancel(self, mode):
        if self.busy:
            if mode is self.active_mode:
                self.job.cancel.set()
                mode.status.setText('Membatalkan… tunggu langkah aktif selesai.')
                mode.cancel_button.setEnabled(False)
            return
        mode.selected = mode.result = mode.receipt = None
        mode.password.clear()
        mode.eye.setChecked(False)
        mode.key_mode = 'windows-dpapi-user'
        mode.legacy_fields.hide()
        mode.mechanism.setText('Kunci otomatis dilindungi Windows DPAPI pada akun/profil ini.')
        mode.process_state = 'Dibatalkan'
        mode.integrity_state = 'Belum diperiksa'
        mode.details.set_rows([])
        mode.details.close()
        mode.info.setText('Belum ada file terenkripsi yang dipilih.' if mode.decrypting else 'Belum ada file yang dipilih.')
        mode.selection_status.clear()
        mode.summary.setText('Belum ada hasil.')
        mode.status.clear()
        mode.process_state = 'Belum dijalankan'
        mode.verticalScrollBar().setValue(0)
        self.refresh()

    @Slot(object)
    @session_entry
    def completed(self, payload):
        mode = self.active_mode
        mode.progress.hide()
        self.busy = False
        if 'cancelled' in payload:
            self.cancel(mode)
            mode.status.setText(payload['cancelled'])
        elif 'error' in payload:
            mode.status.setText(payload['error'])
            if payload['operation']!='save':
                mode.result = None
                mode.process_state = 'Gagal'
                mode.integrity_state = 'Gagal' if payload.get('integrity_failed') else 'Belum diperiksa'
                mode.summary.setText('Tidak ada hasil terverifikasi untuk disimpan.')
                mode.details.set_rows(integrity_detail_rows(mode))
        elif payload['operation']=='save':
            mode.receipt = payload['result']
            mode.status.clear()
        else:
            result = payload['result']
            mode.result = result
            mode.process_state = 'Berhasil'
            if isinstance(result,EncryptedFile):
                mode.status.clear()
                mode.summary.setText(f'{result.source.name}\n{size_text(result.original_size)}\nFile .artefak siap disimpan.')
            else:
                comparison=hash_comparison(result.reference_sha256,result.sha256)
                mode.integrity_state = 'Terverifikasi' if comparison=='matched' else 'Gagal' if comparison=='mismatch' else 'Belum diperiksa'
                mode.status.clear()
                mode.summary.setText(f'{result.name}\nUkuran: {size_text(len(result.data))}')
            parameters=result.parameters
            digest=result.original_sha256 if isinstance(result,EncryptedFile) else result.sha256
            original_size=result.original_size if isinstance(result,EncryptedFile) else len(result.data)
            package_size=len(result.data) if isinstance(result,EncryptedFile) else result.package_size
            rows=integrity_detail_rows(mode)+[('Ukuran kunci','256-bit'),('Format paket',f'.artefak versi {parameters["version"]}'),
                  ('Ukuran file asli',size_text(original_size)),('Ukuran paket',size_text(package_size)),('Nonce (12 byte)',parameters['nonce'])]
            if parameters['version']==2:
                rows += [('Perlindungan kunci','Windows DPAPI CurrentUser; kunci acak per file.')]
            else:
                rows += [('KDF paket lama','Argon2id · 64 MiB · 3 iterasi · 1 lane'),('Salt',parameters['salt'])]
            mode.details.set_rows(rows)
        self.job = None
        self.refresh()
        if payload['operation']=='decrypt' and 'cancelled' not in payload:
            mode.ensureWidgetVisible(mode.integrity_panel,0,8)
