from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QFrame, QHBoxLayout, QLabel, QMainWindow, QPushButton,
    QScrollArea, QSizePolicy, QStackedWidget, QVBoxLayout, QWidget,
)
from .documents import DocumentsPage
from .add_document import AddDocumentPage
from .crypto import CryptoPage


def label(text, name=None, wrap=False):
    item = QLabel(text)
    item.setTextFormat(Qt.TextFormat.PlainText)
    item.setWordWrap(wrap)
    if name:
        item.setObjectName(name)
    return item


def panel(name="panel", margin=24):
    frame = QFrame()
    frame.setObjectName(name)
    layout = QVBoxLayout(frame)
    layout.setContentsMargins(margin, margin, margin, margin)
    layout.setSpacing(12)
    return frame, layout


class MainWindow(QMainWindow):
    def closeEvent(self, event):
        if getattr(self, 'vault_controller', None) is not None and self.vault_controller.busy:
            self.add_document_page.status.setText('Tunggu proses Brankas selesai sebelum menutup aplikasi.')
            event.ignore()
            return
        if self.crypto_page.blockchain_page.busy:
            self.crypto_page.blockchain_page.record_status.setText('Tunggu proses blockchain selesai sebelum menutup aplikasi.')
            event.ignore()
            return
        self.crypto_page.blockchain_page.pool.waitForDone()
        if self.crypto_page.stego_page.busy:
            self.crypto_page.stego_page.active.process.setText('Tunggu proses steganografi selesai sebelum menutup aplikasi.')
            event.ignore()
            return
        self.crypto_page.stego_page.pool.waitForDone()
        if self.crypto_page.file_page.busy:
            self.crypto_page.file_page.process_status.setText("Tunggu proses file selesai atau tekan Batal sebelum menutup aplikasi.")
            event.ignore()
            return
        if self.crypto_page.busy:
            self.crypto_page.process_status.setText("Tunggu proses selesai sebelum menutup aplikasi.")
            event.ignore()
            return
        self.crypto_page.pool.waitForDone()
        self.crypto_page.file_page.pool.waitForDone()
        super().closeEvent(event)

    def __init__(self):
        super().__init__()
        self.setWindowTitle("Artefak Ijazah — Dashboard")
        self.resize(1100, 700)
        self.setMinimumSize(800, 560)
        root = QWidget()
        row = QHBoxLayout(root)
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(0)
        row.addWidget(self._sidebar())
        self.pages = QStackedWidget()
        self.pages.addWidget(self._workspace())
        self.documents_page = DocumentsPage()
        self.pages.addWidget(self.documents_page)
        self.add_document_page = AddDocumentPage()
        self.pages.addWidget(self.add_document_page)
        self.crypto_page = CryptoPage()
        self.pages.addWidget(self.crypto_page)
        self.documents_page.add_button.clicked.connect(self._go_add_document)
        self.add_document_page.cancelled.connect(self._go_vault)
        row.addWidget(self.pages, 1)
        self.setCentralWidget(root)
        from .session_guard import ModuleSessionBoundary
        self.module_session_boundary = ModuleSessionBoundary(self, self.crypto_page)

    def _sidebar(self):
        side, layout = panel("sidebar", 20)
        side.setFixedWidth(232)
        layout.setSpacing(16)
        layout.addWidget(label("ARTEFAK IJAZAH", "brand"))
        layout.addWidget(label("Brankas digital ijazah", "small"))
        layout.addSpacing(24)
        layout.addWidget(label("NAVIGASI", "sideCaption"))
        self.dashboard_button = QPushButton("Dashboard")
        self.dashboard_button.setObjectName("navActive")
        self.dashboard_button.setMinimumHeight(44)
        self.dashboard_button.setAccessibleName("Dashboard, halaman aktif")
        self.dashboard_button.clicked.connect(self._go_dashboard)
        layout.addWidget(self.dashboard_button)
        self.vault_button = QPushButton("Brankas Ijazah")
        self.vault_button.setObjectName("navReady")
        self.vault_button.setMinimumHeight(44)
        self.vault_button.clicked.connect(self._go_vault)
        layout.addWidget(self.vault_button)
        self.crypto_button = QPushButton("Modul Kriptografi")
        self.crypto_button.setObjectName("navReady")
        self.crypto_button.setMinimumHeight(44)
        self.crypto_button.clicked.connect(self._go_crypto)
        layout.addWidget(self.crypto_button)
        self.pending_buttons = []
        layout.addStretch()
        return side

    def _workspace(self):
        workspace = QWidget()
        workspace.setObjectName("workspace")
        outer = QVBoxLayout(workspace)
        outer.setContentsMargins(0, 0, 0, 0)
        self.scroll = QScrollArea()
        self.scroll.setWidgetResizable(True)
        self.scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        content = QWidget()
        content.setObjectName("workspace")
        content.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        body = QVBoxLayout(content)
        body.setContentsMargins(32, 32, 32, 24)
        body.setSpacing(24)

        header = QHBoxLayout()
        heading = QVBoxLayout()
        heading.setSpacing(4)
        heading.addWidget(label("Dashboard", "pageTitle"))
        header.addLayout(heading, 1)
        body.addLayout(header)

        hero, hero_layout = panel("hero")
        hero_layout.addWidget(label("Artefak Ijazah", "heroTitle"))
        hero_layout.addWidget(label(
            "Brankas digital untuk pengamanan dan verifikasi integritas dokumen ijazah.",
            "heroText", True))
        body.addWidget(hero)

        summary, summary_layout = panel()
        summary_layout.addWidget(label("Ringkasan sistem", "sectionTitle"))
        metric_row = QHBoxLayout()
        metric_row.setSpacing(16)
        metric_description = QVBoxLayout()
        metric_description.setSpacing(2)
        document_count_title = label("Dokumen tersimpan")
        document_count_title.setAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        metric_description.addWidget(document_count_title)
        self.document_count_status = label("Jumlah dokumen belum tersedia.", "small", True)
        self.document_count_status.setAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        metric_description.addWidget(self.document_count_status)
        metric_row.addLayout(metric_description, 1)
        metric_row.setAlignment(metric_description, Qt.AlignmentFlag.AlignVCenter)
        self.document_count = label("—", "metric")
        self.document_count.setStyleSheet("font-size: 36px;")
        self.document_count.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        self.document_count.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Preferred)
        metric_row.addWidget(self.document_count, 0, Qt.AlignmentFlag.AlignVCenter)
        summary_layout.addLayout(metric_row)
        body.addWidget(summary)

        access, access_layout = panel()
        access_layout.addWidget(label("Fitur utama", "sectionTitle"))
        for title, description in (
            ("Brankas Ijazah", "Kelola dokumen dan periksa integritasnya."),
            ("Modul Kriptografi", "Jalankan proses dan pengujian setiap modul."),
        ):
            available = title in ("Brankas Ijazah", "Modul Kriptografi")
            button = QPushButton(title if available else f"{title}  ·  Belum tersedia")
            button.setObjectName("feature")
            button.setMinimumHeight(40)
            button.setEnabled(available)
            if title == "Brankas Ijazah":
                button.setToolTip("Buka daftar dokumen.")
                button.clicked.connect(self._go_vault)
                self.vault_shortcut = button
            elif title == "Modul Kriptografi":
                button.setToolTip("Buka Modul Kriptografi.")
                button.clicked.connect(self._go_crypto)
                self.crypto_shortcut = button
            else:
                button.setToolTip(description + " Belum tersedia pada tahap ini.")
            access_layout.addWidget(button)
            if not available:
                self.pending_buttons.append(button)
        body.addWidget(access)

        body.addStretch()
        self.scroll.setWidget(content)
        outer.addWidget(self.scroll)
        return workspace

    def set_document_count(self, count=None):
        self.document_count.setText(str(count) if count is not None else "—")
        self.document_count_status.setText(
            "Dokumen terenkripsi dalam Brankas." if count is not None
            else "Jumlah dokumen belum dapat dibaca.")

    def _go_dashboard(self):
        self.add_document_page.reset()
        self.pages.setCurrentIndex(0)
        self._update_navigation(False)
        self.scroll.verticalScrollBar().setValue(0)

    def _go_vault(self):
        self.add_document_page.reset()
        self.pages.setCurrentIndex(1)
        self._update_navigation(True)

    def _go_add_document(self):
        self.add_document_page.reset()
        self.pages.setCurrentWidget(self.add_document_page)
        self._update_navigation(True)
        self.setWindowTitle("Artefak Ijazah — Tambah Dokumen")

    def _go_crypto(self):
        self.add_document_page.reset()
        self.pages.setCurrentWidget(self.crypto_page)
        self._update_navigation(False, crypto=True)

    def _update_navigation(self, vault, crypto=False):
        self.setWindowTitle("Artefak Ijazah — " + ("Modul Kriptografi" if crypto else "Brankas Ijazah" if vault else "Dashboard"))
        for button, active in ((self.dashboard_button, not vault and not crypto),
                               (self.vault_button, vault), (self.crypto_button, crypto)):
            button.setObjectName("navActive" if active else "navReady")
            button.setAccessibleName(button.text() + (", halaman aktif" if active else ""))
            button.style().unpolish(button)
            button.style().polish(button)
            button.update()
