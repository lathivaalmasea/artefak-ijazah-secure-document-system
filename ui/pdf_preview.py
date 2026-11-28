"""Read-only Qt PDF view backed exclusively by a QBuffer in memory."""
from PySide6.QtCore import QByteArray, QBuffer, QIODevice, Qt, Signal
from PySide6.QtWidgets import QWidget, QVBoxLayout, QHBoxLayout, QPushButton, QFrame, QSizePolicy
from PySide6.QtPdf import QPdfDocument
from PySide6.QtPdfWidgets import QPdfView
from .documents import text


class PdfPreviewPage(QWidget):
    back_requested = Signal()
    failed = Signal()

    def __init__(self):
        super().__init__()
        self.setObjectName('workspace')
        self.document = None
        self.buffer = None
        self.allowed = None
        layout = QVBoxLayout(self)
        layout.setContentsMargins(32, 32, 32, 24)
        layout.setSpacing(16)
        heading = QHBoxLayout()
        heading.addWidget(text('Pratinjau Dokumen', 'pageTitle'))
        heading.addStretch()
        self.back_button = QPushButton('Kembali ke Daftar Dokumen')
        self.back_button.setObjectName('secondaryButton')
        self.back_button.setMinimumHeight(40)
        self.back_button.clicked.connect(self.back_requested.emit)
        heading.addWidget(self.back_button)
        layout.addLayout(heading)
        self.name = text('', 'small')
        self.name.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        layout.addWidget(self.name)
        panel = QFrame(); panel.setObjectName('panel')
        content = QVBoxLayout(panel); content.setContentsMargins(12, 12, 12, 12)
        self.view = QPdfView()
        self.view.setContextMenuPolicy(Qt.ContextMenuPolicy.NoContextMenu)
        self.view.setPageMode(QPdfView.PageMode.MultiPage)
        self.view.setZoomMode(QPdfView.ZoomMode.FitToWidth)
        content.addWidget(self.view)
        layout.addWidget(panel, 1)

    def load_pdf(self, data, name, allowed):
        self.clear_document()
        if not allowed():
            return False
        self.allowed = allowed
        self.name.setText(name)
        self.name.setToolTip(name)
        self.buffer = QBuffer(self)
        self.buffer.setData(QByteArray(data))
        self.buffer.open(QIODevice.OpenModeFlag.ReadOnly)
        document = QPdfDocument(self)
        self.document = document
        document.statusChanged.connect(lambda status: self.status_changed(document, status))
        self.view.setDocument(document)
        document.load(self.buffer)
        return self.document is not None

    def status_changed(self, document, status):
        if document is not self.document:
            return
        if self.allowed is None or not self.allowed():
            self.clear_document()
            return
        if status == QPdfDocument.Status.Error:
            self.clear_document()
            self.failed.emit()

    def clear_document(self):
        self.allowed = None
        document, self.document = self.document, None
        self.view.setDocument(None)
        if document is not None:
            document.close()
            document.deleteLater()
        if self.buffer is not None:
            self.buffer.close()
            self.buffer.setData(QByteArray())
            self.buffer.deleteLater()
            self.buffer = None
        self.name.clear()
        self.name.setToolTip('')
        self.view.viewport().update()
