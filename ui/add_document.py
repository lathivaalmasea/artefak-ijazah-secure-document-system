"""Formulir dokumen; penyimpanan ditangani adapter backend Brankas."""
from pathlib import Path

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QComboBox, QFileDialog, QFrame, QHBoxLayout, QLineEdit, QPushButton,
    QScrollArea, QTextEdit, QVBoxLayout, QWidget,
)
from .documents import text


class AddDocumentPage(QScrollArea):
    cancelled = Signal()
    input_changed = Signal()

    def __init__(self):
        super().__init__()
        self.selected_path = None
        self.setWidgetResizable(True)
        self.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        content = QWidget()
        content.setObjectName("workspace")
        body = QVBoxLayout(content)
        body.setContentsMargins(32, 32, 32, 24)
        body.setSpacing(24)
        heading = QVBoxLayout()
        heading.setSpacing(4)
        heading.addWidget(text("BRANKAS IJAZAH", "eyebrow"))
        heading.addWidget(text("Tambah Dokumen", "pageTitle"))
        body.addLayout(heading)
        body.addWidget(text("Pilih PDF dan lengkapi informasi dokumen. Kolom * wajib diisi.", "muted", True))
        card = QFrame()
        card.setObjectName("panel")
        form = QVBoxLayout(card)
        form.setContentsMargins(24, 24, 24, 24)
        form.setSpacing(8)
        form.addWidget(text("File PDF *", "fieldLabel"))
        self.choose_button = QPushButton("Pilih File PDF")
        self.choose_button.setObjectName("secondaryButton")
        self.choose_button.setMinimumHeight(40)
        self.choose_button.clicked.connect(self.choose_pdf)
        form.addWidget(self.choose_button, 0, Qt.AlignmentFlag.AlignLeft)
        self.file_info = text("Belum ada file dipilih.", "small", True)
        form.addWidget(self.file_info)
        self.file_error = text("", "validationError", True)
        self.file_error.hide()
        form.addWidget(self.file_error)
        self.owner = QLineEdit()
        self.owner.setMaxLength(200)
        self.nim = QLineEdit()
        self.nim.setMaxLength(64)
        self.kind = QComboBox()
        self.kind.addItems(["Pilih jenis dokumen", "Ijazah", "Transkrip Nilai", "Dokumen Pendukung"])
        self.notes = QTextEdit()
        self.notes.setAcceptRichText(False)
        self.notes.setFixedHeight(88)
        self.notes.setPlaceholderText("Tambahkan catatan bila diperlukan.")
        self.errors = {}
        for caption, field, key in (
            ("Nama pemilik *", self.owner, "owner"),
            ("NIM *", self.nim, "nim"),
            ("Jenis dokumen *", self.kind, "kind"),
            ("Catatan (opsional)", self.notes, "notes"),
        ):
            form.addSpacing(8)
            caption_label = text(caption, "fieldLabel")
            caption_label.setBuddy(field)
            form.addWidget(caption_label)
            field.setAccessibleName(caption.replace(" *", ""))
            field.setObjectName("formInput")
            if key != "notes":
                field.setMinimumHeight(40)
            form.addWidget(field)
            if key != "notes":
                error = text("", "validationError", True)
                error.hide()
                form.addWidget(error)
                self.errors[key] = error
        self.owner.editingFinished.connect(lambda: self.validate_field("owner"))
        self.nim.editingFinished.connect(lambda: self.validate_field("nim"))
        self.kind.currentIndexChanged.connect(lambda: self.validate_field("kind"))
        body.addWidget(card)
        self.status = text("PDF dan informasi dokumen akan disimpan terenkripsi.", "small", True)
        body.addWidget(self.status)
        actions = QHBoxLayout()
        actions.setSpacing(16)
        self.cancel_button = QPushButton("Batal")
        self.cancel_button.setObjectName("secondaryButton")
        self.cancel_button.setMinimumHeight(40)
        self.cancel_button.clicked.connect(self.cancelled.emit)
        self.save_button = QPushButton("Simpan Dokumen")
        self.save_button.setObjectName("addDocument")
        self.save_button.setMinimumHeight(40)
        self.save_button.setEnabled(False)
        self.save_button.setToolTip("Lengkapi PDF dan kolom wajib untuk menyimpan.")
        actions.addWidget(self.cancel_button)
        actions.addStretch()
        actions.addWidget(self.save_button)
        body.addLayout(actions)
        body.addStretch()
        self.setWidget(content)
        self.owner.textChanged.connect(lambda _: self.input_changed.emit())
        self.nim.textChanged.connect(lambda _: self.input_changed.emit())
        self.kind.currentIndexChanged.connect(lambda _: self.input_changed.emit())
        self.notes.textChanged.connect(self.input_changed.emit)

    def choose_pdf(self):
        filename, _ = QFileDialog.getOpenFileName(
            self, "Pilih file PDF", "", "Dokumen PDF (*.pdf)")
        if filename:
            self.set_pdf(filename)

    def set_pdf(self, filename):
        """Hanya memeriksa atribut file; tidak membuka isi atau menyalinnya."""
        try:
            path = Path(filename)
            if path.suffix.lower() != ".pdf" or not path.is_file():
                raise ValueError("Pilih file dengan ekstensi PDF yang tersedia.")
            size = path.stat().st_size
            if not 0 < size <= 10 * 1024 * 1024:
                raise ValueError("Pilih PDF tidak kosong, maksimal 10 MiB.")
        except (OSError, ValueError) as error:
            self.selected_path = None
            self.file_info.setText("Belum ada file dipilih.")
            self.file_error.setText(str(error) if isinstance(error, ValueError) else "File tidak dapat diakses.")
            self.file_error.show()
            self.input_changed.emit()
            return False
        self.selected_path = path
        self.file_info.setText(f"{path.name}\n{size:,} byte".replace(",", "."))
        self.file_error.hide()
        self.input_changed.emit()
        return True

    def validate_field(self, key):
        valid = {"owner": bool(self.owner.text().strip()),
                 "nim": bool(self.nim.text().strip()),
                 "kind": self.kind.currentIndex() > 0}[key]
        self.errors[key].setText("Kolom ini wajib diisi." if not valid else "")
        self.errors[key].setVisible(not valid)
        return valid

    def reset(self):
        self.owner.clear()
        self.nim.clear()
        self.kind.setCurrentIndex(0)
        self.notes.clear()
        self.selected_path = None
        self.file_info.setText("Belum ada file dipilih.")
        self.file_error.hide()
        for error in self.errors.values():
            error.hide()
        self.status.setText("PDF dan informasi dokumen akan disimpan terenkripsi.")
        self.input_changed.emit()
        self.verticalScrollBar().setValue(0)
