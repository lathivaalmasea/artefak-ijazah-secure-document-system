"""Daftar metadata Brankas dan pencarian dalam memori."""
from PySide6.QtCore import Qt, Signal, QSize
from PySide6.QtGui import QIcon, QPixmap, QPainter, QPen, QColor
from PySide6.QtWidgets import (
    QFrame, QHBoxLayout, QLabel, QLineEdit, QPushButton,
    QScrollArea, QVBoxLayout, QWidget, QTableWidget, QTableWidgetItem,
    QHeaderView, QAbstractItemView,
)


def text(value, name, wrap=False):
    item = QLabel(value)
    item.setObjectName(name)
    item.setWordWrap(wrap)
    item.setTextFormat(Qt.TextFormat.PlainText)
    return item


def trash_icon():
    image = QPixmap(16, 16)
    image.fill(Qt.GlobalColor.transparent)
    painter = QPainter(image)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    painter.setPen(QPen(QColor('#526984'), 1.3))
    painter.drawLine(3, 4, 13, 4)
    painter.drawRect(6, 2, 4, 2)
    painter.drawRoundedRect(4, 5, 8, 9, 1, 1)
    painter.drawLine(7, 7, 7, 12)
    painter.drawLine(9, 7, 9, 12)
    painter.end()
    return QIcon(image)


class DocumentsPage(QScrollArea):
    open_requested = Signal(str)
    delete_requested = Signal(str)

    def __init__(self):
        super().__init__()
        from .crypto import eye_icon
        self.open_icon = eye_icon()
        self.delete_icon = trash_icon()
        self.records = []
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
        heading.addWidget(text("Daftar Dokumen", "pageTitle"))
        body.addLayout(heading)
        body.addWidget(text("Kelola dokumen ijazah dalam satu tempat.", "muted", True))

        toolbar = QHBoxLayout()
        toolbar.setSpacing(16)
        self.search = QLineEdit()
        self.search.setObjectName("documentSearch")
        self.search.setPlaceholderText("Cari dokumen…")
        self.search.setAccessibleName("Cari dokumen")
        self.search.setClearButtonEnabled(True)
        self.search.setMinimumHeight(40)
        self.search.setMinimumWidth(120)
        toolbar.addWidget(self.search, 1)
        self.add_button = QPushButton("Tambah Dokumen")
        self.add_button.setObjectName("addDocument")
        self.add_button.setMinimumHeight(40)
        self.add_button.setEnabled(True)
        self.add_button.setToolTip("Buka formulir tambah dokumen.")
        toolbar.addWidget(self.add_button)
        body.addLayout(toolbar)
        self.notice = text("", "small", True)
        body.addWidget(self.notice)

        self.list_panel = QFrame()
        self.list_panel.setObjectName("panel")
        self.list_panel.setMinimumHeight(288)
        listing = QVBoxLayout(self.list_panel)
        listing.setContentsMargins(24, 24, 24, 24)
        listing.setSpacing(16)
        count_row = QHBoxLayout()
        count_row.addWidget(text("Dokumen", "sectionTitle"))
        count_row.addStretch()
        self.count = text("0 dokumen", "small")
        count_row.addWidget(self.count)
        listing.addLayout(count_row)
        self.table = QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels(['Dokumen', 'Pemilik', 'NIM', 'Jenis', 'Aksi'])
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.verticalHeader().hide()
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.table.horizontalHeader().setMinimumSectionSize(50)
        self.table.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeMode.Fixed)
        self.table.setColumnWidth(4, 200)
        self.open_enabled = False
        self.table.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.table.setTextElideMode(Qt.TextElideMode.ElideRight)
        self.table.setMinimumHeight(220)
        self.table.setStyleSheet(
            'QTableWidget{background:white;border:1px solid #DCE5F0;border-radius:8px;color:#203B59;}'
            'QHeaderView::section{background:#F5F8FC;padding:10px;border:0;color:#52677F;}'
            'QTableWidget::item{padding:8px;}'
            'QTableWidget::item:selected{background:#E8F0FA;color:#203B59;}'
            'QPushButton#vaultOpenButton,QPushButton#vaultDeleteButton{background:#F0F5FC;color:#315A91;'
            'border:1px solid #D4E1F1;border-radius:6px;padding:0 8px;}'
            'QPushButton#vaultOpenButton:hover,QPushButton#vaultDeleteButton:hover{background:#E4EDFA;border-color:#B6CBE6;}'
            'QPushButton#vaultOpenButton:pressed,QPushButton#vaultDeleteButton:pressed{background:#D9E7F7;}'
            'QPushButton#vaultOpenButton:disabled,QPushButton#vaultDeleteButton:disabled{background:#F5F7FA;color:#8B99AA;border-color:#E1E7EF;}')
        listing.addWidget(self.table)
        self.table.hide()
        listing.addStretch()
        self.empty_title = text("Belum ada dokumen", "sectionTitle", True)
        self.empty_title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.empty_description = text(
            "Dokumen yang ditambahkan nantinya akan tampil di sini.\n"
            "Saat ini belum ada dokumen yang tersimpan.", "muted", True)
        self.empty_description.setAlignment(Qt.AlignmentFlag.AlignCenter)
        listing.addWidget(self.empty_title)
        listing.addWidget(self.empty_description)
        listing.addStretch()
        body.addWidget(self.list_panel)
        body.addStretch()
        self.setWidget(content)
        self.search.textChanged.connect(self._search_changed)

    def _search_changed(self, query):
        query = query.strip().casefold()
        filtered = [row for row in self.records if not query or any(
            query in str(row[key]).casefold() for key in ('name', 'owner', 'nim', 'kind'))]
        # Remove cell widgets too, so filtering never retains an old row ID.
        self.table.setRowCount(0)
        self.table.setRowCount(len(filtered))
        for index, row in enumerate(filtered):
            for column, key in enumerate(('name', 'owner', 'nim', 'kind')):
                item = QTableWidgetItem(row[key])
                item.setToolTip(row[key])
                if column == 0:
                    item.setData(Qt.ItemDataRole.UserRole, row['id'])
                self.table.setItem(index, column, item)
            action = QPushButton('Buka')
            action.setObjectName('vaultOpenButton')
            action.setIcon(self.open_icon)
            action.setIconSize(QSize(16, 16))
            action.setFixedSize(76, 26)
            action.setEnabled(self.open_enabled)
            action.clicked.connect(lambda checked=False, identity=row['id']: self.open_requested.emit(identity))
            delete = QPushButton('Hapus')
            delete.setObjectName('vaultDeleteButton')
            delete.setIcon(self.delete_icon)
            delete.setIconSize(QSize(16, 16))
            delete.setFixedSize(80, 26)
            delete.setEnabled(self.open_enabled)
            delete.clicked.connect(lambda checked=False, identity=row['id']: self.delete_requested.emit(identity))
            cell = QWidget()
            cell_layout = QHBoxLayout(cell)
            # The table's existing 8px item padding already surrounds this cell.
            cell_layout.setContentsMargins(8, 0, 8, 0)
            cell_layout.setSpacing(8)
            cell_layout.addStretch()
            cell_layout.addWidget(action, 0, Qt.AlignmentFlag.AlignVCenter)
            cell_layout.addWidget(delete, 0, Qt.AlignmentFlag.AlignVCenter)
            cell_layout.addStretch()
            self.table.setCellWidget(index, 4, cell)
            self.table.setRowHeight(index, 44)
        self.count.setText(f'{len(filtered)} dokumen')
        self.table.setVisible(bool(filtered))
        self.empty_title.setVisible(not filtered)
        self.empty_description.setVisible(not filtered)
        if query.strip():
            self.empty_title.setText("Tidak ada hasil pencarian")
            self.empty_description.setText(
                "Tidak ada dokumen yang sesuai. Coba kata pencarian lain.")
        else:
            self.empty_title.setText("Belum ada dokumen")
            self.empty_description.setText(
                "Dokumen yang ditambahkan nantinya akan tampil di sini.\n"
                "Saat ini belum ada dokumen yang tersimpan.")

    def set_records(self, records):
        self.records = records
        self._search_changed(self.search.text())

    def set_open_enabled(self, enabled):
        self.open_enabled = enabled
        for row in range(self.table.rowCount()):
            cell = self.table.cellWidget(row, 4)
            if cell is not None:
                for action in cell.findChildren(QPushButton):
                    action.setEnabled(enabled)

    def clear_private(self):
        self.records = []
        self.search.clear()
        self.set_records([])
        self.notice.clear()
