"""Komponen layout dan status bersama dua modul; tidak menjalankan kriptografi."""
from PySide6.QtCore import Qt, QEvent
from PySide6.QtWidgets import (
    QBoxLayout, QDialog, QFormLayout, QFrame, QLabel, QPushButton,
    QScrollArea, QSizePolicy, QVBoxLayout, QWidget,
)
from .documents import text


def status_tone(label, tone='neutral'):
    label.setProperty('tone',tone)
    label.style().unpolish(label)
    label.style().polish(label)


class HelpPanel(QFrame):
    def __init__(self, instructions, hint):
        super().__init__()
        self.setObjectName('panel')
        self.body=QVBoxLayout(self)
        self.body.setContentsMargins(20,20,20,20)
        self.body.setSpacing(12)
        self.body.addWidget(text('Ringkasan','sectionTitle'))
        self.summary=text('Belum ada hasil.','small',True)
        self.body.addWidget(self.summary)
        self.statuses=QVBoxLayout()
        self.statuses.setSpacing(10)
        self.body.addLayout(self.statuses)
        self.body.addSpacing(4)
        self.body.addWidget(text('Panduan singkat','fieldLabel'))
        self.body.addWidget(text(instructions,'small',True))
        self.hint=text(hint,'small',True)
        self.body.addWidget(self.hint)


class ModuleColumns(QWidget):
    """Dua kolom di layar lebar, bantuan di bawah formulir pada layar kecil."""
    def __init__(self,main,aside):
        super().__init__()
        self.aside=aside
        self.wide=None
        self.box=QBoxLayout(QBoxLayout.Direction.LeftToRight,self)
        self.box.setContentsMargins(0,0,0,0)
        self.box.setSpacing(20)
        self.box.addWidget(main,1,Qt.AlignmentFlag.AlignTop)
        self.box.addWidget(aside,0,Qt.AlignmentFlag.AlignTop)
        self.setSizePolicy(QSizePolicy.Policy.Expanding,QSizePolicy.Policy.Preferred)

    def resizeEvent(self,event):
        super().resizeEvent(event)
        self.configure(self.width())

    def bind_viewport(self,viewport):
        viewport.installEventFilter(self)
        self.configure(viewport.width())

    def eventFilter(self,watched,event):
        if event.type()==QEvent.Type.Resize:
            self.configure(event.size().width())
        return False

    def configure(self,width):
        wide=width>=740
        if wide!=self.wide:
            self.wide=wide
            self.box.setDirection(QBoxLayout.Direction.LeftToRight if wide else QBoxLayout.Direction.TopToBottom)
            self.aside.setMinimumWidth(232 if wide else 0)
            self.aside.setMaximumWidth(232 if wide else 16777215)
            self.updateGeometry()


class TechnicalDetails(QDialog):
    def __init__(self,parent=None):
        super().__init__(parent)
        self.setObjectName('moduleDetails')
        self.setWindowTitle('Detail Teknis — Enkripsi File')
        self.setWindowModality(Qt.WindowModality.WindowModal)
        self.resize(610,480)
        self.setMinimumSize(440,320)
        outer=QVBoxLayout(self)
        outer.setContentsMargins(24,24,24,24)
        outer.setSpacing(16)
        outer.addWidget(text('Detail Teknis','sectionTitle'))
        scroll=QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        content=QWidget()
        self.form=QFormLayout(content)
        self.form.setSpacing(16)
        self.form.setFieldGrowthPolicy(QFormLayout.FieldGrowthPolicy.AllNonFixedFieldsGrow)
        self.form.setRowWrapPolicy(QFormLayout.RowWrapPolicy.WrapLongRows)
        scroll.setWidget(content)
        outer.addWidget(scroll)
        close=QPushButton('Tutup')
        close.setObjectName('moduleSecondary')
        close.setMinimumHeight(40)
        close.clicked.connect(self.close)
        outer.addWidget(close,0,Qt.AlignmentFlag.AlignRight)
        self.rows=[]

    def set_rows(self,rows):
        self.rows=list(rows)
        while self.form.rowCount(): self.form.removeRow(0)
        for name,value in self.rows:
            label=text(name,'fieldLabel',True)
            field=text(str(value),'small',True)
            field.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            field.setMinimumWidth(0)
            field.setSizePolicy(QSizePolicy.Policy.Ignored,QSizePolicy.Policy.Preferred)
            self.form.addRow(label,field)

    def text(self):
        return '\n'.join(f'{key}: {value}' for key,value in self.rows)
