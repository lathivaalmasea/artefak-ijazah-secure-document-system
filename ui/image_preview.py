"""Read-only full-resolution image viewing for the steganography UI."""
from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QPixmap, QPainter
from PySide6.QtWidgets import (QDialog,QVBoxLayout,QHBoxLayout,QGraphicsView,
    QGraphicsScene,QLabel)
from .crypto import button

class ImageView(QGraphicsView):
    def __init__(self, pixmap, parent=None):
        super().__init__(parent)
        scene=QGraphicsScene(self);self.setScene(scene)
        self.item=scene.addPixmap(pixmap);scene.setSceneRect(self.item.boundingRect())
        self.setRenderHints(QPainter.RenderHint.SmoothPixmapTransform)
        self.setDragMode(QGraphicsView.DragMode.ScrollHandDrag)
        self.setTransformationAnchor(QGraphicsView.ViewportAnchor.AnchorUnderMouse)
        self.setResizeAnchor(QGraphicsView.ViewportAnchor.AnchorViewCenter)
        self.fitting=True;self.fit_scale=1;self.on_scale=None
        self.setStyleSheet('background:#EAF0F7;border:1px solid #D4DEEA;border-radius:8px;')
    def fit_image(self):
        self.fitting=True
        self.fitInView(self.item,Qt.AspectRatioMode.KeepAspectRatio)
        self.fit_scale=self.transform().m11()
        self.changed()
    def zoom(self,factor):
        current=self.transform().m11();target=max(min(.001,self.fit_scale/16),min(max(16,self.fit_scale*16),current*factor))
        self.fitting=False;self.scale(target/current,target/current);self.changed()
    def changed(self):
        if self.on_scale:self.on_scale(self.transform().m11())
    def resizeEvent(self,event):
        super().resizeEvent(event)
        if self.fitting:self.fit_image()

class ImagePreviewDialog(QDialog):
    def __init__(self,pixmap,title,parent=None):
        super().__init__(parent)
        self.setObjectName('moduleDetails');self.setWindowTitle(title)
        self.setWindowModality(Qt.WindowModality.WindowModal)
        screen=self.screen().availableGeometry()
        self.resize(min(1000,screen.width()-40),min(720,screen.height()-60))
        self.setMinimumSize(440,320)
        layout=QVBoxLayout(self);layout.setContentsMargins(20,20,20,20);layout.setSpacing(12)
        heading=QLabel(title);heading.setObjectName('sectionTitle');layout.addWidget(heading)
        controls=QHBoxLayout();controls.setSpacing(10)
        self.zoom_out=button('−');self.zoom_out.setAccessibleName('Perkecil gambar')
        self.zoom_in=button('+');self.zoom_in.setAccessibleName('Perbesar gambar')
        self.fit_button=button('Fit to Window');self.percent=QLabel()
        for item in (self.zoom_out,self.zoom_in,self.fit_button):controls.addWidget(item)
        controls.addWidget(self.percent);controls.addStretch();layout.addLayout(controls)
        self.view=ImageView(QPixmap(pixmap),self);layout.addWidget(self.view,1)
        footer=QHBoxLayout();hint=QLabel('Geser gambar untuk melihat bagian lain saat diperbesar.');hint.setWordWrap(True)
        footer.addWidget(hint,1);self.close_button=button('Tutup');footer.addWidget(self.close_button);layout.addLayout(footer)
        self.view.on_scale=lambda scale:self.percent.setText(f'{scale*100:.0f}%')
        self.zoom_out.clicked.connect(lambda:self.view.zoom(1/1.25))
        self.zoom_in.clicked.connect(lambda:self.view.zoom(1.25))
        self.fit_button.clicked.connect(self.view.fit_image)
        self.close_button.clicked.connect(self.close)
    def showEvent(self,event):
        super().showEvent(event);QTimer.singleShot(0,self.view.fit_image)
