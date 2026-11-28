"""Live Qt block cards; one painted widget, scrolled by the Blockchain page."""
from math import ceil
from PySide6.QtCore import Qt, Signal, QRect, QRectF, QPointF
from PySide6.QtGui import QPainter, QPen, QColor, QFont
from PySide6.QtWidgets import QWidget, QSizePolicy, QGridLayout


class VerificationActions(QWidget):
    """Five existing-style actions in one full-width row whenever they fit."""
    heightChanged = Signal(int)
    def __init__(self, controls):
        super().__init__()
        self.controls = controls
        self.grid = QGridLayout(self)
        self.grid.setContentsMargins(0, 0, 0, 0)
        self.grid.setSpacing(10)
        self.setMinimumWidth(0)
        self.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Fixed)
        self._arranging = False
        for control in controls:
            control.setFixedHeight(40)
        self.arrange()

    def arrange(self):
        if self._arranging:
            return
        self._arranging = True
        try:
            for control in self.controls:
                control.ensurePolished()
            widths = [control.sizeHint().width() + 4 for control in self.controls]
            wide = sum(widths) + 10 * (len(widths) - 1) <= self.width()
            columns = len(widths) if wide else max(1, min(len(widths), (self.width() + 10) // (max(widths) + 10)))
            while self.grid.count():
                self.grid.takeAt(0)
            for col in range(len(widths)):
                self.grid.setColumnStretch(col, 0)
                self.grid.setColumnMinimumWidth(col, 0)
            for index, control in enumerate(self.controls):
                self.grid.addWidget(control, index // columns, index % columns)
                self.grid.setColumnStretch(index % columns, widths[index] if wide else 1)
            rows = ceil(len(widths) / columns)
            height = rows * 40 + (rows - 1) * 10
            self.setFixedHeight(height)
            self.heightChanged.emit(height)
        finally:
            self._arranging = False

    def resizeEvent(self, event):
        super().resizeEvent(event)
        if hasattr(self, 'grid'):
            self.arrange()


class BlockVisualization(QWidget):
    activated = Signal(object)
    CARD_HEIGHT = 80
    ARROW_GAP = 24
    ICON_X = 16
    ICON_SIZE = 48

    def __init__(self):
        super().__init__()
        self.blocks = []
        self.chain_id = None
        self.session = None
        self.selected = None
        self.setObjectName('blockVisualization')
        self.setStyleSheet('QWidget#blockVisualization { background: transparent; }')
        self.setMinimumWidth(0)
        self.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Fixed)
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.clear_private()

    def set_chain(self, chain, session):
        self.blocks = [dict(block) for block in chain['blocks']]
        self.chain_id, self.session = chain['chain_id'], session
        height = len(self.blocks) * (self.CARD_HEIGHT + self.ARROW_GAP) - self.ARROW_GAP
        self.setFixedHeight(height + (32 if self.empty_text else 0))
        self.update()

    @property
    def empty_text(self):
        return 'Belum ada dokumen tercatat' if len(self.blocks) == 1 and self.blocks[0]['kind'] == 'genesis' else ''

    def clear_private(self):
        self.blocks = []
        self.chain_id = self.session = self.selected = None
        self.setToolTip('')
        self.setFixedHeight(0)
        self.update()

    def set_selected(self, index):
        previous, self.selected = self.selected, index
        for row in (previous, index):
            if row is not None and 0 <= row < len(self.blocks):
                self.update(self.card_rect(row))

    def card_rect(self, index):
        return QRect(0, index * (self.CARD_HEIGHT + self.ARROW_GAP), self.width(), self.CARD_HEIGHT)

    def regions(self):
        available = max(0, self.width() - 32 - 48 - 1)
        left, middle = int(available * .36), int(available * .34)
        divider = 16 + left + 16
        return {'icon': QRect(self.ICON_X, 16, self.ICON_SIZE, self.ICON_SIZE),
                'identity': QRect(76, 14, max(0, left - 60), 52),
                'divider': divider,
                'middle': QRect(divider + 17, 14, middle, 52),
                'right': QRect(divider + 17 + middle + 16, 14,
                               max(0, self.width() - 16 - (divider + 17 + middle + 16)), 52)}

    @staticmethod
    def short_hash(value):
        return value[:4] + '…' + value[-4:] if value else '-'

    def values(self, index):
        block = self.blocks[index]
        return {'title': f'Blok #{block["index"]} — ' + ('Genesis' if block['kind'] == 'genesis' else block['asset_name']),
                'badge': 'Genesis' if block['kind'] == 'genesis' else block['asset_name'].rsplit('.', 1)[-1].upper(),
                'timestamp': block['time'][:19].replace('T', ' '),
                'asset': '-' if block['kind'] == 'genesis' else self.short_hash(block['asset_sha256']),
                'previous': self.short_hash(block['previous_hash']), 'current': self.short_hash(block['current_hash'])}

    def _font(self, size, weight=QFont.Weight.Normal):
        font = QFont(self.font())
        font.setPixelSize(size)
        font.setWeight(weight)
        return font

    def _text(self, painter, rect, value):
        value = painter.fontMetrics().elidedText(value, Qt.TextElideMode.ElideMiddle, max(0, rect.width()))
        painter.drawText(rect, Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter, value)

    def _pair(self, painter, rect, label, value, label_width, chip=False):
        painter.setPen(QColor('#203B59'))
        self._text(painter, QRect(rect.x(), rect.y(), label_width, rect.height()), label)
        colon = rect.x() + label_width
        painter.drawText(QRect(colon, rect.y(), 10, rect.height()), Qt.AlignmentFlag.AlignCenter, ':')
        target = QRect(colon + 14, rect.y(), max(0, rect.right() - colon - 13), rect.height())
        if chip and value != '-' and target.width() > 0:
            width = min(target.width(), painter.fontMetrics().horizontalAdvance(value) + 16)
            box = QRect(target.x(), target.y(), width, target.height())
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(QColor('#E7F0FF'))
            painter.drawRoundedRect(QRectF(box), 4, 4)
            painter.setPen(QColor('#244F83'))
            target = box.adjusted(8, 0, -8, 0)
        self._text(painter, target, value)

    def _cube(self, painter, rect):
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor('#E1ECFE'))
        painter.drawRoundedRect(QRectF(rect), 8, 8)
        painter.save()
        painter.translate(rect.topLeft())
        painter.setPen(QPen(QColor('#2464BA'), 1.8))
        points = [(24, 9), (37, 16), (24, 23), (11, 16), (24, 9)]
        for a, b in zip(points, points[1:]):
            painter.drawLine(QPointF(*a), QPointF(*b))
        for a, b in [((11, 16), (11, 32)), ((37, 16), (37, 32)), ((24, 23), (24, 39)),
                     ((11, 32), (24, 39)), ((24, 39), (37, 32))]:
            painter.drawLine(QPointF(*a), QPointF(*b))
        painter.restore()

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        step = self.CARD_HEIGHT + self.ARROW_GAP
        regions = self.regions()
        for index in range(max(0, event.rect().top() // step), min(len(self.blocks), event.rect().bottom() // step + 1)):
            painter.save()
            painter.translate(0, index * step)
            painter.setPen(QPen(QColor('#AFC3E0' if index == self.selected else '#CDD9EA'), 1))
            painter.setBrush(QColor('#FCFDFF'))
            painter.drawRoundedRect(QRectF(.5, .5, max(0, self.width() - 1), self.CARD_HEIGHT - 1), 8, 8)
            self._cube(painter, regions['icon'])
            values = self.values(index)
            painter.setFont(self._font(14, QFont.Weight.DemiBold))
            painter.setPen(QColor('#172B49'))
            identity = regions['identity']
            self._text(painter, QRect(identity.x(), 14, identity.width(), 24), values['title'])
            painter.setFont(self._font(11, QFont.Weight.Medium))
            genesis = self.blocks[index]['kind'] == 'genesis'
            badge = QRect(identity.x(), 43, min(identity.width(), painter.fontMetrics().horizontalAdvance(values['badge']) + 16), 22)
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(QColor('#E4EEFF' if genesis else '#E6F5EC'))
            painter.drawRoundedRect(QRectF(badge), 4, 4)
            painter.setPen(QColor('#315A91' if genesis else '#2A6746'))
            self._text(painter, badge.adjusted(8, 0, -8, 0), values['badge'])
            painter.setPen(QPen(QColor('#CED9E9'), 1))
            painter.drawLine(regions['divider'], 14, regions['divider'], 66)
            painter.setFont(self._font(12))
            fm = painter.fontMetrics()
            for name, labels, fields in [('middle', ('Timestamp', 'Asset SHA-256'), ('timestamp', 'asset')),
                                          ('right', ('Previous Hash', 'Current Hash'), ('previous', 'current'))]:
                area = regions[name]
                painter.save()
                painter.setClipRect(area, Qt.ClipOperation.IntersectClip)
                label_width = max(fm.horizontalAdvance(label) for label in labels) + 2
                for row, (label, field) in enumerate(zip(labels, fields)):
                    self._pair(painter, QRect(area.x(), 15 + row * 28, area.width(), 22), label,
                               values[field], label_width, field != 'timestamp')
                painter.restore()
            if index < len(self.blocks) - 1:
                x = self.ICON_X + self.ICON_SIZE // 2
                painter.setPen(QPen(QColor('#2464BA'), 2))
                painter.drawLine(x, self.CARD_HEIGHT, x, step - 2)
                painter.drawLine(x - 6, step - 8, x, step - 2)
                painter.drawLine(x + 6, step - 8, x, step - 2)
            painter.restore()
        if self.empty_text:
            painter.setFont(self._font(12))
            painter.setPen(QColor('#61748D'))
            painter.drawText(QRect(0, self.CARD_HEIGHT + 4, self.width(), 28), Qt.AlignmentFlag.AlignCenter, self.empty_text)

    def mouseReleaseEvent(self, event):
        if event.button() == Qt.MouseButton.LeftButton:
            index = int(event.position().y()) // (self.CARD_HEIGHT + self.ARROW_GAP)
            if 0 <= index < len(self.blocks) and self.card_rect(index).contains(event.position().toPoint()):
                self.activated.emit((index, (self.chain_id, self.blocks[index]['current_hash']), self.session))
        super().mouseReleaseEvent(event)

    def keyPressEvent(self, event):
        if self.blocks and event.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter):
            index = self.selected or 0
            self.activated.emit((index, (self.chain_id, self.blocks[index]['current_hash']), self.session))
        else:
            super().keyPressEvent(event)
