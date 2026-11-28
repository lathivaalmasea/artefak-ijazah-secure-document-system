from .session_guard import session_job, session_entry, session_callback, session_valid
"""Independent PNG LSB demonstration: no password, database or automatic saving."""
from pathlib import Path
from PySide6.QtCore import Qt, QObject, QRunnable, QThreadPool, Signal, Slot
from PySide6.QtGui import QPixmap, QTextOption
from PySide6.QtWidgets import (QWidget,QFrame,QVBoxLayout,QHBoxLayout,QGridLayout,QBoxLayout,
    QScrollArea,QTabWidget,QLabel,QPlainTextEdit,QFileDialog,QApplication,QProgressBar,QSizePolicy)
from .blockchain import ResultPanel
from .image_preview import ImagePreviewDialog
from PIL.ImageQt import ImageQt
from .crypto import button
from .documents import text
from .module_layout import HelpPanel,ModuleColumns,status_tone
from .file_crypto import StableLabel,ActionStatusPanel,results_root
from crypto_core.steganography import open_cover,open_png,embed,extract,save_png,message_bytes,StegoError


def stego_folder():
    folder=results_root()/'Steganografi'
    try: folder.mkdir(parents=True,exist_ok=True)
    except OSError: raise StegoError('Folder Hasil/Steganografi tidak dapat dibuat.') from None
    return folder

class Preview(QLabel):
    def __init__(self,caption):
        super().__init__(caption);self.original=None;self.caption=caption;self.dialog=None
        self.setAccessibleName(caption)
        self.setToolTip('Klik gambar untuk memperbesar')
        self.setFixedHeight(220);self.setMinimumWidth(0)
        self.setSizePolicy(QSizePolicy.Policy.Ignored,QSizePolicy.Policy.Fixed)
        self.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.setObjectName('stegoPreviewImage')
        self.setStyleSheet('QLabel#stegoPreviewImage{background:#F5F8FC;border:1px solid #DCE5F0;border-radius:8px;}')
    def display(self,data=None, image=None):
        self.original=None
        if image is not None:
            self.original=QPixmap.fromImage(ImageQt(image))
        elif data:
            pixmap=QPixmap();pixmap.loadFromData(data,'PNG');self.original=pixmap
        if self.dialog is not None:
            self.dialog.close();self.dialog.deleteLater();self.dialog=None
        self.setCursor(Qt.CursorShape.PointingHandCursor if self.original else Qt.CursorShape.ArrowCursor)
        self.update_image()
    def update_image(self):
        if self.original:
            self.setPixmap(self.original.scaled(max(1,self.width()-16),max(1,self.height()-16),Qt.AspectRatioMode.KeepAspectRatio,Qt.TransformationMode.SmoothTransformation))
        else: self.setPixmap(QPixmap());self.setText(self.caption)
    def mouseReleaseEvent(self,event):
        if event.button()==Qt.MouseButton.LeftButton and self.original:
            self.open_preview()
        super().mouseReleaseEvent(event)
    def open_preview(self):
        if not self.original:return
        if self.dialog is None:
            self.dialog=ImagePreviewDialog(self.original,self.caption,self)
        self.dialog.show();self.dialog.raise_();self.dialog.activateWindow()
    def resizeEvent(self,event):
        super().resizeEvent(event);self.update_image()

class Mode(QScrollArea):
    def __init__(self,extracting=False):
        super().__init__();self.extracting=extracting;self.picture=None;self.result=None;self.saved=None
        self.setWidgetResizable(True);self.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOn)
        content=QWidget();content.setObjectName('workspace');outer=QVBoxLayout(content);outer.setContentsMargins(0,16,0,8)
        card=QFrame();card.setObjectName('panel');card.setMinimumWidth(0)
        card.setSizePolicy(QSizePolicy.Policy.Ignored,QSizePolicy.Policy.Preferred)
        layout=QVBoxLayout(card);layout.setContentsMargins(16,16,16,16);layout.setSpacing(14)
        layout.addWidget(text('Ekstrak Pesan' if extracting else 'Sisipkan Pesan','sectionTitle'))
        self.inner=ActionStatusPanel();columns=QBoxLayout(QBoxLayout.Direction.LeftToRight,self.inner);columns.setContentsMargins(0,0,0,0);columns.setSpacing(16)
        actions=QWidget();actions.setMinimumWidth(0);left=QVBoxLayout(actions);left.setContentsMargins(0,0,0,0);left.setSpacing(10)
        self.choose=button('Pilih Gambar PNG' if extracting else 'Pilih Gambar');left.addWidget(self.choose)
        self.message=QPlainTextEdit();self.message.setObjectName('formInput');self.message.setStyleSheet("QPlainTextEdit{font-family:'Poppins';font-size:13px;color:#203B59;background:white;border:1px solid #CFDBE8;border-radius:8px;padding:10px;}");self.message.setFixedHeight(126)
        self.message.setPlaceholderText('Pesan akan tampil setelah ekstraksi.' if extracting else 'Masukkan pesan yang ingin disisipkan ke dalam gambar...')
        self.message.setReadOnly(extracting);self.message.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.message.setLineWrapMode(QPlainTextEdit.LineWrapMode.WidgetWidth)
        self.message.setWordWrapMode(QTextOption.WrapMode.WrapAnywhere)
        left.addWidget(text('Pesan hasil' if extracting else 'Pesan teks','fieldLabel'));left.addWidget(self.message)
        self.run=button('Ekstrak Pesan' if extracting else 'Sisipkan Pesan',True);left.addWidget(self.run)
        self.clear=button('Bersihkan');left.addWidget(self.clear)
        self.output=button('Salin Pesan' if extracting else 'Simpan Gambar',not extracting);left.addWidget(self.output)
        self.progress=QProgressBar();self.progress.setRange(0,0);self.progress.setFixedHeight(6);self.progress.setTextVisible(False)
        policy=self.progress.sizePolicy();policy.setRetainSizeWhenHidden(True);self.progress.setSizePolicy(policy);self.progress.hide();left.addWidget(self.progress);left.addStretch()
        self.status_panel=QFrame();self.status_panel.setObjectName('stegoStatus')
        self.status_panel.setStyleSheet('QFrame#stegoStatus{background:#F5F8FC;border:1px solid #DCE5F0;border-radius:10px;} QFrame#stegoRow{background:white;border:1px solid #E4EAF2;border-radius:7px;}')
        right=QVBoxLayout(self.status_panel);right.setContentsMargins(12,12,12,12);right.setSpacing(8)
        right.addWidget(text('Status & hasil','fieldLabel'));self.rows=[]
        width=self.fontMetrics().horizontalAdvance('Penyimpanan')+8
        def row(title,initial,lines=2):
            box=QFrame();box.setObjectName('stegoRow');grid=QGridLayout(box);grid.setContentsMargins(10,8,10,8);grid.setHorizontalSpacing(12)
            label=StableLabel(title);label.setSizePolicy(QSizePolicy.Policy.Fixed,QSizePolicy.Policy.Fixed);label.setFixedWidth(width)
            value=StableLabel(initial,lines);grid.setColumnMinimumWidth(0,width);grid.setColumnStretch(1,1)
            grid.addWidget(label,0,0,Qt.AlignmentFlag.AlignVCenter);grid.addWidget(value,0,1,Qt.AlignmentFlag.AlignVCenter)
            right.addWidget(box);self.rows.append((label,value,box));return value
        self.info=row('Gambar','Belum memilih gambar.')
        self.capacity=row('Integritas' if extracting else 'Kapasitas','Belum diperiksa.')
        self.process=row('Proses','Belum dijalankan.')
        self.status=row('Hasil','Belum ada hasil.')
        self.storage=row('Pesan' if extracting else 'Penyimpanan','Belum diekstraksi.' if extracting else 'Belum disimpan.')
        columns.addWidget(actions,0,Qt.AlignmentFlag.AlignTop);columns.addWidget(self.status_panel,1,Qt.AlignmentFlag.AlignTop);layout.addWidget(self.inner)
        self.before=Preview('Gambar Asli');self.after=Preview('Gambar Steganografi')
        if not extracting:
            previews=QHBoxLayout();previews.setSpacing(12)
            self.preview_metrics=[]
            for preview in (self.before,self.after):
                frame=QWidget();frame.setMinimumWidth(0)
                frame.setSizePolicy(QSizePolicy.Policy.Ignored,QSizePolicy.Policy.Preferred)
                area=QVBoxLayout(frame);area.setContentsMargins(0,0,0,0);area.setSpacing(8)
                area.addWidget(text(preview.caption,'fieldLabel'));area.addWidget(preview)
                size_label=QLabel('— KB');size_label.setObjectName('fieldLabel')
                dimensions=QLabel('— × — piksel');dimensions.setObjectName('small')
                for label in (size_label,dimensions):
                    label.setAlignment(Qt.AlignmentFlag.AlignHCenter | Qt.AlignmentFlag.AlignVCenter)
                    label.setMinimumWidth(0)
                    label.setSizePolicy(QSizePolicy.Policy.Ignored,QSizePolicy.Policy.Fixed)
                    label.setFixedHeight(label.fontMetrics().lineSpacing()+6)
                    area.addWidget(label)
                self.preview_metrics.append((size_label,dimensions))
                previews.addWidget(frame,1)
            layout.addLayout(previews)
            self.size_comparison=QLabel('Selisih ukuran: belum tersedia.')
            self.size_comparison.setObjectName('small')
            self.size_comparison.setAlignment(Qt.AlignmentFlag.AlignHCenter | Qt.AlignmentFlag.AlignVCenter)
            self.size_comparison.setMinimumWidth(0)
            self.size_comparison.setSizePolicy(QSizePolicy.Policy.Ignored,QSizePolicy.Policy.Fixed)
            self.size_comparison.setFixedHeight(self.size_comparison.fontMetrics().lineSpacing()+6)
            layout.addWidget(self.size_comparison)
        self.result_panel = ResultPanel()
        self.result_panel.setMaximumHeight(16777215)
        self.result_panel.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self.reset_verification()
        layout.addWidget(self.result_panel)
        help=HelpPanel('1. Pilih PNG.\n2. Ekstrak pesan.\n3. Salin pesan yang valid.' if extracting else '1. Pilih PNG, JPG, atau JPEG.\n2. Isi pesan dan sisipkan.\n3. Hasil disimpan sebagai PNG.',
                       'LSB menyembunyikan pesan, bukan mengenkripsinya. SHA-256 mendeteksi kerusakan, bukan identitas pengirim.\nGambar maksimal 4 juta piksel / 20 MiB.')
        help.summary.hide();help.statuses.addWidget(text('RGB 1 bit per kanal; alpha dipertahankan.','small',True))
        self.columns=ModuleColumns(card,help);outer.addWidget(self.columns);outer.addStretch();self.setWidget(content);self.columns.bind_viewport(self.viewport())

    def reset_verification(self):
        description = (
            'Jalankan ekstraksi untuk memeriksa pesan pada gambar PNG.' if self.extracting
            else 'Jalankan penyisipan pesan untuk melihat hasil proses.'
        )
        self.result_panel.show_result('Belum Diverifikasi', description)

class Signals(QObject): done=Signal(object)
@session_job
class Job(QRunnable):
    def __init__(self,operation,args):
        super().__init__();self.operation=operation;self.args=args;self.signals=Signals()
    @Slot()
    def run(self):
        try:
            if self.operation=='read':
                path, extracting = self.args
                reader = open_png if extracting else open_cover
                value = reader(path)
                value.source_file_size=value.path.stat().st_size
            else:
                fn={'embed':embed,'extract':extract,'save':save_png}[self.operation]
                value=fn(*self.args)
            result={'result':value}
        except StegoError as error: result={'error':str(error)}
        except Exception: result={'error':'Proses gagal. Periksa gambar, akses, dan sumber daya komputer.'}
        self.args=None;self.signals.done.emit(result)

class SteganographyPage(QWidget):
    def __init__(self):
        super().__init__();self.setObjectName('workspace');self.busy=False;self.pool=QThreadPool(self);self.pool.setMaxThreadCount(1)
        layout=QVBoxLayout(self);layout.setContentsMargins(0,12,0,0)
        self.modes=QTabWidget();self.modes.setObjectName('cryptoModes');self.modes.setDocumentMode(True)
        self.embedding=Mode();self.extraction=Mode(True)
        self.modes.addTab(self.embedding,'Sisipkan Pesan');self.modes.addTab(self.extraction,'Ekstrak Pesan');layout.addWidget(self.modes)
        for mode in (self.embedding,self.extraction):
            mode.choose.clicked.connect(lambda checked=False,m=mode:self.choose(m))
            mode.clear.clicked.connect(lambda checked=False,m=mode:self.reset(m))
            mode.run.clicked.connect(lambda checked=False,m=mode:self.start(m))
            mode.output.clicked.connect(lambda checked=False,m=mode:self.output(m))
        self.embedding.message.textChanged.connect(self.changed);self.refresh()
    def refresh(self):
        self.modes.tabBar().setEnabled(not self.busy)
        for m in (self.embedding,self.extraction):
            valid=False
            if m.picture:
                if m.extracting: valid=True
                else:
                    try: valid=len(message_bytes(m.message.toPlainText()))<=m.picture.capacity
                    except StegoError: pass
            m.choose.setEnabled(not self.busy);m.clear.setEnabled(not self.busy)
            m.message.setEnabled(not self.busy);m.run.setEnabled(not self.busy and valid)
            m.output.setEnabled(not self.busy and m.result is not None and (m.extracting or m.saved is None))
        self.update_preview_metrics()
    def update_preview_metrics(self):
        m=self.embedding
        original=getattr(m.picture,'source_file_size',None) if m.picture else None
        output=len(m.result.png) if m.result is not None else None
        dimensions=f'{m.picture.image.width} × {m.picture.image.height} piksel' if m.picture else '— × — piksel'
        for (size_label,dimension_label),size in zip(m.preview_metrics,(original,output)):
            size_label.setText(f'{size/1000:,.2f} KB' if size is not None else '— KB')
            size_label.setToolTip(f'{size:,} byte' if size is not None else '')
            dimension_label.setText(dimensions if size is not None else '— × — piksel')
        if original and output is not None:
            delta=output-original
            m.size_comparison.setText(f'Selisih ukuran: {delta/1000:+,.2f} KB ({delta/original*100:+.2f}%)')
            m.size_comparison.setToolTip(f'{delta:+,} byte dibandingkan gambar asli. Ukuran hasil adalah ukuran PNG yang akan disimpan.')
        else:
            m.size_comparison.setText('Selisih ukuran: belum tersedia.')
            m.size_comparison.setToolTip('')
    def reset(self,m):
        if self.busy:return
        m.picture=m.result=m.saved=None;m.message.clear();m.before.display();m.after.display()
        m.reset_verification()
        for label,value in ((m.info,'Belum memilih gambar.'),(m.capacity,'Belum diperiksa.'),(m.process,'Belum dijalankan.'),(m.status,'Belum ada hasil.'),(m.storage,'Belum diekstraksi.' if m.extracting else 'Belum disimpan.')):
            label.setText(value);status_tone(label)
        self.refresh()
    def changed(self):
        m=self.embedding
        m.reset_verification()
        m.result=m.saved=None;m.after.display();m.process.setText('Belum dijalankan.');m.status.setText('Belum ada hasil.');m.storage.setText('Belum disimpan.')
        for label in (m.process,m.status,m.storage):status_tone(label)
        if m.picture:
            try:
                size=len(m.message.toPlainText().encode('utf-8'))
                m.capacity.setText(f'{size/1000:,.2f} / {m.picture.capacity/1000:,.2f} KB pesan\n'+('Kapasitas mencukupi.' if 0<size<=m.picture.capacity else 'Isi pesan.' if size==0 else 'Kapasitas tidak cukup.'))
            except UnicodeError:m.capacity.setText('Pesan UTF-8 tidak valid.')
        self.refresh()
    @session_entry
    def choose(self,m):
        if self.busy:return
        try: initial=str(stego_folder()) if m.extracting else ''
        except StegoError as e:m.status.setText(str(e));return
        image_filter = 'Gambar PNG (*.png)' if m.extracting else 'Gambar PNG dan JPEG (*.png *.jpg *.jpeg)'
        path,_=QFileDialog.getOpenFileName(self,m.choose.text(),initial,image_filter)
        if not session_valid(self):return
        if path:self.select_path(m,path)
    @session_entry
    def select_path(self,m,path):
        if self.busy:return
        self.reset(m);self.launch(m,'read',path,m.extracting)
    @session_entry
    def start(self,m):
        if self.busy or not m.picture:return
        if m.extracting:self.launch(m,'extract',m.picture.path)
        else:
            if not m.run.isEnabled():return
            self.launch(m,'embed',m.picture,m.message.toPlainText())
    @session_entry
    def launch(self,m,operation,*args):
        self.busy=True;self.active=m;self.operation=operation
        m.process.setText('Sedang memproses…');status_tone(m.process);m.progress.show();self.refresh()
        self.job=Job(operation,args);self.job.signals.done.connect(session_callback(self.completed, self.job.session));self.pool.start(self.job)
    @Slot(object)
    @session_entry
    def completed(self,payload):
        m=self.active;operation=self.operation;self.busy=False;m.progress.hide()
        if 'error' in payload:
            m.process.setText('Proses gagal.');m.status.setText(payload['error']);status_tone(m.process,'error')
            if operation!='save':
                title = 'Verifikasi Gagal' if m.extracting else 'Penyisipan Gagal'
                m.result_panel.show_result(title, payload['error'], 'error')
                m.result=m.saved=None
                if m.extracting:m.message.clear();m.capacity.setText('Belum terverifikasi.');m.storage.setText('Tidak ada pesan valid.')
        else:
            result=payload['result']
            if operation=='read':
                m.picture=result;m.info.setText(f'{result.path.name}\n{result.source_format} · {result.image.width} × {result.image.height} · {result.image.mode}')
                m.process.setText('Gambar berhasil dipilih.');m.status.setText('Siap diproses.')
                if not m.extracting:
                    m.before.display(image=result.image);self.changed()
                    m.process.setText('Gambar berhasil dipilih.')
            elif operation=='embed':
                m.result=result;m.process.setText('Berhasil disisipkan.');m.status.setText('Ekstraksi ulang identik.\nPNG siap disimpan.');m.after.display(result.png)
                status_tone(m.process,'success')
                m.result_panel.show_result('Penyisipan Berhasil', 'Pesan berhasil disisipkan ke dalam gambar PNG.', 'success')
            elif operation=='extract':
                m.picture,message=result;m.result=message;m.message.setPlainText(message)
                m.process.setText('Ekstraksi berhasil.');m.capacity.setText('Checksum terverifikasi.');m.status.setText('Pesan UTF-8 dipulihkan.');m.storage.setText(f'{len(message.encode("utf-8"))/1000:,.2f} KB pesan')
                status_tone(m.process,'success');status_tone(m.capacity,'success')
                m.result_panel.show_result('Verifikasi Berhasil', 'Pesan berhasil diekstraksi dan integritas payload terverifikasi.', 'success')
            else:
                m.saved=result;m.process.setText('Penyimpanan berhasil.');m.storage.setText(f'Tersimpan\n{result}');status_tone(m.storage,'success')
        self.job=None;self.refresh()
    @session_entry
    def output(self,m):
        if self.busy or m.result is None:return
        if m.extracting:
            QApplication.clipboard().setText(m.result);m.storage.setText('Pesan disalin ke clipboard.');return
        if m.saved:return
        try: suggested=stego_folder()/(m.picture.path.stem+'_stego.png')
        except StegoError as e:m.status.setText(str(e));return
        path,_=QFileDialog.getSaveFileName(self,'Simpan Gambar Steganografi',str(suggested),'Gambar PNG (*.png)')
        if not session_valid(self):return
        if path:self.launch(m,'save',m.result,path)
