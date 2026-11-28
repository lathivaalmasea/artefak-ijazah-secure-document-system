from .session_guard import session_job, session_entry, session_callback, session_valid
"""Simple document hash-chain UI; no edits to documents or other crypto modules."""
from pathlib import Path
from PySide6.QtCore import Qt,QObject,QRunnable,QThreadPool,Signal,Slot,QTimer,QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (QWidget,QFrame,QVBoxLayout,QHBoxLayout,QBoxLayout,QGridLayout,QLabel,
 QDialog,QScrollArea,QFileDialog,QTableWidget,QTableWidgetItem,QHeaderView,QAbstractItemView,
 QProgressBar,QSizePolicy,QMessageBox,QApplication)
from .crypto import button
from .documents import text
from .file_crypto import StableLabel,results_root
from .module_layout import status_tone
from .blockchain_visualization import BlockVisualization
from crypto_core.session_guard import current_session
from crypto_core.blockchain_view import ActiveChainView
from crypto_core.blockchain_recovery import ManualTestRecovery
from crypto_core.blockchain import (ChainStore,ChainError,InvalidChainError,MigrationRequired,hash_asset,
 validation_report,sha256_process)


def chain_path():return results_root()/'Blockchain'/'Data'/'blockchain.json'

def check_text(value):return 'Cocok' if value is True else 'Tidak cocok' if value is False else 'Belum diperiksa'

def block_detail_rows(chain,index):
 report=validation_report(chain)
 b=chain['blocks'][index]
 checked=next((row for row in report['blocks'] if row['position']==index),{})
 process=sha256_process(b['asset_size'])
 return [('Index',b['index']),('Timestamp UTC',b['time']),('Jenis blok','Genesis' if b['kind']=='genesis' else 'Dokumen'),
  ('Nama dokumen',b['asset_name']),('Ukuran input tercatat',f'{process["input_bytes"]:,} byte'),
  ('asset_sha256',b['asset_sha256']),('previous_hash',b['previous_hash']),('current_hash',b['current_hash']),
  ('Hitung ulang current_hash',checked.get('computed_hash') or 'Belum diperiksa'),
  ('Kecocokan index',check_text(checked.get('index_ok'))),('Kecocokan previous_hash',check_text(checked.get('previous_ok'))),
  ('Kecocokan current_hash',check_text(checked.get('current_ok'))),('Status rantai','Valid' if report['valid'] else report['error']),
  ('Identitas rantai',chain['chain_id']),('Blok internal SHA-256',f'{process["block_bytes"]} byte'),
  ('Jumlah blok setelah padding',process['padded_blocks']),('Keluaran SHA-256','256 bit / 64 karakter heksadesimal'),
  ('Arti hash','asset_sha256: byte dokumen; previous_hash: blok sebelumnya; current_hash: metadata blok ini.'),
  ('Cakupan penjelasan','Ukuran input saat pencatatan dan hasil hashlib; bukan setiap operasi kompresi SHA-256.')]

class BlockDialog(QDialog):
 def __init__(self,title,parent=None):
  super().__init__(parent);self.rows=[];self.setObjectName('moduleDetails');self.setWindowTitle(title)
  self.setWindowModality(Qt.WindowModality.WindowModal);self.resize(800,580);self.setMinimumSize(440,320)
  layout=QVBoxLayout(self);layout.setContentsMargins(20,20,20,20);layout.setSpacing(12)
  layout.addWidget(text(title,'sectionTitle'))
  self.table=QTableWidget(0,2);self.table.horizontalHeader().hide();self.table.verticalHeader().hide()
  self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers);self.table.setWordWrap(True)
  self.table.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
  self.table.horizontalHeader().setSectionResizeMode(1,QHeaderView.ResizeMode.Stretch)
  self.table.setStyleSheet('QTableWidget{background:white;border:1px solid #DCE5F0;border-radius:8px;color:#203B59;gridline-color:#E4EAF2;}')
  layout.addWidget(self.table,1)
  actions=QHBoxLayout();self.copy_button=button('Salin Detail');self.copy_button.clicked.connect(self.copy_details)
  actions.addWidget(self.copy_button);actions.addStretch();close=button('Tutup');close.clicked.connect(self.close);actions.addWidget(close);layout.addLayout(actions)
 def set_rows(self,rows):
  self.rows=list(rows);self.table.setRowCount(len(self.rows))
  self.copy_button.setEnabled(bool(self.rows))
  for index,(name,value) in enumerate(self.rows):
   value=str(value)
   visible=' '.join(value[i:i+8] for i in range(0,len(value),8)) if len(value)==64 and all(c in '0123456789abcdef' for c in value) else value
   for col,content in enumerate((str(name),visible)):
    item=QTableWidgetItem(content);item.setToolTip(value if col else str(name))
    item.setTextAlignment(Qt.AlignmentFlag.AlignLeft|Qt.AlignmentFlag.AlignVCenter)
    self.table.setItem(index,col,item)
  self.adjust_rows()
 def text(self):return '\n'.join(f'{key}: {value}' for key,value in self.rows)
 @session_entry
 def copy_details(self):
  if self.rows:QApplication.clipboard().setText(self.text())
 def adjust_rows(self):
  self.table.setColumnWidth(0,max(135,min(230,self.width()//3)));self.table.resizeRowsToContents()
 def resizeEvent(self,event):
  super().resizeEvent(event)
  if hasattr(self,'table'):QTimer.singleShot(0,self.adjust_rows)
 def showEvent(self,event):
  super().showEvent(event);QTimer.singleShot(0,self.adjust_rows)

class ResultPanel(QFrame):
 def __init__(self,parent=None):
  super().__init__(parent);self.setObjectName('blockResult');self.setFixedHeight(96);self.setMinimumWidth(0)
  self.setSizePolicy(QSizePolicy.Policy.Ignored,QSizePolicy.Policy.Fixed)
  self.setStyleSheet("""
   QFrame#blockResult{background:#F5F8FC;border:1px solid #DCE5F0;border-radius:8px;}
   QFrame#blockResult[tone="success"]{background:#EFF8F2;border-color:#A9CFB7;}
   QFrame#blockResult[tone="error"]{background:#FFF4F3;border-color:#E4B7B0;}
  """)
  layout=QVBoxLayout(self);layout.setContentsMargins(14,12,14,12);layout.setSpacing(6);layout.setAlignment(Qt.AlignmentFlag.AlignVCenter)
  self.title=text('','fieldLabel',True);self.description=text('','small',True)
  for label in (self.title,self.description):
   label.setMinimumWidth(0);label.setSizePolicy(QSizePolicy.Policy.Ignored,QSizePolicy.Policy.Preferred)
   label.setAlignment(Qt.AlignmentFlag.AlignCenter);layout.addWidget(label)
 def show_result(self,title,description,tone='neutral'):
  self.title.setText(title);self.description.setText(description)
  for item in (self,self.title,self.description):status_tone(item,tone)

class ChainResultPanel(ResultPanel):
 def __init__(self):
  super().__init__();self.setFixedHeight(128)
  self.identity=text('Rantai Aktif','small');self.identity.setAlignment(Qt.AlignmentFlag.AlignCenter)
  self.layout().insertWidget(0,self.identity)
  self.reset_results()
 def show_result(self,title,description,tone='neutral',identity='Rantai Aktif'):
  self.identity.setText(identity)
  super().show_result(title,description,tone)
 def reset_results(self):
  self.show_result('Belum Divalidasi','Jalankan Validasi Rantai untuk memeriksa rantai aktif.')
  self.title.setToolTip('');self.description.setToolTip('')

class BlockchainResultPanel(ChainResultPanel):
 """One visible result surface; legacy aliases retain session-cleanup compatibility."""
 def show_result(self,title,description,tone='neutral',identity='Hasil Validasi Rantai'):
  super().show_result(title,description,tone,identity)
  self.identity.setVisible(bool(identity))
  self.setToolTip('');self.title.setToolTip('');self.description.setToolTip('')
 def reset_results(self):
  self.show_result('Belum Diverifikasi','Jalankan Verifikasi Dokumen atau Validasi Rantai untuk melihat hasil pemeriksaan.',identity='')
  self.setToolTip('');self.title.setToolTip('');self.description.setToolTip('')

class ResultPanels(QWidget):
 def __init__(self,left,right):
  super().__init__();self.setMinimumWidth(0)
  self.row=QHBoxLayout(self);self.row.setContentsMargins(0,0,0,0);self.row.setSpacing(14)
  self.row.addWidget(left,1);self.row.addWidget(right,1)
 def resizeEvent(self,event):
  super().resizeEvent(event)
  self.row.setDirection(QBoxLayout.Direction.LeftToRight if self.width()>=720 else QBoxLayout.Direction.TopToBottom)

class Signals(QObject):done=Signal(object)
@session_job
class Job(QRunnable):
 def __init__(self,fn,args):
  super().__init__();self.fn=fn;self.args=args;self.signals=Signals()
 @Slot()
 def run(self):
  try:
   result=self.fn(*self.args);payload={'result':result}
   chain=result if isinstance(result,dict) and 'chain_id' in result else result.get('chain') if isinstance(result,dict) else result[0] if isinstance(result,tuple) and result and isinstance(result[0],dict) and 'chain_id' in result[0] else None
   if chain is not None:payload['validation']=validation_report(chain)
  except MigrationRequired as error:payload={'error':str(error),'backup':error.backup,'source_digest':error.source_digest}
  except InvalidChainError as error:payload={'error':str(error),'invalid_chain':True}
  except ChainError as error:payload={'error':str(error),'failure_kind':'input'}
  except Exception:payload={'error':'Proses gagal; periksa file, akses penyimpanan, dan sumber daya komputer.','failure_kind':'technical'}
  self.args=None;self.signals.done.emit(payload)

class BlockchainPage(QWidget):
 def __init__(self,store=None):
  super().__init__();self.setObjectName('workspace')
  path=chain_path();self.store=store or ChainStore(path,legacy_path=path.parent.parent/'rantai.json')
  self.busy=False;self.started=False;self.had_loaded=False;self.chain=None;self.document=None
  self.job=None;self.migration=None;self.session_paths={};self.last_copy=None;self.last_selection=None
  self.recovery=ManualTestRecovery(self.store);self.recovery_ready=False;self.reader=ActiveChainView(self.store);self.write_blocked=False;self.valid_chain=False
  self.pool=QThreadPool(self);self.pool.setMaxThreadCount(1)
  outer=QVBoxLayout(self);outer.setContentsMargins(0,12,0,0)
  self.scroll=QScrollArea();self.scroll.setWidgetResizable(True)
  self.scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
  self.scroll.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOn)
  content=QWidget();content.setObjectName('workspace');body=QVBoxLayout(content);body.setContentsMargins(0,16,0,8)
  card=QFrame();card.setObjectName('panel');card.setMinimumWidth(0)
  card.setSizePolicy(QSizePolicy.Policy.Ignored,QSizePolicy.Policy.Preferred)
  layout=QVBoxLayout(card);layout.setContentsMargins(20,20,20,20);layout.setSpacing(14)
  layout.addWidget(text('Dokumen','sectionTitle'))
  self.file_info=StableLabel('Belum ada dokumen dipilih.',2)
  self.record_status=StableLabel('Belum dicatat.',2)
  self.choose_button=button('Pilih Dokumen');self.add_button=button('Catat ke Blockchain',True)
  actions=QHBoxLayout();actions.setSpacing(12);actions.addWidget(self.choose_button);actions.addWidget(self.add_button);actions.addStretch()
  layout.addLayout(actions);layout.addWidget(self.file_info);layout.addWidget(self.record_status)
  self.new_chain_button=button('Mulai Rantai Baru');self.new_chain_button.hide();layout.addWidget(self.new_chain_button,0,Qt.AlignmentFlag.AlignLeft)
  heading=QHBoxLayout();heading.addWidget(text('Daftar Blockchain','sectionTitle'));heading.addStretch()
  self.reload_button=button('Muat Ulang');self.detail_button=button('Detail Blok')
  self.folder_button=button('Buka Folder');heading.addWidget(self.folder_button)
  heading.addWidget(self.reload_button);heading.addWidget(self.detail_button);layout.addLayout(heading)
  self.table=QTableWidget(0,5);self.table.setHorizontalHeaderLabels(['#','Dokumen','Waktu UTC','Jenis','Validasi'])
  self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows);self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
  self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers);self.table.setWordWrap(False)
  self.table.setTextElideMode(Qt.TextElideMode.ElideMiddle);self.table.setMinimumWidth(0);self.table.setFixedHeight(216)
  self.table.setSizePolicy(QSizePolicy.Policy.Ignored,QSizePolicy.Policy.Fixed);self.table.verticalHeader().hide()
  header=self.table.horizontalHeader();header.setMinimumSectionSize(24);header.setSectionResizeMode(QHeaderView.ResizeMode.Fixed)
  header.setSectionResizeMode(1,QHeaderView.ResizeMode.Stretch)
  self.table.setColumnWidth(0,32);self.table.setColumnWidth(2,162);self.table.setColumnWidth(3,76)
  self.table.setColumnWidth(4,96)
  self.table.setStyleSheet('QTableWidget{background:white;border:1px solid #DCE5F0;border-radius:8px;color:#203B59;gridline-color:#E4EAF2;} QHeaderView::section{background:#F5F8FC;border:none;padding:6px;color:#31506F;}')
  empty_layout=QVBoxLayout(self.table.viewport());empty_layout.setContentsMargins(12,42,12,12)
  self.empty_state=text('Belum ada dokumen tercatat','small',True)
  self.empty_state.setAlignment(Qt.AlignmentFlag.AlignCenter)
  self.empty_state.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
  empty_layout.addWidget(self.empty_state)
  self.table.itemSelectionChanged.connect(self.selection_changed);self.table.itemDoubleClicked.connect(self.details)
  layout.addWidget(self.table)
  layout.addWidget(text('Verifikasi','sectionTitle'))
  self.selected_label=StableLabel('Pilih blok dokumen dari daftar.',1);layout.addWidget(self.selected_label)
  self.verify_button=button('Verifikasi Dokumen',True);self.validate_button=button('Validasi Rantai',True)
  self.prepare_button=button('Siapkan Uji Manipulasi');self.restore_button=button('Pulihkan Blockchain')
  self.action_grid=QGridLayout();self.action_grid.setHorizontalSpacing(12);self.action_grid.setVerticalSpacing(14)
  for column in (0,1):self.action_grid.setColumnStretch(column,1)
  for index,control in enumerate((self.verify_button,self.validate_button,self.prepare_button,self.restore_button)):
   control.setFixedHeight(40);control.setSizePolicy(QSizePolicy.Policy.Expanding,QSizePolicy.Policy.Fixed)
   self.action_grid.addWidget(control,index//2,index%2)
  layout.addLayout(self.action_grid)
  self.copy_status=StableLabel('',2);layout.addWidget(self.copy_status)
  layout.addWidget(text('Visualisasi Blok','sectionTitle'))
  self.visualization=BlockVisualization();self.visualization.activated.connect(self.visual_block_selected);layout.addWidget(self.visualization)
  self.progress=QProgressBar();self.progress.setRange(0,0);self.progress.setTextVisible(False);self.progress.setFixedHeight(6)
  policy=self.progress.sizePolicy();policy.setRetainSizeWhenHidden(True);self.progress.setSizePolicy(policy);self.progress.hide();layout.addWidget(self.progress)
  self.result_panel=BlockchainResultPanel();self._result_kind=None
  self.document_panel=self.chain_panel=self.result_panel
  self.results=self.result_panel;layout.addWidget(self.result_panel)
  self.reset_document_result()
  note=text('Blockchain lokal memeriksa integritas byte, bukan keabsahan resmi dokumen.','small',True);layout.addWidget(note)
  self.chain_panel.setToolTip('Rantai lokal dapat ditulis ulang oleh pihak yang menguasai data; validasi internal bukan jaminan anti-manipulasi atau konsensus.')
  body.addWidget(card);body.addStretch();self.scroll.setWidget(content);outer.addWidget(self.scroll)
  self.detail_dialog=BlockDialog('Detail Blok',self)
  self.choose_button.clicked.connect(self.choose);self.add_button.clicked.connect(self.add)
  self.verify_button.clicked.connect(self.verify);self.validate_button.clicked.connect(lambda:self.launch('validate',self.recovery.inspect))
  self.prepare_button.clicked.connect(lambda:self.launch('prepare',self.recovery.prepare))
  self.restore_button.clicked.connect(lambda:self.launch('restore_preview',self.recovery.preview))
  self.folder_button.clicked.connect(self.open_folder)
  self.reload_button.clicked.connect(self.reload);self.detail_button.clicked.connect(self.details);self.new_chain_button.clicked.connect(self.start_new)
  self.refresh()
 def reset_document_result(self):
  self._result_kind=None;self.result_panel.reset_results()
 def show_document_result(self,title,description,tone='neutral'):
  self._result_kind='document';self.result_panel.show_result(title,description,tone,'Hasil Verifikasi Dokumen')
 def show_chain_result(self,report):
  self._result_kind='chain';self.result_panel.show_result('Rantai Valid' if report['valid'] else 'Rantai Tidak Valid',
   'Seluruh blok dan hubungan antarblok berhasil divalidasi.' if report['valid'] else report['error'],
   'success' if report['valid'] else 'error','Hasil Validasi Rantai')
 def selected_index(self):
  index=self.table.currentRow()
  return index if self.chain is not None and 0<=index<len(self.chain['blocks']) else None
 def selected_key(self):
  index=self.selected_index()
  return (self.chain['chain_id'],self.chain['blocks'][index]['current_hash']) if index is not None else None
 def selection_changed(self):
  key=self.selected_key();index=self.selected_index()
  if key!=self.last_selection:
   self.last_selection=key;self.last_copy=None
   if self._result_kind=='document':self.reset_document_result()
  self.visualization.set_selected(index)
  self.selected_label.setText(f'Blok #{index}: {self.chain["blocks"][index]["asset_name"]}' if index is not None else 'Pilih blok dokumen dari daftar.')
  self.refresh()
 def refresh(self):
  index=self.selected_index();loaded=self.chain is not None;selected=loaded and index is not None and index>0
  if not loaded:
   self.visualization.clear_private();self.write_blocked=False;self.valid_chain=False;self.recovery_ready=False
   if not session_valid(self):
    self.reset_document_result()
  self.empty_state.setVisible(loaded and len(self.chain['blocks'])==1)
  for widget in (self.choose_button,self.reload_button,self.folder_button):widget.setEnabled(not self.busy)
  self.add_button.setEnabled(not self.busy and loaded and self.valid_chain and self.document is not None and not self.write_blocked)
  self.verify_button.setEnabled(not self.busy and selected and self.valid_chain and not self.write_blocked)
  self.validate_button.setEnabled(not self.busy and self.started)
  self.detail_button.setEnabled(not self.busy and index is not None)
  self.prepare_button.setEnabled(not self.busy and loaded and self.valid_chain and not self.write_blocked)
  self.restore_button.setEnabled(not self.busy and self.started and self.recovery_ready)
  self.new_chain_button.setEnabled(not self.busy and self.migration is not None);self.table.setEnabled(not self.busy)
 @session_entry
 def open_store(self):
  if not self.started:
   self.started=True;self.launch('initialize',self.recovery.initialize)
 @session_entry
 def launch(self,operation,fn,*args):
  if self.busy:return
  if operation=='validate':
   self._result_kind='chain';self.result_panel.show_result('Sedang Memeriksa','Integritas rantai aktif sedang diperiksa.',identity='Hasil Validasi Rantai')
  elif operation in ('append','restore'):self.reset_document_result()
  self.busy=True;self.operation=operation;self.progress.show();self.refresh()
  self.job=Job(fn,args);self.job.signals.done.connect(session_callback(self.completed, self.job.session));self.pool.start(self.job)
 def reload(self):
  if self.busy:return
  if not self.started:self.open_store()
  elif not self.had_loaded and not self.store.path.exists() and self.migration is None:self.launch('initialize',self.recovery.initialize)
  else:self.launch('load',self.recovery.inspect)
 @session_entry
 def choose(self):
  if self.busy:return
  path,_=QFileDialog.getOpenFileName(self,'Pilih Dokumen','','Dokumen (*.pdf *.docx *.artefak)')
  if not session_valid(self):return
  if path:self.select_path(path)
 @session_entry
 def select_path(self,path):
  if self.busy:return
  self.document=None;self.file_info.setText('Membaca dokumen...');self.reset_document_result();self.launch('select',hash_asset,path)
 def add(self):
  if not self.busy and self.chain is not None and self.document:
   self.record_status.setText('Sedang mencatat dokumen...');status_tone(self.record_status)
   self.launch('append',self.reader.append,self.document['path'])
 @session_entry
 def verify(self):
  index=self.selected_index()
  if self.busy or index is None or index==0:return
  path,_=QFileDialog.getOpenFileName(self,'Pilih Dokumen untuk Verifikasi','','Dokumen (*.pdf *.docx *.artefak)')
  if not session_valid(self):return
  if path:
   self.show_document_result('Sedang Memeriksa','Hash dokumen sedang dibandingkan dengan blok terpilih.')
   self.launch('verify',self.reader.verify_asset,index,path,self.chain['blocks'][index]['current_hash'])
  else:self.show_document_result('Verifikasi Dibatalkan','Pemilihan dokumen dibatalkan; tidak ada pemeriksaan baru.')
 @session_entry
 def open_folder(self):
  folder=self.store.path.parent
  if not folder.is_dir():
   self.record_status.setText('Folder data Blockchain belum tersedia.');status_tone(self.record_status,'error');return
  if session_valid(self) and not QDesktopServices.openUrl(QUrl.fromLocalFile(str(folder))):
   self.record_status.setText('Folder data Blockchain tidak dapat dibuka.');status_tone(self.record_status,'error')
 @session_entry
 def visual_block_selected(self,payload):
  index,key,lease=payload
  if self.busy or self.chain is None or lease is not current_session():return
  if not 0<=index<len(self.chain['blocks']):return
  if key!=(self.chain['chain_id'],self.chain['blocks'][index]['current_hash']):return
  self.table.selectRow(index);self.details()
 @session_entry
 def start_new(self):
  if self.busy or self.migration is None:return
  answer=QMessageBox.question(self,'Mulai Rantai Baru','Data lama telah dicadangkan dan tidak akan dihapus. Buat Genesis baru pada Data/blockchain.json?',QMessageBox.StandardButton.Yes|QMessageBox.StandardButton.No,QMessageBox.StandardButton.No)
  if not session_valid(self):return
  if answer==QMessageBox.StandardButton.Yes:
   self.launch('initialize',self.store.start_new_after_backup,self.migration['backup'],self.migration['source_digest'])
 @session_entry
 def details(self,*args):
  index=self.selected_index()
  if self.busy or index is None:return
  self.launch('details',block_detail_rows,self.chain,index)
 def set_chain(self,chain,select_index=None,report=None):
  report=report or validation_report(chain)
  if self.chain!=chain:self.reset_document_result()
  old=self.selected_index();self.chain=chain;self.valid_chain=report['valid'];self.had_loaded=True;self.table.blockSignals(True)
  self.visualization.set_chain(chain,current_session())
  self.table.setRowCount(len(chain['blocks']))
  for row,b in enumerate(chain['blocks']):
   checked=report['blocks'][row] if row<len(report['blocks']) else {}
   block_status='Valid' if checked.get('valid') else 'Tidak valid' if checked.get('error') else 'Belum diperiksa'
   for col,value in enumerate((str(b['index']),b['asset_name'],b['time'][:19].replace('T',' '),'Genesis' if row==0 else 'Dokumen',block_status)):
    item=QTableWidgetItem(value);item.setToolTip(b['time'] if col==2 else value);self.table.setItem(row,col,item)
   self.table.item(row,4).setToolTip('Index: '+check_text(checked.get('index_ok'))+'\nPrevious hash: '+check_text(checked.get('previous_ok'))+'\nCurrent hash: '+check_text(checked.get('current_ok')))
  selected=select_index if select_index is not None else old if old is not None else 0
  self.table.selectRow(min(selected,len(chain['blocks'])-1));self.table.blockSignals(False);self.selection_changed()
  self.migration=None;self.new_chain_button.hide()
 def reveal(self,panel):QTimer.singleShot(0,lambda:self.scroll.ensureWidgetVisible(self.results if panel in (self.document_panel,self.chain_panel) else panel,0,8))
 @Slot(object)
 @session_entry
 def completed(self,payload):
  operation=self.operation;self.busy=False;self.progress.hide()
  if operation=='restore_preview' and 'error' not in payload:
   plan=payload['result'];self.job=None
   answer=QMessageBox.question(self,'Pulihkan Blockchain',
    f"Isi Blockchain aktif akan diganti dengan cadangan persiapan ({plan['saved_blocks']} blok). Kondisi aktif terakhir dicadangkan terlebih dahulu. Lanjutkan?",
    QMessageBox.StandardButton.Yes|QMessageBox.StandardButton.No,QMessageBox.StandardButton.No)
   if not session_valid(self) or answer!=QMessageBox.StandardButton.Yes:self.refresh();return
   if plan['override_required']:
    answer=QMessageBox.question(self,'Konfirmasi Penggantian Perubahan',
     f"Terdapat perubahan sah, tambahan blok, atau perubahan struktur setelah cadangan (aktif: {plan['current_blocks']} blok; cadangan: {plan['saved_blocks']} blok). Perubahan tersebut akan diganti. Setujui penggantian ini secara khusus?",
     QMessageBox.StandardButton.Yes|QMessageBox.StandardButton.No,QMessageBox.StandardButton.No)
    if not session_valid(self) or answer!=QMessageBox.StandardButton.Yes:self.refresh();return
   self.launch('restore',self.recovery.restore,plan,True,plan['override_required']);return
  if operation=='details':
   rows=[('Status','Pemeriksaan tidak selesai'),('Keterangan',payload['error'])] if 'error' in payload else payload['result']
   self.detail_dialog.set_rows(rows);self.detail_dialog.open();self.job=None;self.refresh();return
  if 'error' in payload:
   message=payload['error'];self.record_status.setText(message);status_tone(self.record_status,'error')
   if payload.get('backup'):
    self.migration=payload;self.new_chain_button.show();self.record_status.setToolTip(message+'\nCadangan: '+str(payload['backup']))
   if operation in ('initialize','load','validate') or (payload.get('invalid_chain') and operation in ('append','verify')):
    self.chain=None;self.write_blocked=False;self.valid_chain=False;self.table.setRowCount(0);self.selected_label.setText('Rantai aktif belum dapat dimuat.')
    self.reset_document_result()
    if operation!='verify':
     self._result_kind='chain';self.result_panel.show_result('Rantai Tidak Valid' if payload.get('invalid_chain') else 'Pemeriksaan Tidak Berhasil',message,'error','Hasil Validasi Rantai')
   if operation=='verify':
    self.show_document_result('Pemeriksaan Tidak Berhasil',message,'error');self.result_panel.setToolTip(message);self.reveal(self.result_panel)
   elif operation=='select':self.file_info.setText('Dokumen tidak dapat dibaca atau format tidak didukung.')
   elif operation in ('restore_preview','restore'):self.recovery_ready=False
  else:
   result=payload['result']
   if operation in ('initialize','load','validate','restore') and isinstance(result,dict) and 'report' in result:
    self.recovery_ready=result.get('recovery_available',False);self.write_blocked=result['write_blocked'];report=result['report']
    if result['chain'] is not None:self.set_chain(result['chain'],report=report)
    else:
     self.chain=None;self.valid_chain=False;self.table.setRowCount(0);self.visualization.clear_private();self.reset_document_result();self._result_kind='chain';self.result_panel.show_result('Gagal Membaca Rantai',report['error'],'error','Hasil Validasi Rantai')
    self.write_blocked=result['write_blocked']
    problem=result['warning']
    self.copy_status.setText(problem or result.get('message') or f"{len(result['chain']['blocks']) if result['chain'] else report['total_blocks']} blok pada Blockchain aktif.")
    status_tone(self.copy_status,'error' if problem else 'neutral')
    if operation in ('validate','restore'):
     if result['chain'] is not None:self.show_chain_result(report)
     self.reveal(self.result_panel)
   elif operation=='prepare':
    self.recovery_ready=True;self.copy_status.setText(result['message']);self.copy_status.setToolTip('Cadangan: '+result['backup_path']);status_tone(self.copy_status,'success');self.open_folder()
   elif operation=='initialize':
    self.set_chain(result,report=payload.get('validation'))
   elif operation=='select':
    self.document=result;self.file_info.setText(f'{result["name"]}\n{result["path"].suffix[1:].upper()} | {result["size"]/1024:,.2f} KiB');self.record_status.setText('Dokumen dipilih; belum dicatat.');status_tone(self.record_status)
   elif operation=='append':
    chain,asset=result;self.document=asset;self.set_chain(chain,len(chain['blocks'])-1,report=payload.get('validation'));self.record_status.setText('Dokumen berhasil dicatat ke Blockchain.');status_tone(self.record_status,'success')
   elif operation=='verify':
    chain,asset,matches=result;self.set_chain(chain,report=payload.get('validation'))
    self.show_document_result('Verifikasi Berhasil' if matches else 'Verifikasi Gagal','Dokumen sesuai dengan hash yang tercatat pada Blockchain.' if matches else 'Dokumen tidak sesuai dengan versi yang tercatat pada Blockchain.','success' if matches else 'error');self.document_panel.setToolTip('File diperiksa: '+str(asset['path']));self.reveal(self.document_panel)
  self.job=None;self.refresh()
