from .session_guard import commit_guard, require_session
"""Local SHA-256 hash chain. No consensus, encryption, or trusted timestamping."""
from contextlib import contextmanager
from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile
import uuid

VERSION=1
MAX_CHAIN_BYTES=16*1024*1024
MAX_BLOCKS=10000
MAX_ASSET_BYTES=100*1024*1024
ZERO='0'*64
FIELDS={'index','time','kind','asset_name','asset_sha256','asset_size','previous_hash','current_hash'}

class ChainError(ValueError): pass
class InvalidChainError(ChainError): pass

class MigrationRequired(ChainError):
    def __init__(self,message,backup,source_digest):
        super().__init__(message);self.backup=Path(backup);self.source_digest=source_digest


def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode('utf-8')

def unique_pairs(pairs):
    result={}
    for key,value in pairs:
        if key in result:raise ChainError('JSON memiliki nama field duplikat.')
        result[key]=value
    return result

def parse(data):
    try:return json.loads(data.decode('utf-8'),object_pairs_hook=unique_pairs,parse_constant=lambda _: (_ for _ in ()).throw(ChainError('Angka JSON tidak valid.')))
    except (UnicodeError,ValueError,TypeError,RecursionError) as error:
        raise ChainError('Data JSON rusak atau tidak valid: '+str(error)[:120]) from None

def digest(value):return hashlib.sha256(canonical(value)).hexdigest()
def valid_hash(value):return isinstance(value,str) and re.fullmatch('[0-9a-f]{64}',value) is not None

def block_hash(chain_id,block):
    return digest({'chain_id':chain_id,'version':VERSION,'block':{k:v for k,v in block.items() if k!='current_hash'}})

def timestamp():return datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%fZ')

def validate(chain,_report=None):
    if not isinstance(chain,dict) or set(chain)!={'version','chain_id','blocks'} or type(chain['version']) is not int or chain['version']!=VERSION:
        raise ChainError('Format atau versi rantai tidak didukung.')
    try:
        if str(uuid.UUID(chain['chain_id']))!=chain['chain_id']:raise ValueError()
    except (ValueError,TypeError,AttributeError):raise ChainError('Identitas rantai tidak valid.') from None
    blocks=chain['blocks']
    if not isinstance(blocks,list) or not 1<=len(blocks)<=MAX_BLOCKS:raise ChainError('Jumlah blok tidak valid.')
    previous=ZERO;previous_time=''
    for index,b in enumerate(blocks):
        row={'position':index,'index_ok':None,'previous_ok':None,'current_ok':None,'computed_hash':None,'valid':False,'error':''}
        if _report is not None:_report.append(row)
        if not isinstance(b,dict) or set(b)!=FIELDS:raise ChainError(f'Struktur blok #{index} tidak valid.')
        row['index_ok']=type(b['index']) is int and b['index']==index
        if not row['index_ok']:raise ChainError(f'Urutan blok #{index} tidak valid.')
        try:
            time=datetime.strptime(b['time'],'%Y-%m-%dT%H:%M:%S.%fZ')
            if time.strftime('%Y-%m-%dT%H:%M:%S.%fZ')!=b['time']:raise ValueError()
        except (ValueError,TypeError):raise ChainError(f'Waktu blok #{index} tidak valid.') from None
        if b['time']<previous_time:raise ChainError(f'Urutan waktu blok #{index} tidak valid.')
        if not isinstance(b['asset_name'],str) or not 1<=len(b['asset_name'])<=255 or any(ord(c)<32 for c in b['asset_name']):
            raise ChainError(f'Identitas aset blok #{index} tidak valid.')
        if type(b['asset_size']) is not int or not 0<=b['asset_size']<=MAX_ASSET_BYTES:raise ChainError(f'Ukuran aset blok #{index} tidak valid.')
        if not all(valid_hash(b[k]) for k in ('asset_sha256','previous_hash','current_hash')):raise ChainError(f'Hash blok #{index} tidak valid.')
        if index==0:
            if (b['kind'],b['asset_name'],b['asset_size'],b['asset_sha256'])!=('genesis','Genesis',0,hashlib.sha256(b'').hexdigest()):
                raise ChainError('Genesis Block tidak valid.')
        elif b['kind']!='asset' or b['asset_size']==0 or Path(b['asset_name']).suffix.lower() not in ('.pdf','.docx','.artefak'):
            raise ChainError(f'Aset blok #{index} tidak valid.')
        row['previous_ok']=b['previous_hash']==previous
        if not row['previous_ok']:raise ChainError(f'Hubungan Previous Hash blok #{index} tidak cocok.')
        row['computed_hash']=block_hash(chain['chain_id'],b)
        row['current_ok']=b['current_hash']==row['computed_hash']
        if not row['current_ok']:raise ChainError(f'Current Hash blok #{index} tidak cocok.')
        row['valid']=True
        previous=b['current_hash'];previous_time=b['time']
    return chain


def validation_report(chain):
    """Observe the main validator, stopping at its first failure; never repair."""
    rows=[];error=''
    try:validate(chain,_report=rows)
    except ChainError as problem:
        error=str(problem)
        if rows:rows[-1]['error']=error
    total=len(chain['blocks']) if isinstance(chain,dict) and isinstance(chain.get('blocks'),list) and len(chain['blocks'])<=MAX_BLOCKS else 0
    return {'valid':not error,'error':error,'blocks':rows,'total_blocks':total}


def inspect_chain_file(path):
    """Read-only inspection of a separate JSON file with the same validator."""
    require_session()
    report=validation_report(parse(read_bytes(path)))
    require_session()
    return report


def sha256_process(input_bytes):
    if type(input_bytes) is not int or not 0<=input_bytes<=MAX_ASSET_BYTES:
        raise ChainError('Ukuran input SHA-256 tidak valid.')
    return {'input_bytes':input_bytes,'block_bytes':64,'padded_blocks':(input_bytes+72)//64,
            'digest_bits':256,'hex_characters':64}


def genesis():
    chain={'version':VERSION,'chain_id':str(uuid.uuid4()),'blocks':[]}
    b={'index':0,'time':timestamp(),'kind':'genesis','asset_name':'Genesis','asset_sha256':hashlib.sha256(b'').hexdigest(),'asset_size':0,'previous_hash':ZERO}
    b['current_hash']=block_hash(chain['chain_id'],b);chain['blocks'].append(b);return validate(chain)


def hash_asset(path):
    try:
        path=Path(path).resolve(strict=True)
        if not path.is_file() or path.suffix.lower() not in ('.pdf','.docx','.artefak'):
            raise ChainError('Pilih dokumen PDF, Word (.docx), atau .artefak.')
        hasher=hashlib.sha256();total=0
        with path.open('rb') as stream:
            before=os.fstat(stream.fileno())
            if not 0<before.st_size<=MAX_ASSET_BYTES:raise ChainError('Aset harus nonkosong, maksimal 100 MiB.')
            while data:=stream.read(1024*1024):
                hasher.update(data);total+=len(data)
                if total>MAX_ASSET_BYTES:raise ChainError('Ukuran aset melebihi 100 MiB.')
            after=os.fstat(stream.fileno())
        if total!=before.st_size or before.st_size!=after.st_size or before.st_mtime_ns!=after.st_mtime_ns:
            raise ChainError('File berubah saat dibaca. Pilih ulang.')
        return {'path':path,'name':path.name,'size':total,'sha256':hasher.hexdigest()}
    except OSError:raise ChainError('Aset tidak tersedia atau tidak dapat dibaca.') from None


def append_block(chain,asset):
    validate(chain)
    if len(chain['blocks'])>=MAX_BLOCKS:raise ChainError('Batas 10.000 blok tercapai.')
    result=deepcopy(chain);last=result['blocks'][-1]
    b={'index':len(result['blocks']),'time':max(timestamp(),last['time']),'kind':'asset','asset_name':asset['name'],
       'asset_sha256':asset['sha256'],'asset_size':asset['size'],'previous_hash':last['current_hash']}
    b['current_hash']=block_hash(result['chain_id'],b);result['blocks'].append(b);return validate(result)


def read_bytes(path,maximum=MAX_CHAIN_BYTES):
    try:
        with Path(path).open('rb') as stream:data=stream.read(maximum+1)
    except OSError:raise ChainError('Catatan tidak tersedia atau tidak dapat dibaca; rantai tidak dibuat ulang.') from None
    if not data or len(data)>maximum:raise ChainError('Ukuran catatan kosong atau melebihi batas.')
    return data

def decode_chain(data):
    try:return validate(parse(data))
    except ChainError as error:raise InvalidChainError(str(error)) from None

def read_chain(path):return decode_chain(read_bytes(path))

@contextmanager
def writer_lock(path):
    lock=Path(str(path)+'.lock');owned=False
    try:
        try:
            descriptor=os.open(lock,os.O_CREAT|os.O_EXCL|os.O_WRONLY);owned=True
            with os.fdopen(descriptor,'w') as stream:stream.write(str(os.getpid()))
        except OSError:raise ChainError('Catatan sedang digunakan atau folder tidak dapat ditulis. Periksa file .lock jika proses sebelumnya terhenti.') from None
        yield
    finally:
        if owned:lock.unlink(missing_ok=True)


def publish(path,data,expected=None,new=False):
    require_session()
    path=Path(path);temporary=None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent,prefix='.chain-',suffix='.tmp',delete=False) as stream:
            temporary=Path(stream.name);stream.write(data);stream.flush();os.fsync(stream.fileno())
        if temporary.read_bytes()!=data:raise ChainError('Pemeriksaan penulisan catatan gagal.')
        # Potentially blocking preparation precedes final session admission.
        # ChainStore's writer_lock still serializes legitimate chain writers.
        if not new and read_bytes(path)!=expected:
            raise ChainError('Catatan berubah selama proses. Muat ulang sebelum mencatat.')
        with commit_guard():
            if new:os.link(temporary,path) # atomic, never overwrite an existing file
            else:os.replace(temporary,path)
        if read_bytes(path)!=data:raise ChainError('Data setelah penyimpanan tidak cocok. Muat ulang catatan.')
    except OSError:raise ChainError('Penyimpanan gagal. Periksa akses, ruang disk, atau pilih nama baru; file ekspor tidak ditimpa.') from None
    finally:
        if temporary is not None:temporary.unlink(missing_ok=True)

class ChainStore:
    def __init__(self,path,legacy_path=None):
        self.path=Path(path)
        self.root=self.path.parent.parent if self.path.parent.name=='Data' else self.path.parent
        self.legacy_path=Path(legacy_path) if legacy_path is not None else None
        self.notice=''
        self.last_backup=None

    def prepare_folders(self):
        try:
            self.path.parent.mkdir(parents=True,exist_ok=True)
            for name in ('Data','Pengujian','Cadangan'):(self.root/name).mkdir(parents=True,exist_ok=True)
        except OSError:raise ChainError('Folder Blockchain tidak dapat dibuat atau diakses.') from None

    def backup(self,data,name='blockchain'):
        target=self.root/'Cadangan'/(name+'-'+datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')+'-'+uuid.uuid4().hex[:8]+'.json')
        publish(target,data,new=True)
        if read_bytes(target)!=data:raise ChainError('Verifikasi cadangan gagal; data tidak diganti.')
        self.last_backup=target
        return target

    def initialize(self):
        self.prepare_folders();self.notice=''
        with writer_lock(self.path):
            if self.path.exists():return read_chain(self.path)
            if self.legacy_path is not None and self.legacy_path.exists():
                with writer_lock(self.legacy_path):
                    original=read_bytes(self.legacy_path)
                    backup=self.backup(original,'rantai-lama')
                    try:chain=decode_chain(original)
                    except ChainError:
                        raise MigrationRequired('Catatan lama tidak kompatibel atau rusak. Cadangan telah dibuat; rantai baru belum diinisialisasi.',backup,hashlib.sha256(original).hexdigest()) from None
                    if read_bytes(self.legacy_path)!=original:raise ChainError('Catatan lama berubah saat migrasi; muat ulang.')
                    publish(self.path,original,new=True)
                    checked=read_chain(self.path)
                    if checked!=chain:raise ChainError('Pemeriksaan migrasi gagal.')
                    self.notice='Catatan lama dicadangkan dan dimigrasikan tanpa mengubah blok.'
                    return checked
            chain=genesis();publish(self.path,canonical(chain),new=True)
            self.notice='Genesis Block dibuat dan disimpan.'
            return read_chain(self.path)

    def start_new_after_backup(self,backup,source_digest):
        self.prepare_folders()
        with writer_lock(self.path):
            if self.path.exists():raise ChainError('Data aktif sudah ada; tidak diganti dengan rantai kosong.')
            if self.legacy_path is None or not self.legacy_path.exists():raise ChainError('Data lama tidak tersedia; inisialisasi baru dibatalkan.')
            with writer_lock(self.legacy_path):
                original=read_bytes(self.legacy_path);backup=Path(backup).resolve()
                if backup.parent!=(self.root/'Cadangan').resolve() or read_bytes(backup)!=original or hashlib.sha256(original).hexdigest()!=source_digest:
                    raise ChainError('Cadangan tidak sesuai data lama; inisialisasi baru dibatalkan.')
                chain=genesis();publish(self.path,canonical(chain),new=True)
                self.notice='Rantai baru dibuat atas perintah pengguna; data lama dan cadangan dipertahankan.'
                return read_chain(self.path)

    def load(self):return read_chain(self.path)

    def create_json_test_copy(self):
        """Copy validated active bytes for a manual, isolated JSON experiment."""
        require_session()
        self.prepare_folders()
        with writer_lock(self.path):
            original=read_bytes(self.path);decode_chain(original)
            destination=self.root/'Pengujian'/'blockchain_uji.json'
            if destination.exists():
                destination=destination.with_name('blockchain_uji-'+uuid.uuid4().hex[:12]+'.json')
            publish(destination,original,new=True)
            if read_bytes(destination)!=original or read_bytes(self.path)!=original:
                raise ChainError('Catatan berubah selama penyalinan; hasil belum dapat dikonfirmasi.')
            require_session()
            return {'path':destination,'sha256':hashlib.sha256(original).hexdigest()}

    def append(self,path):
        asset=hash_asset(path)
        with writer_lock(self.path):
            original=read_bytes(self.path);chain=decode_chain(original);result=append_block(chain,asset)
            publish(self.path,canonical(result),expected=original)
            return read_chain(self.path),asset

    def verify_asset(self,index,path,expected_block_hash=None):
        chain=self.load()
        if type(index) is not int or not 0<index<len(chain['blocks']):raise ChainError('Pilih blok dokumen, bukan Genesis.')
        block=chain['blocks'][index]
        if expected_block_hash is not None and block['current_hash']!=expected_block_hash:
            raise ChainError('Blok terpilih berubah; muat ulang dan pilih blok kembali.')
        asset=hash_asset(path)
        return chain,asset,asset['sha256']==block['asset_sha256']

    def create_test_copy(self,index,path,expected_block_hash=None):
        require_session()
        chain=self.load()
        if type(index) is not int or not 0<index<len(chain['blocks']):raise ChainError('Pilih blok PDF atau Word yang sudah dicatat.')
        block=chain['blocks'][index]
        suffix=Path(block['asset_name']).suffix.lower()
        if suffix not in ('.pdf','.docx'):raise ChainError('Buat Salinan Uji mendukung PDF dan Word (.docx).')
        if expected_block_hash is not None and block['current_hash']!=expected_block_hash:
            raise ChainError('Blok terpilih berubah; muat ulang sebelum membuat salinan.')
        source=hash_asset(path)
        if source['path'].suffix.lower()!=suffix or source['sha256']!=block['asset_sha256']:
            raise ChainError('Dokumen pilihan tidak sesuai hash pada blok; salinan tidak dibuat.')
        if suffix=='.docx':validate_word(source['path'])
        else:validate_pdf(source['path'])
        self.prepare_folders();original_chain=read_bytes(self.path);temporary=None
        try:
            folder=Path(tempfile.mkdtemp(prefix='salinan-',dir=self.root/'Pengujian'))
            destination=folder/(source['path'].stem[:80]+'_uji'+suffix)
            temporary=folder/'.salinan.tmp'
            hasher=hashlib.sha256();total=0
            with source['path'].open('rb') as reader,temporary.open('xb') as writer:
                before=os.fstat(reader.fileno())
                while data:=reader.read(1024*1024):
                    with commit_guard():
                        writer.write(data)
                    hasher.update(data);total+=len(data)
                    if total>MAX_ASSET_BYTES:raise ChainError('Dokumen berubah atau melebihi batas ukuran.')
                after=os.fstat(reader.fileno());writer.flush();os.fsync(writer.fileno())
            if (hasher.hexdigest()!=block['asset_sha256'] or total!=source['size'] or
                before.st_size!=after.st_size or before.st_mtime_ns!=after.st_mtime_ns):
                raise ChainError('Dokumen berubah saat disalin; salinan tidak dinyatakan berhasil.')
            # Temporary content is checked before publication; no edits to Word XML.
            with temporary.open('rb') as check_stream:copied_digest=hashlib.file_digest(check_stream,'sha256').hexdigest()
            if copied_digest!=block['asset_sha256']:
                raise ChainError('Pemeriksaan penulisan salinan gagal.')
            if read_bytes(self.path)!=original_chain:raise ChainError('Rantai berubah saat menyalin; muat ulang.')
            with commit_guard():
                os.link(temporary,destination)
            copy=hash_asset(destination)
            if copy['sha256']!=block['asset_sha256'] or hash_asset(source['path'])['sha256']!=block['asset_sha256']:
                raise ChainError('File berubah setelah disalin; hasil belum terverifikasi.')
            require_session()
            return {'chain':chain,'index':index,'source':source['path'],'path':destination,'sha256':copy['sha256']}
        except OSError:raise ChainError('Salinan tidak dapat disimpan. Periksa akses dan ruang disk; dokumen asli tidak diubah.') from None
        finally:
            if temporary is not None:temporary.unlink(missing_ok=True)


def validate_pdf(path):
    from pypdf import PdfReader
    try:
        with Path(path).open('rb') as stream:
            reader=PdfReader(stream,strict=True)
            if not reader.is_encrypted and len(reader.pages)<1:raise ValueError()
    except Exception:
        raise ChainError('PDF rusak atau tidak dapat dibaca; salinan uji tidak dibuat.') from None


def validate_word(path):
    """Only used before offering a test copy; verification always hashes raw bytes."""
    from zipfile import ZipFile,BadZipFile
    from xml.etree import ElementTree
    try:
        with ZipFile(path) as archive:
            names=archive.namelist()
            if len(names)>10000 or len(names)!=len(set(names)):raise ChainError('Struktur dokumen Word tidak valid.')
            for name,maximum in (('[Content_Types].xml',2*1024*1024),('word/document.xml',8*1024*1024)):
                entry=archive.getinfo(name)
                if entry.file_size>maximum:raise ChainError('Struktur dokumen Word terlalu besar untuk salinan uji.')
                root=ElementTree.fromstring(archive.read(name))
                if name=='word/document.xml' and root.tag!='{http://schemas.openxmlformats.org/wordprocessingml/2006/main}document':
                    raise ChainError('Isi dokumen Word tidak dikenali.')
    except ChainError:raise
    except (OSError,BadZipFile,KeyError,ElementTree.ParseError,RuntimeError,NotImplementedError):
        raise ChainError('Dokumen Word rusak atau tidak dapat dibaca; salinan uji tidak dibuat.') from None
