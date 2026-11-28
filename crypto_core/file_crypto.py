from .session_guard import commit_guard, require_session
"""Paket .artefak berversi: ChaCha20-Poly1305, Argon2id, referensi SHA-256 terlindungi."""
import base64
from dataclasses import dataclass
import hashlib
import hmac
import io
import json
import os
from pathlib import Path
import secrets
import struct
import tempfile

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from pypdf import PdfReader
from .file_keys import KDF_PROFILE, derive_file_key
from .windows_keys import protect_key, recover_key, KeyProtectionError

MAX_FILE_BYTES = 10 * 1024 * 1024
MAX_PDF_BYTES = MAX_FILE_BYTES  # Compatibility for the PDF-only Brankas and existing callers.
MEDIA_TYPES = {
    '.pdf':'application/pdf', '.txt':'text/plain',
    '.docx':'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
    '.mp3':'audio/mpeg', '.wav':'audio/wav', '.m4a':'audio/mp4', '.aac':'audio/aac',
    '.flac':'audio/flac', '.ogg':'audio/ogg', '.opus':'audio/opus', '.wma':'audio/x-ms-wma',
}
MAX_META_BYTES = 4096
MAX_PACKAGE_BYTES = MAX_PDF_BYTES + 2 * MAX_META_BYTES + 64
MAGIC = b'ARTEFAK\x01'
PROFILE = {'version': 1, 'algorithm': 'ChaCha20-Poly1305', **KDF_PROFILE}
MAGIC_AUTO = b'ARTEFAK\x02'
AUTO_PROFILE = {'version':2,'algorithm':'ChaCha20-Poly1305','key_mode':'windows-dpapi-user'}


class FileCryptoError(ValueError):
    pass


class OperationCancelled(FileCryptoError):
    pass


class FileIntegrityError(FileCryptoError):
    pass


def checkpoint(cancel=None):
    require_session()
    if cancel is not None and cancel.is_set():
        raise OperationCancelled('Proses dibatalkan; hasil belum disimpan.')


def progress(callback, message):
    if callback is not None:
        callback(message)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('ascii')


def no_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise FileCryptoError('Metadata paket duplikat.')
        result[key] = value
    return result


def json_object(data):
    try:
        obj = json.loads(data.decode('ascii'), object_pairs_hook=no_duplicates)
    except (ValueError, UnicodeError, RecursionError):
        raise FileCryptoError('Metadata paket tidak valid.') from None
    if not isinstance(obj, dict):
        raise FileCryptoError('Metadata harus berupa objek.')
    return obj


def b64(data):
    return base64.b64encode(data).decode('ascii')


def decode_b64(value, length):
    try:
        if not isinstance(value, str):
            raise ValueError()
        data = base64.b64decode(value, validate=True)
        if len(data) != length:
            raise ValueError()
        return data
    except (ValueError, TypeError):
        raise FileCryptoError('Salt atau nonce paket tidak valid.') from None


@dataclass(frozen=True)
class FileInfo:
    path: Path
    size: int


@dataclass(frozen=True)
class EncryptedFile:
    data: bytes
    source: Path
    original_sha256: str
    original_size: int
    parameters: dict


@dataclass(frozen=True)
class DecryptedFile:
    data: bytes
    source: Path
    name: str
    sha256: str
    reference_sha256: str
    parameters: dict
    package_size: int = 0


@dataclass(frozen=True)
class SaveReceipt:
    path: Path
    size: int
    sha256: str


def inspect_file(filename, decrypting=False):
    try:
        path = Path(filename).resolve(strict=True)
        if not path.is_file():
            raise FileCryptoError('Pilih sebuah file, bukan folder.')
        if decrypting and path.suffix.lower() != '.artefak':
            raise FileCryptoError('Pilih file .artefak.')
        size = path.stat().st_size
        maximum = MAX_PACKAGE_BYTES if decrypting else MAX_FILE_BYTES
        if size == 0:
            raise FileCryptoError('File kosong tidak dapat diproses.')
        if size > maximum:
            raise FileCryptoError('Ukuran melebihi batas versi ini: file asli maksimal 10 MiB.')
        with path.open('rb') as stream:
            stream.read(1)
        return FileInfo(path, size)
    except OSError:
        raise FileCryptoError('File tidak tersedia atau tidak dapat dibaca.') from None


def read_source(filename, decrypting=False, cancel=None):
    info = inspect_file(filename, decrypting)
    checkpoint(cancel)
    maximum = MAX_PACKAGE_BYTES if decrypting else MAX_FILE_BYTES
    try:
        with info.path.open('rb') as stream:
            before = os.fstat(stream.fileno())
            data = stream.read(maximum + 1)
            after = os.fstat(stream.fileno())
    except OSError:
        raise FileCryptoError('File tidak dapat dibaca.') from None
    if (len(data) != info.size or len(data) > maximum or before.st_size != after.st_size
            or before.st_mtime_ns != after.st_mtime_ns):
        raise FileCryptoError('File berubah saat dibaca. Pilih ulang dan coba lagi.')
    checkpoint(cancel)
    return info, data


def validate_pdf(data):
    if not data or len(data) > MAX_PDF_BYTES or not data.startswith(b'%PDF-'):
        raise FileCryptoError('Isi file bukan PDF yang didukung.')
    try:
        reader = PdfReader(io.BytesIO(data), strict=True)
        if reader.is_encrypted:
            raise FileCryptoError('PDF yang sudah memakai password PDF belum didukung.')
        if len(reader.pages) < 1:
            raise FileCryptoError('PDF tidak memiliki halaman.')
    except FileCryptoError:
        raise
    except Exception:
        raise FileCryptoError('Struktur PDF tidak valid atau tidak didukung.') from None


def parse_package(package):
    if not isinstance(package, bytes) or not len(MAGIC) + 4 + 16 < len(package) <= MAX_PACKAGE_BYTES:
        raise FileCryptoError('Ukuran paket .artefak tidak valid atau terpotong.')
    automatic=package.startswith(MAGIC_AUTO)
    if not automatic and not package.startswith(MAGIC):
        raise FileCryptoError('Format atau versi file .artefak tidak didukung.')
    length = struct.unpack('>I', package[len(MAGIC):len(MAGIC)+4])[0]
    offset = len(MAGIC)+4+length
    if not 1 <= length <= MAX_META_BYTES or offset + 16 > len(package):
        raise FileCryptoError('Header paket tidak valid atau terpotong.')
    header = json_object(package[len(MAGIC)+4:offset])
    profile=AUTO_PROFILE if automatic else PROFILE
    extra={'wrapped_key','nonce'} if automatic else {'salt','nonce'}
    if set(header) != set(profile) | extra:
        raise FileCryptoError('Metadata paket tidak lengkap atau tidak dikenal.')
    if any(type(header[k]) is not type(v) or header[k] != v for k,v in profile.items()):
        raise FileCryptoError('Algoritma, versi, atau parameter KDF tidak didukung.')
    nonce=decode_b64(header['nonce'],12)
    if automatic:
        try:
            wrapped=base64.b64decode(header['wrapped_key'],validate=True)
            if not 32 <= len(wrapped) <= 2048: raise ValueError()
        except (ValueError,TypeError):
            raise FileCryptoError('Envelope kunci DPAPI tidak valid.') from None
        salt=None
    else:
        salt=decode_b64(header['salt'],16)
    return header, salt, nonce, package[:offset], package[offset:]


def detect_key_mode(filename):
    info=inspect_file(filename,True)
    try:
        with info.path.open('rb') as stream: magic=stream.read(len(MAGIC))
    except OSError:
        raise FileCryptoError('Paket tidak dapat dibaca.') from None
    if magic==MAGIC: return 'password'
    if magic==MAGIC_AUTO: return 'windows-dpapi-user'
    raise FileCryptoError('Format atau versi file .artefak tidak didukung.')


def safe_filename(name):
    if (not isinstance(name,str) or not 1 <= len(name) <= 255
            or any(ord(c)<32 or c in '<>:\"/\\|?*' for c in name)
            or name in ('.','..') or name.endswith((' ','.'))
            or name.split('.')[0].upper() in {'CON','PRN','AUX','NUL',
                *(f'COM{i}' for i in range(1,10)), *(f'LPT{i}' for i in range(1,10))}):
        raise FileCryptoError('Nama file dalam paket tidak aman atau tidak valid.')
    return name


def media_type(name):
    return MEDIA_TYPES.get(Path(name).suffix.lower(),'application/octet-stream')


def validate_source(name,data):
    safe_filename(name)
    if Path(name).suffix.lower()=='.pdf':
        validate_pdf(data)


def unpack_verified(payload):
    if len(payload) < 4:
        raise FileCryptoError('Isi terverifikasi tidak sesuai format.')
    length = struct.unpack('>I', payload[:4])[0]
    if not 1 <= length <= MAX_META_BYTES or 4+length > len(payload):
        raise FileCryptoError('Metadata file terlindungi tidak valid.')
    metadata = json_object(payload[4:4+length])
    if set(metadata) != {'name','media_type','size','sha256'}:
        raise FileCryptoError('Metadata file terlindungi tidak lengkap.')
    name = metadata['name']
    safe_filename(name)
    data = payload[4+length:]
    if type(metadata['size']) is not int or metadata['size'] != len(data) or not 0 < len(data) <= MAX_PDF_BYTES:
        raise FileCryptoError('Ukuran file hasil dekripsi tidak sesuai referensi.')
    reference = metadata['sha256']
    if (not isinstance(reference,str) or len(reference)!=64
            or any(c not in '0123456789abcdef' for c in reference)):
        raise FileCryptoError('Referensi SHA-256 tidak valid.')
    digest = hashlib.sha256(data).hexdigest()
    if not hmac.compare_digest(digest, reference):
        raise FileIntegrityError('Integritas gagal: SHA-256 file tidak sesuai referensi terlindungi.')
    if metadata['media_type'] != media_type(name):
        raise FileCryptoError('Jenis file terlindungi tidak sesuai nama file.')
    validate_source(name,data)
    return metadata, data, digest


def encrypt_file(filename, password, cancel=None, notify=None):
    progress(notify, 'Membaca dan memeriksa file…')
    info, data = read_source(filename, cancel=cancel)
    validate_source(info.path.name,data)
    checkpoint(cancel)
    progress(notify, 'Menghitung SHA-256 dan menurunkan kunci…')
    digest = hashlib.sha256(data).hexdigest()
    salt, nonce = secrets.token_bytes(16), secrets.token_bytes(12)
    try:
        key = derive_file_key(password, salt)
    except ValueError as error:
        raise FileCryptoError(str(error)) from None
    checkpoint(cancel)
    metadata = canonical({'name':info.path.name,'media_type':media_type(info.path.name),'size':len(data),'sha256':digest})
    if len(metadata)>MAX_META_BYTES:
        raise FileCryptoError('Metadata file terlalu panjang.')
    header = {**PROFILE,'salt':b64(salt),'nonce':b64(nonce)}
    public = canonical(header)
    aad = MAGIC + struct.pack('>I',len(public)) + public
    payload = struct.pack('>I',len(metadata)) + metadata + data
    progress(notify, 'Mengenkripsi ChaCha20-Poly1305 dan memeriksa hasil…')
    cipher = ChaCha20Poly1305(key)
    ciphertext = cipher.encrypt(nonce,payload,aad)
    if cipher.decrypt(nonce,ciphertext,aad) != payload:
        raise FileCryptoError('Pemeriksaan hasil enkripsi gagal.')
    checkpoint(cancel)
    return EncryptedFile(aad+ciphertext,info.path,digest,len(data),header)


def encrypt_file_auto(filename, cancel=None, notify=None):
    progress(notify,'Membaca dan memeriksa file…')
    info,data=read_source(filename,cancel=cancel)
    validate_source(info.path.name,data)
    checkpoint(cancel)
    digest=hashlib.sha256(data).hexdigest()
    progress(notify,'Membuat kunci acak dan melindunginya dengan Windows DPAPI…')
    key=ChaCha20Poly1305.generate_key()
    nonce=secrets.token_bytes(12)
    try:
        wrapped=protect_key(key)
    except KeyProtectionError as error:
        raise FileCryptoError(str(error)) from None
    checkpoint(cancel)
    header={**AUTO_PROFILE,'nonce':b64(nonce),'wrapped_key':b64(wrapped)}
    public=canonical(header)
    if len(public)>MAX_META_BYTES:
        raise FileCryptoError('Envelope kunci terlalu panjang.')
    aad=MAGIC_AUTO+struct.pack('>I',len(public))+public
    metadata=canonical({'name':info.path.name,'media_type':media_type(info.path.name),'size':len(data),'sha256':digest})
    if len(metadata)>MAX_META_BYTES: raise FileCryptoError('Metadata file terlalu panjang.')
    payload=struct.pack('>I',len(metadata))+metadata+data
    progress(notify,'Mengenkripsi ChaCha20-Poly1305 dan memeriksa hasil…')
    cipher=ChaCha20Poly1305(key)
    ct=cipher.encrypt(nonce,payload,aad)
    if cipher.decrypt(nonce,ct,aad)!=payload:
        raise FileCryptoError('Pemeriksaan hasil enkripsi gagal.')
    checkpoint(cancel)
    return EncryptedFile(aad+ct,info.path,digest,len(data),header)


def decrypt_file(filename, password=None, cancel=None, notify=None):
    progress(notify, 'Memeriksa struktur paket .artefak…')
    info, package = read_source(filename, decrypting=True, cancel=cancel)
    header,salt,nonce,aad,ciphertext = parse_package(package)
    if header['version']==2:
        if password is not None:
            raise FileCryptoError('Paket DPAPI tidak menggunakan kata sandi. Jangan mencampurkan mekanisme kunci.')
        progress(notify,'Memulihkan kunci melalui Windows DPAPI…')
        try:
            key=recover_key(base64.b64decode(header['wrapped_key'],validate=True))
        except KeyProtectionError as error:
            raise FileCryptoError(str(error)) from None
    else:
        progress(notify, 'Menurunkan kunci paket lama dan memeriksa autentikasi…')
        try:
            key = derive_file_key(password,salt)
        except ValueError as error:
            raise FileCryptoError(str(error)) from None
    checkpoint(cancel)
    try:
        payload = ChaCha20Poly1305(key).decrypt(nonce,ciphertext,aad)
    except InvalidTag:
        raise FileIntegrityError('Autentikasi gagal: kunci/kata sandi salah atau file telah berubah. Tidak ada file dikeluarkan.') from None
    checkpoint(cancel)
    progress(notify, 'Memeriksa SHA-256 terhadap referensi terlindungi…')
    metadata,data,digest = unpack_verified(payload)
    checkpoint(cancel)
    return DecryptedFile(data,info.path,metadata['name'],digest,metadata['sha256'],header,len(package))


def save_result(result, destination, cancel=None, notify=None):
    """Publikasikan file baru setelah penulisan dan read-back berhasil. Tidak menimpa."""
    if not isinstance(result,(EncryptedFile,DecryptedFile)):
        raise FileCryptoError('Tidak ada hasil valid untuk disimpan.')
    destination = Path(destination).absolute()
    suffix = '.artefak' if isinstance(result,EncryptedFile) else Path(safe_filename(result.name)).suffix.lower()
    if destination.suffix.lower()!=suffix:
        raise FileCryptoError(('Gunakan ekstensi '+suffix+' untuk hasil ini.') if suffix else 'Hasil ini harus disimpan tanpa ekstensi, sesuai file asli.')
    try:
        if destination.resolve() == result.source.resolve():
            raise FileCryptoError('File input tidak boleh ditimpa.')
        if destination.exists() or destination.is_symlink():
            raise FileCryptoError('Nama tujuan sudah ada. Pilih nama baru; file tidak ditimpa.')
        checkpoint(cancel)
        progress(notify, 'Menulis hasil dan memeriksa kembali file…')
        fd, temporary = tempfile.mkstemp(prefix='.artefak-',suffix='.tmp',dir=destination.parent)
        temporary = Path(temporary)
        try:
            with os.fdopen(fd,'wb') as stream:
                with commit_guard():
                    stream.write(result.data)
                    stream.flush()
                    os.fsync(stream.fileno())
            checkpoint(cancel)
            expected = hashlib.sha256(result.data).hexdigest()
            with temporary.open('rb') as stream:
                actual = hashlib.file_digest(stream,'sha256').hexdigest()
            if not hmac.compare_digest(actual,expected):
                raise FileCryptoError('Verifikasi file tersimpan gagal.')
            checkpoint(cancel)
            with commit_guard():
                if os.name=='nt':
                    # Windows rename tidak mengganti file tujuan yang sudah ada.
                    os.rename(temporary,destination)
                else:
                    os.link(temporary,destination)
                    temporary.unlink()
            return SaveReceipt(destination,len(result.data),actual)
        finally:
            if temporary.exists():
                temporary.unlink()
    except OSError:
        raise FileCryptoError('Hasil gagal disimpan. Periksa akses, folder tujuan, dan ruang penyimpanan.') from None
