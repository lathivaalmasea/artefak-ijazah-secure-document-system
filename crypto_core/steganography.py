from .session_guard import commit_guard, require_session
"""Sequential RGB LSB, versioned UTF-8 payload; SHA-256 is not authentication."""
from dataclasses import dataclass
from io import BytesIO
from pathlib import Path
import hashlib
import os
import struct
import tempfile
from PIL import Image, ImageOps

MAGIC = b'AIJ-LSB!'
VERSION = 1
PREFIX = struct.Struct('>8sBI')
HEADER = PREFIX.size + 32
MAX_PIXELS = 4_000_000
MAX_FILE = 20 * 1024 * 1024
MAX_MESSAGE = 1024 * 1024

class StegoError(ValueError): pass

@dataclass
class Picture:
    path: Path
    image: Image.Image
    capacity: int
    preview: bytes
    source_format: str = 'PNG'

@dataclass
class Embedded:
    source: Picture
    png: bytes
    message: str
    payload_size: int


def open_png(path):
    return _open_picture(path, cover=False)


def open_cover(path):
    return _open_picture(path, cover=True)


def _open_picture(path, *, cover):
    formats = {'.png': 'PNG'}
    if cover:
        formats.update({'.jpg': 'JPEG', '.jpeg': 'JPEG'})
    allowed = 'PNG, JPG, atau JPEG' if cover else 'PNG'
    try:
        path = Path(path).resolve(strict=True)
        source_format = formats.get(path.suffix.lower())
        if source_format is None or not path.is_file() or not 0 < path.stat().st_size <= MAX_FILE:
            raise StegoError(f'Pilih {allowed} nonkosong, maksimal 20 MiB.')
        with Image.open(path, formats=[source_format]) as image:
            if getattr(image, 'n_frames', 1) != 1:
                raise StegoError('Gunakan gambar diam, bukan animasi.')
            if source_format == 'PNG':
                supported = ('1', 'L', 'LA', 'P', 'RGB', 'RGBA') if cover else ('RGB', 'RGBA')
                if image.mode not in supported:
                    raise StegoError('Mode warna PNG tidak didukung. Konversikan gambar ke RGB atau RGBA 8-bit.')
            if image.width * image.height > MAX_PIXELS:
                raise StegoError('Gambar maksimal 4 juta piksel.')
            image.load()
            if cover:
                oriented = ImageOps.exif_transpose(image)
                transparent = 'A' in oriented.getbands() or 'transparency' in oriented.info
                pixels = oriented.convert('RGBA' if transparent else 'RGB')
            else:
                pixels = image.convert('RGBA') if 'transparency' in image.info else image.copy()
            detected_format = image.format
        preview = pixels.copy()
        preview.thumbnail((360, 180))
        buffer = BytesIO()
        preview.save(buffer, format='PNG')
        capacity = max(0, min(MAX_MESSAGE, pixels.width * pixels.height * 3 // 8 - HEADER))
        return Picture(path, pixels, capacity, buffer.getvalue(), detected_format)
    except StegoError:
        raise
    except (OSError, ValueError, Image.DecompressionBombError):
        raise StegoError(f'Gambar tidak tersedia, rusak, atau isinya tidak sesuai format {allowed}.') from None


def message_bytes(message):
    try: data = message.encode('utf-8')
    except UnicodeError: raise StegoError('Pesan bukan UTF-8 yang valid.') from None
    if not data: raise StegoError('Masukkan pesan; pesan kosong tidak disisipkan.')
    if len(data)>MAX_MESSAGE: raise StegoError('Pesan maksimal 1 MiB UTF-8.')
    return data


def payload(message):
    data=message_bytes(message)
    prefix=PREFIX.pack(MAGIC,VERSION,len(data))
    return prefix+hashlib.sha256(prefix+data).digest()+data


def extract_image(image):
    raw=image.tobytes(); stride=len(image.getbands()); available=image.width*image.height*3//8
    def read(count):
        output=bytearray(count)
        for bit in range(count*8):
            index=(bit//3)*stride+bit%3
            output[bit//8]|=(raw[index]&1) << (7-bit%8)
        return bytes(output)
    if available<HEADER: raise StegoError('Pesan tidak ditemukan: gambar terlalu kecil.')
    header=read(HEADER)
    magic,version,length=PREFIX.unpack(header[:PREFIX.size])
    if magic!=MAGIC: raise StegoError('Pesan tidak ditemukan: payload LSB tidak dikenali.')
    if version!=VERSION: raise StegoError('Versi payload LSB tidak didukung.')
    if not 0<length<=MAX_MESSAGE or HEADER+length>available:
        raise StegoError('Struktur atau panjang payload rusak.')
    packet=read(HEADER+length); data=packet[HEADER:]
    if hashlib.sha256(packet[:PREFIX.size]+data).digest()!=header[PREFIX.size:]:
        raise StegoError('Integritas payload gagal: pesan rusak.')
    try: return data.decode('utf-8',errors='strict')
    except UnicodeError: raise StegoError('Payload bukan pesan UTF-8 yang valid.') from None


def embed(picture,message):
    packet=payload(message)
    if len(packet)>picture.image.width*picture.image.height*3//8:
        raise StegoError('Kapasitas gambar tidak mencukupi untuk pesan dan header.')
    raw=bytearray(picture.image.tobytes()); stride=len(picture.image.getbands())
    for bit in range(len(packet)*8):
        index=(bit//3)*stride+bit%3
        raw[index]=(raw[index]&254)|((packet[bit//8]>>(7-bit%8))&1)
    result=Image.frombytes(picture.image.mode,picture.image.size,bytes(raw))
    if extract_image(result)!=message: raise StegoError('Pemeriksaan hasil penyisipan gagal.')
    buffer=BytesIO(); result.save(buffer,format='PNG')
    return Embedded(picture,buffer.getvalue(),message,len(packet))


def extract(path):
    picture=open_png(path)
    return picture,extract_image(picture.image)


def save_png(result,destination):
    require_session()
    destination=Path(destination).absolute()
    if destination.suffix.lower()!='.png': raise StegoError('Hasil harus disimpan sebagai PNG lossless.')
    temporary=None
    try:
        with tempfile.NamedTemporaryFile(dir=destination.parent,prefix='.stego-',suffix='.tmp',delete=False) as stream:
            temporary=Path(stream.name)
            with commit_guard():
                stream.write(result.png);stream.flush();os.fsync(stream.fileno())
        if temporary.read_bytes()!=result.png: raise StegoError('Pemeriksaan penulisan PNG gagal.')
        with Image.open(temporary,formats=['PNG']) as image:
            image.load()
            if image.size!=result.source.image.size or extract_image(image)!=result.message:
                raise StegoError('Verifikasi PNG tersimpan gagal.')
        # Atomic no-overwrite publication, on the same filesystem.
        with commit_guard():
            os.link(temporary,destination)
        return destination
    except StegoError: raise
    except OSError: raise StegoError('Gagal menyimpan. Periksa akses dan pilih nama baru; file yang ada tidak ditimpa.') from None
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
