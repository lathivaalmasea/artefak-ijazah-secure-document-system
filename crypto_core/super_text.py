"""AIJ2: Vigenère case-preserving dengan kunci manual, kemudian AES-256-GCM."""
import base64
import binascii
import json
import secrets

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

MAX_TEXT_BYTES = 1024 * 1024
MAX_PACKAGE_CHARS = 4 * 1024 * 1024
PROFILE = {"v": 2, "suite": "Vigenere-AZ+AES-256-GCM", "encoding": "utf8-case-preserving-ascii",
           "kdf": "scrypt", "n": 16384, "r": 8, "p": 1}


class CryptoError(ValueError):
    """Kesalahan aman untuk ditampilkan kepada pengguna."""


def b64(data):
    return base64.b64encode(data).decode('ascii')


def unb64(value):
    if not isinstance(value, str):
        raise CryptoError('Format Base64 tidak valid.')
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        raise CryptoError('Format Base64 tidak valid.') from None


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('ascii')


def derive_aes_key(password, salt):
    if not isinstance(password, str) or len(password) < 8:
        raise CryptoError('Kata Sandi AES wajib minimal 8 karakter.')
    if len(password) > 1024:
        raise CryptoError('Kata sandi terlalu panjang (maksimal 1024 karakter).')
    try:
        return Scrypt(salt=salt, length=32, n=16384, r=8, p=1).derive(password.encode('utf-8'))
    except UnicodeError:
        raise CryptoError('Karakter kata sandi tidak valid.') from None


def validate_vigenere_key(key):
    if not isinstance(key, str) or not 1 <= len(key) <= 256 or any(
        not ('A' <= c <= 'Z' or 'a' <= c <= 'z') for c in key
    ):
        raise CryptoError('Kunci Vigenère wajib 1–256 huruf A–Z/a–z, tanpa spasi, angka, atau simbol.')
    return key.upper()


def vigenere(message, key, decrypt=False):
    key = validate_vigenere_key(key)
    shift = -1 if decrypt else 1
    result, position = [], 0
    for c in message:
        if 'A' <= c <= 'Z' or 'a' <= c <= 'z':
            base = 65 if c <= 'Z' else 97
            result.append(chr(base + (ord(c) - base + shift * (ord(key[position % len(key)]) - 65)) % 26))
            position += 1
        else:
            result.append(c)
    return ''.join(result)


def encode_text(message):
    if not isinstance(message, str):
        raise CryptoError('Pesan harus berupa teks.')
    try:
        raw = message.encode('utf-8')
    except UnicodeError:
        raise CryptoError('Karakter pesan tidak valid.') from None
    if len(raw) > MAX_TEXT_BYTES:
        raise CryptoError('Pesan terlalu panjang. Maksimal 1 MiB dalam UTF-8.')
    return raw


def encrypt(message, vigenere_key, aes_password):
    encode_text(message)
    vigenere_key = validate_vigenere_key(vigenere_key)
    salt, nonce = secrets.token_bytes(32), secrets.token_bytes(12)
    aes_key = derive_aes_key(aes_password, salt)
    classical = vigenere(message, vigenere_key)
    header = {**PROFILE, 'salt': b64(salt), 'nonce': b64(nonce)}
    ciphertext = AESGCM(aes_key).encrypt(nonce, classical.encode('utf-8'), canonical(header))
    package = 'AIJ2.' + b64(canonical({**header, 'ct': b64(ciphertext)}))
    return {'package': package, 'vigenere': classical}


def no_duplicates(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise CryptoError('Paket mengandung metadata duplikat.')
        obj[key] = value
    return obj


def parse_package(package):
    if not isinstance(package, str) or len(package) > MAX_PACKAGE_CHARS:
        raise CryptoError('Paket terlalu panjang atau tidak valid.')
    package = package.strip()
    if package.startswith('AIJ1.'):
        raise CryptoError('Paket AIJ1 memakai rancangan kunci lama. Buat ulang paket AIJ2 dengan dua kunci terpisah.')
    if not package.startswith('AIJ2.'):
        raise CryptoError('Gunakan paket terenkripsi lengkap dengan awalan AIJ2.')
    # Pemisah baris/spasi pada Base64 diperbolehkan untuk penempelan paket terbungkus.
    encoded = ''.join(c for c in package[5:] if c not in ' \t\r\n')
    try:
        obj = json.loads(unb64(encoded).decode('ascii'), object_pairs_hook=no_duplicates)
    except (UnicodeError, json.JSONDecodeError, RecursionError):
        raise CryptoError('Struktur paket terenkripsi tidak valid.') from None
    if not isinstance(obj, dict) or set(obj) != set(PROFILE) | {'salt', 'nonce', 'ct'}:
        raise CryptoError('Metadata paket tidak lengkap atau tidak dikenal.')
    if any(type(obj[k]) is not type(v) or obj[k] != v for k, v in PROFILE.items()):
        raise CryptoError('Versi, algoritma, atau parameter paket tidak didukung.')
    salt, nonce, ct = (unb64(obj[k]) for k in ('salt', 'nonce', 'ct'))
    if len(salt) != 32 or len(nonce) != 12 or not 16 <= len(ct) <= MAX_TEXT_BYTES+16:
        raise CryptoError('Ukuran salt, nonce, atau ciphertext tidak valid.')
    header = {k: v for k, v in obj.items() if k != 'ct'}
    return header, salt, nonce, ct


def decrypt(package, vigenere_key, aes_password):
    vigenere_key = validate_vigenere_key(vigenere_key)
    header, salt, nonce, ciphertext = parse_package(package)
    aes_key = derive_aes_key(aes_password, salt)
    try:
        verified = AESGCM(aes_key).decrypt(nonce, ciphertext, canonical(header))
    except InvalidTag:
        raise CryptoError('Autentikasi gagal: kata sandi salah atau paket telah berubah. Tidak ada plaintext dikeluarkan.') from None
    try:
        classical = verified.decode('utf-8')
    except UnicodeError:
        raise CryptoError('Isi paket terverifikasi tidak sesuai format teks.') from None
    message = vigenere(classical, vigenere_key, decrypt=True)
    # Tidak ada bukti bahwa kunci Vigenère benar. Hanya pembanding asli yang dapat
    # membuktikan kesamaan pesan; autentikasi AES memvalidasi lapisan luarnya saja.
    return {'plaintext': message, 'vigenere': classical, 'aes_authenticated': True}
