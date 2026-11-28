"""Derivasi kunci file, terpisah dari GUI dan kunci modul teks."""
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

KDF_PROFILE = {'kdf': 'argon2id', 'memory_kib': 65536, 'iterations': 3, 'lanes': 1}


def valid_password(password):
    return isinstance(password, str) and 10 <= len(password) <= 1024


def derive_file_key(password, salt):
    if not valid_password(password):
        raise ValueError('Kata sandi wajib 10–1024 karakter.')
    if len(salt) != 16:
        raise ValueError('Salt file tidak valid.')
    try:
        raw = password.encode('utf-8')
    except UnicodeError:
        raise ValueError('Karakter kata sandi tidak valid.') from None
    return Argon2id(salt=salt, length=32, iterations=3, lanes=1, memory_cost=65536).derive(raw)
