"""Database-only DPAPI CurrentUser protection; never uses the file-module key."""
import ctypes
from ctypes import wintypes
import os


def _protect(data, encrypting):
    if os.name != 'nt':
        raise ValueError('Kunci database memerlukan Windows DPAPI CurrentUser.')
    if not isinstance(data, bytes) or not 1 <= len(data) <= 4096:
        raise ValueError('Data kunci database tidak valid.')
    class Blob(ctypes.Structure):
        _fields_ = [('size', wintypes.DWORD), ('data', ctypes.POINTER(ctypes.c_ubyte))]
    crypt = ctypes.WinDLL('crypt32', use_last_error=True)
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    pointer = ctypes.POINTER(Blob)
    crypt.CryptProtectData.argtypes = [pointer, wintypes.LPCWSTR, pointer, ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, pointer]
    crypt.CryptUnprotectData.argtypes = [pointer, ctypes.c_void_p, pointer, ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, pointer]
    crypt.CryptProtectData.restype = crypt.CryptUnprotectData.restype = wintypes.BOOL
    kernel.LocalFree.argtypes = [ctypes.c_void_p]
    kernel.LocalFree.restype = ctypes.c_void_p
    raw = ctypes.create_string_buffer(data)
    context = b'ArtefakIjazah/Database/AES256GCM/v1/CurrentUser'
    entropy = ctypes.create_string_buffer(context)
    source = Blob(len(data), ctypes.cast(raw, ctypes.POINTER(ctypes.c_ubyte)))
    extra = Blob(len(context), ctypes.cast(entropy, ctypes.POINTER(ctypes.c_ubyte)))
    output = Blob()
    try:
        # UI_FORBIDDEN only, deliberately not LOCAL_MACHINE.
        if encrypting:
            ok = crypt.CryptProtectData(ctypes.byref(source), 'Artefak Ijazah database key', ctypes.byref(extra), None, None, 1, ctypes.byref(output))
        else:
            ok = crypt.CryptUnprotectData(ctypes.byref(source), None, ctypes.byref(extra), None, None, 1, ctypes.byref(output))
        if not ok:
            raise ValueError('Kunci database tidak dapat dipulihkan atau dilindungi oleh akun Windows ini.')
        return ctypes.string_at(output.data, output.size)
    finally:
        ctypes.memset(raw, 0, len(data))
        if output.data:
            ctypes.memset(output.data, 0, output.size)
            kernel.LocalFree(ctypes.cast(output.data, ctypes.c_void_p))


def protect_database_key(key):
    if len(key) != 32:
        raise ValueError('Ukuran kunci database tidak valid.')
    return _protect(key, True)


def recover_database_key(blob):
    key = _protect(blob, False)
    if len(key) != 32:
        raise ValueError('Ukuran kunci database hasil pemulihan tidak valid.')
    return key
