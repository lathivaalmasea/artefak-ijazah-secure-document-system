"""DPAPI CurrentUser; tanpa fallback plaintext atau scope LocalMachine."""
import ctypes
from ctypes import wintypes
import os


class KeyProtectionError(ValueError):
    pass


class DataBlob(ctypes.Structure):
    _fields_ = [('cbData',wintypes.DWORD),('pbData',ctypes.POINTER(ctypes.c_ubyte))]


CONTEXT = b'ArtefakIjazah/File/ChaCha20/v2/CurrentUser'


def _dpapi(data, protecting):
    if os.name != 'nt':
        raise KeyProtectionError('Perlindungan kunci otomatis hanya tersedia pada Windows.')
    if not isinstance(data,bytes) or not 1 <= len(data) <= 4096:
        raise KeyProtectionError('Data kunci terlindungi tidak valid.')
    try:
        crypt = ctypes.WinDLL('crypt32',use_last_error=True)
        kernel = ctypes.WinDLL('kernel32',use_last_error=True)
    except OSError:
        raise KeyProtectionError('Layanan perlindungan kunci Windows tidak tersedia.') from None
    kernel.LocalFree.argtypes=[ctypes.c_void_p]
    kernel.LocalFree.restype=ctypes.c_void_p
    pointer=ctypes.POINTER(DataBlob)
    crypt.CryptProtectData.argtypes=[pointer,wintypes.LPCWSTR,pointer,ctypes.c_void_p,ctypes.c_void_p,wintypes.DWORD,pointer]
    crypt.CryptUnprotectData.argtypes=[pointer,ctypes.c_void_p,pointer,ctypes.c_void_p,ctypes.c_void_p,wintypes.DWORD,pointer]
    crypt.CryptProtectData.restype=crypt.CryptUnprotectData.restype=wintypes.BOOL
    raw=ctypes.create_string_buffer(data)
    entropy=ctypes.create_string_buffer(CONTEXT)
    source=DataBlob(len(data),ctypes.cast(raw,ctypes.POINTER(ctypes.c_ubyte)))
    additional=DataBlob(len(CONTEXT),ctypes.cast(entropy,ctypes.POINTER(ctypes.c_ubyte)))
    output=DataBlob()
    try:
        # 0x1=UI_FORBIDDEN. Tidak memakai 0x4=LOCAL_MACHINE.
        if protecting:
            success=crypt.CryptProtectData(ctypes.byref(source),'Artefak Ijazah file key',ctypes.byref(additional),None,None,1,ctypes.byref(output))
        else:
            success=crypt.CryptUnprotectData(ctypes.byref(source),None,ctypes.byref(additional),None,None,1,ctypes.byref(output))
        if not success:
            raise KeyProtectionError('Kunci tidak dapat dilindungi oleh Windows.' if protecting else
                'Kunci tidak dapat dipulihkan. Gunakan akun/profil Windows yang sesuai; pemulihan lintas komputer belum tersedia.')
        return ctypes.string_at(output.pbData,output.cbData)
    finally:
        ctypes.memset(raw,0,len(data))
        if output.pbData:
            ctypes.memset(output.pbData,0,output.cbData)
            kernel.LocalFree(ctypes.cast(output.pbData,ctypes.c_void_p))


def protect_key(key):
    if not isinstance(key,bytes) or len(key)!=32:
        raise KeyProtectionError('Kunci ChaCha20 harus 32 byte.')
    return _dpapi(key,True)


def recover_key(protected):
    key=_dpapi(protected,False)
    if len(key)!=32:
        raise KeyProtectionError('Ukuran kunci hasil pemulihan tidak valid.')
    return key
