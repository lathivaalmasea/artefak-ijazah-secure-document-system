"""Read-only Windows USB-removable discovery; drive letters are not identity."""
import ctypes
from ctypes import wintypes
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import struct


class USBError(ValueError):
    pass


@dataclass(frozen=True)
class USBDevice:
    root: str
    label: str
    identity: dict

    @property
    def fingerprint(self):
        return hashlib.sha256(json.dumps(self.identity, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


class WindowsUSBDevices:
    def __init__(self):
        if os.name != 'nt':
            raise USBError('Verifikasi dongle memerlukan Windows.')
        self.api = ctypes.WinDLL('kernel32', use_last_error=True)
        self.api.GetLogicalDrives.restype = wintypes.DWORD
        self.api.GetDriveTypeW.argtypes = [wintypes.LPCWSTR]
        self.api.GetDriveTypeW.restype = wintypes.UINT
        self.api.GetVolumeInformationW.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD), wintypes.LPWSTR, wintypes.DWORD]
        self.api.GetVolumeInformationW.restype = wintypes.BOOL
        self.api.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
        self.api.CreateFileW.restype = wintypes.HANDLE
        self.api.DeviceIoControl.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p]
        self.api.DeviceIoControl.restype = wintypes.BOOL
        self.api.CloseHandle.argtypes = [wintypes.HANDLE]
        self.api.CloseHandle.restype = wintypes.BOOL

    def _descriptor(self, drive):
        # No write access and no administrator-only raw disk operations.
        handle = self.api.CreateFileW('\\\\.\\' + drive, 0, 7, None, 3, 0, None)
        if handle in (None, ctypes.c_void_p(-1).value):
            raise USBError('Identitas USB tidak dapat dibaca oleh Windows.')
        try:
            query = ctypes.create_string_buffer(struct.pack('<III', 0, 0, 0))
            output = ctypes.create_string_buffer(8192)
            returned = wintypes.DWORD()
            if not self.api.DeviceIoControl(handle, 0x002D1400, query, 12, output, len(output), ctypes.byref(returned), None):
                raise USBError('Descriptor perangkat USB tidak tersedia.')
            data = output.raw[:returned.value]
            if len(data) < 36:
                raise USBError('Descriptor perangkat USB tidak valid.')
            size = struct.unpack_from('<I', data, 4)[0]
            if not 36 <= size <= len(data):
                raise USBError('Descriptor perangkat USB tidak lengkap.')
            def field(offset):
                if offset == 0:
                    return ''
                if not 36 <= offset < size:
                    raise USBError('Identitas perangkat USB tidak valid.')
                end = data.find(b'\0', offset, min(size, offset + 257))
                if end < 0:
                    raise USBError('Identitas perangkat USB terlalu panjang.')
                return data[offset:end].decode('ascii', errors='strict').strip()
            vendor, product, _, serial = [field(offset) for offset in struct.unpack_from('<IIII', data, 12)]
            bus = struct.unpack_from('<I', data, 28)[0]
            return bus, vendor, product, serial
        except (UnicodeError, struct.error):
            raise USBError('Identitas USB tidak dapat dikenali.') from None
        finally:
            self.api.CloseHandle(handle)

    def scan(self):
        mask = self.api.GetLogicalDrives()
        if not mask:
            raise USBError('Daftar perangkat Windows tidak dapat dibaca.')
        devices = []
        for index in range(26):
            if not mask & (1 << index):
                continue
            drive = chr(65 + index) + ':'
            root = drive + '\\'
            if self.api.GetDriveTypeW(root) != 2:  # DRIVE_REMOVABLE
                continue
            name = ctypes.create_unicode_buffer(261)
            fs = ctypes.create_unicode_buffer(261)
            serial_volume, maximum, flags = wintypes.DWORD(), wintypes.DWORD(), wintypes.DWORD()
            if not self.api.GetVolumeInformationW(root, name, len(name), ctypes.byref(serial_volume), ctypes.byref(maximum), ctypes.byref(flags), fs, len(fs)):
                raise USBError('USB removable terdeteksi tetapi volumenya belum dapat dibaca.')
            bus, vendor, product, serial = self._descriptor(drive)
            if bus != 7:  # BusTypeUsb; not every removable volume is USB.
                continue
            if not serial or not serial.strip('0 -'):
                raise USBError(f'{drive} terdeteksi, tetapi serial perangkat tidak memadai untuk pendaftaran.')
            identity = {'bus': 'USB', 'serial': serial, 'vendor': vendor, 'product': product, 'volume_serial': f'{serial_volume.value:08X}'}
            devices.append(USBDevice(root, name.value or 'USB removable', identity))
        return devices


def token_path(device):
    return Path(device.root) / '.artefak-ijazah-dongle-v1.json'
