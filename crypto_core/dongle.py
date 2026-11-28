"""Flashdisk test dongle: random token plus Windows storage identity, fail closed."""
import base64
from contextlib import contextmanager
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import tempfile
import uuid
from .administrator import AuthenticationError, WindowsEnrollmentMarker
from .usb_devices import WindowsUSBDevices, USBError, token_path


class DongleError(ValueError):
    pass


class DongleEnrollmentMarker(WindowsEnrollmentMarker):
    PATH = r'Software\ArtefakIjazahBaru\DongleV1'


def canonical(data):
    return json.dumps(data, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('ascii')


def parse(raw):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError()
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=unique)


class DongleStore:
    def __init__(self, folder, devices=None, marker=None):
        self.folder = Path(folder)
        self.path = self.folder / 'dongle.json'
        self.devices = devices if devices is not None else WindowsUSBDevices()
        self.marker = marker if marker is not None else DongleEnrollmentMarker()

    def registration(self):
        try:
            marker = self.marker.read()
            if marker is None and not self.path.exists():
                return None
            if not marker or not self.path.is_file():
                raise DongleError('Data pendaftaran dongle hilang; akses ditolak tanpa membuat dongle pengganti.')
            raw = self.path.read_bytes()
            if not 1 <= len(raw) <= 4096:
                raise ValueError()
            data = parse(raw)
            if set(data) != {'version', 'enrollment', 'identity', 'token_hash'} or type(data['version']) is not int or data['version'] != 1:
                raise ValueError()
            if str(uuid.UUID(data['enrollment'])) != data['enrollment']:
                raise ValueError()
            for value in (data['identity'], data['token_hash']):
                if not isinstance(value, str) or len(value) != 64 or any(c not in '0123456789abcdef' for c in value):
                    raise ValueError()
            expected = data['enrollment'] + ':' + hashlib.sha256(canonical(data)).hexdigest()
            if not hmac.compare_digest(marker, expected):
                raise ValueError()
            return data
        except DongleError:
            raise
        except (ValueError, TypeError, KeyError, OSError, AuthenticationError):
            raise DongleError('Data pendaftaran dongle rusak atau tidak sesuai; akses ditolak.') from None

    def inspect(self):
        registration = self.registration()
        devices = self.devices.scan()
        if registration is None:
            return {'state': 'unregistered', 'devices': devices}
        if not devices:
            return {'state': 'missing', 'devices': []}
        for device in devices:
            if hmac.compare_digest(device.fingerprint, registration['identity']):
                try:
                    token = self._token(device, registration['enrollment'])
                    if hmac.compare_digest(hashlib.sha256(token).hexdigest(), registration['token_hash']):
                        return {'state': 'valid', 'devices': devices, 'root': device.root}
                except DongleError:
                    pass
        return {'state': 'invalid', 'devices': devices}

    @staticmethod
    def _token(device, enrollment):
        try:
            path = token_path(device)
            if path.is_symlink() or getattr(path.lstat(), 'st_file_attributes', 0) & 0x400:
                raise ValueError()
            if not 1 <= path.stat().st_size <= 4096:
                raise ValueError()
            data = parse(path.read_bytes())
            if set(data) != {'version', 'enrollment', 'token'} or type(data['version']) is not int or data['version'] != 1 or data['enrollment'] != enrollment:
                raise ValueError()
            token = base64.b64decode(data['token'], validate=True)
            if len(token) != 32:
                raise ValueError()
            return token
        except (OSError, ValueError, TypeError, KeyError):
            raise DongleError('Token USB tidak tersedia atau tidak valid.') from None

    @contextmanager
    def _lock(self):
        lock = self.folder / 'dongle.lock'
        owned = False
        try:
            self.folder.mkdir(parents=True, exist_ok=True)
            descriptor = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            owned = True
            os.close(descriptor)
            yield
        except (OSError, AuthenticationError) as error:
            raise DongleError('Pendaftaran dongle gagal; periksa akses USB, data lokal, dan proses lain.') from None
        finally:
            if owned:
                lock.unlink(missing_ok=True)

    def register(self, root):
        # Called only by the authenticated bootstrap coordinator; not a startup
        # argument or fallback. Never replace an enrolled dongle or USB file.
        with self._lock():
            if self.registration() is not None:
                raise DongleError('Dongle sudah terdaftar; pendaftaran pengganti ditolak.')
            matches = [device for device in self.devices.scan() if device.root == root]
            if len(matches) != 1:
                raise DongleError('USB pilihan tidak tersedia; pilih kembali perangkat fisik.')
            device = matches[0]
            enrollment = str(uuid.uuid4())
            token = secrets.token_bytes(32)
            payload = canonical({'version': 1, 'enrollment': enrollment, 'token': base64.b64encode(token).decode('ascii')})
            path = token_path(device)
            try:
                with path.open('xb') as stream:
                    stream.write(payload)
                    stream.flush()
                    os.fsync(stream.fileno())
            except FileExistsError:
                raise DongleError('File token sudah ada pada USB; tidak ditimpa. Pilih USB lain atau periksa pendaftaran sebelumnya.') from None
            if self._token(device, enrollment) != token:
                raise DongleError('Pemeriksaan token tersimpan gagal; pendaftaran belum selesai.')
            current = [d for d in self.devices.scan() if d.root == root and d.fingerprint == device.fingerprint]
            if len(current) != 1:
                raise DongleError('Perangkat berubah selama pendaftaran; akses ditolak.')
            data = {'version': 1, 'enrollment': enrollment, 'identity': device.fingerprint, 'token_hash': hashlib.sha256(token).hexdigest()}
            marker = enrollment + ':' + hashlib.sha256(canonical(data)).hexdigest()
            self.marker.create(marker)
            temporary = None
            try:
                with tempfile.NamedTemporaryFile(dir=self.folder, prefix='.dongle-', suffix='.tmp', delete=False) as stream:
                    temporary = Path(stream.name)
                    stream.write(canonical(data))
                    stream.flush()
                    os.fsync(stream.fileno())
                os.link(temporary, self.path)
                if self.registration() != data:
                    raise DongleError('Pemeriksaan pendaftaran gagal.')
            finally:
                if temporary is not None:
                    temporary.unlink(missing_ok=True)
            result = self.inspect()
            if result['state'] != 'valid':
                raise DongleError('Dongle belum dapat diverifikasi setelah pendaftaran.')
            return result
