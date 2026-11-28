"""Single Administrator password gate; no document/file encryption keys here."""
from contextlib import contextmanager
import base64
import json
import math
import os
from pathlib import Path
import re
import secrets
import tempfile
import time
import uuid

from cryptography.exceptions import InvalidKey
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

MEMORY_KIB = 65536
ITERATIONS = 3
ATTEMPT_LIMIT = 5
LOCK_SECONDS = 60
PHC = re.compile(r'\$argon2id\$v=19\$m=65536,t=3,p=1\$([A-Za-z0-9+/]{22})\$([A-Za-z0-9+/]{43})\Z')


class AuthenticationError(ValueError):
    pass


class WrongPassword(AuthenticationError):
    pass


class LoginLocked(AuthenticationError):
    pass


class WindowsEnrollmentMarker:
    """Nonsecret, per-Windows-account marker survives removal of auth files.

    This namespace belongs exclusively to the new application. A copy on the
    same Windows account must retain its auth data; no silent re-enrollment.
    An OS user who can edit both this marker and application data is outside
    the password screen's threat boundary.
    """
    PATH = r'Software\ArtefakIjazahBaru\AdministratorV1'

    def read(self):
        if os.name != 'nt':
            raise AuthenticationError('Login Administrator memerlukan Windows.')
        import winreg
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, self.PATH) as key:
                value, kind = winreg.QueryValueEx(key, 'Enrollment')
                if kind != winreg.REG_SZ:
                    raise AuthenticationError('Penanda akun Administrator rusak.')
                return value
        except FileNotFoundError:
            return None
        except OSError:
            raise AuthenticationError('Penanda akun Windows tidak dapat dibaca.') from None

    def create(self, value):
        import winreg
        if self.read() is not None:
            raise AuthenticationError('Akun telah terdaftar; pembuatan ulang ditolak.')
        try:
            with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, self.PATH, 0, winreg.KEY_SET_VALUE | winreg.KEY_QUERY_VALUE) as key:
                winreg.SetValueEx(key, 'Enrollment', 0, winreg.REG_SZ, value)
                winreg.FlushKey(key)
            if self.read() != value:
                raise AuthenticationError('Pemeriksaan penanda akun gagal.')
        except OSError:
            raise AuthenticationError('Penanda akun Windows tidak dapat disimpan.') from None


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise AuthenticationError('Data autentikasi mengandung kolom duplikat.')
        result[key] = value
    return result


class AdministratorStore:
    def __init__(self, folder, marker=None, clock=time.time):
        self.folder = Path(folder)
        self.path = self.folder / 'administrator.json'
        self.marker = marker if marker is not None else WindowsEnrollmentMarker()
        self.clock = clock

    @contextmanager
    def _locked(self):
        lock = self.folder / 'administrator.lock'
        owned = False
        try:
            self.folder.mkdir(parents=True, exist_ok=True)
            descriptor = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            owned = True
            os.close(descriptor)
            yield
        except AuthenticationError:
            raise
        except (OSError, ValueError, TypeError):
            raise AuthenticationError('Data autentikasi tidak dapat diakses atau sedang digunakan.') from None
        finally:
            if owned:
                lock.unlink(missing_ok=True)

    def _read(self):
        marker = self.marker.read()
        exists = self.path.exists()
        if marker is None and not exists:
            # An existing directory with leftover files is not a first run.
            if any(p.name != 'administrator.lock' for p in self.folder.iterdir()):
                raise AuthenticationError('Data autentikasi tidak lengkap; pembuatan ulang akun ditolak.')
            return None
        if marker is None or not exists:
            raise AuthenticationError('Data akun atau penanda pendaftaran hilang; akses ditolak. Pulihkan data yang sesuai.')
        try:
            raw = self.path.read_bytes()
            if not 1 <= len(raw) <= 4096:
                raise ValueError()
            data = json.loads(raw, object_pairs_hook=_unique_object)
            if set(data) != {'version', 'account', 'enrollment', 'password_hash', 'failures', 'blocked_until'}:
                raise ValueError()
            if type(data['version']) is not int or data['version'] != 1 or data['account'] != 'Administrator':
                raise ValueError()
            if str(uuid.UUID(data['enrollment'])) != data['enrollment'] or data['enrollment'] != marker:
                raise ValueError()
            match = PHC.fullmatch(data['password_hash'])
            if match is None:
                raise ValueError()
            if len(base64.b64decode(match[1] + '==', validate=True)) != 16 or len(base64.b64decode(match[2] + '=', validate=True)) != 32:
                raise ValueError()
            if type(data['failures']) is not int or not 0 <= data['failures'] <= ATTEMPT_LIMIT:
                raise ValueError()
            blocked = data['blocked_until']
            if type(blocked) not in (int, float) or not math.isfinite(blocked) or blocked < 0:
                raise ValueError()
            if (data['failures'] == ATTEMPT_LIMIT) != (blocked > 0):
                raise ValueError()
            return data
        except AuthenticationError:
            raise
        except (ValueError, TypeError, KeyError, AttributeError, OSError):
            raise AuthenticationError('Data autentikasi rusak atau tidak sesuai; akses ditolak tanpa membuat ulang akun.') from None

    def _write(self, data, new=False):
        encoded = json.dumps(data, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('utf-8')
        temporary = None
        try:
            with tempfile.NamedTemporaryFile(dir=self.folder, prefix='.auth-', suffix='.tmp', delete=False) as stream:
                temporary = Path(stream.name)
                stream.write(encoded)
                stream.flush()
                os.fsync(stream.fileno())
            if new:
                # Exclusive publication without overwriting any prior account.
                os.link(temporary, self.path)
            else:
                os.replace(temporary, self.path)
            if self.path.read_bytes() != encoded:
                raise AuthenticationError('Pemeriksaan penyimpanan autentikasi gagal.')
        except OSError:
            raise AuthenticationError('Data autentikasi gagal disimpan; akses tidak diberikan.') from None
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)

    def status(self):
        with self._locked():
            return 'setup' if self._read() is None else 'login'

    def enroll(self, password, confirmation):
        if not isinstance(password, str) or not 12 <= len(password) <= 1024 or len(password.encode('utf-8')) > 4096 or not password.strip():
            raise AuthenticationError('Password wajib 12–1024 karakter.')
        if password != confirmation:
            raise AuthenticationError('Konfirmasi password tidak cocok.')
        with self._locked():
            if self._read() is not None:
                raise AuthenticationError('Akun Administrator sudah tersedia.')
            phc = Argon2id(salt=secrets.token_bytes(16), length=32, iterations=ITERATIONS, lanes=1, memory_cost=MEMORY_KIB).derive_phc_encoded(password.encode('utf-8'))
            data = {'version': 1, 'account': 'Administrator', 'enrollment': str(uuid.uuid4()), 'password_hash': phc, 'failures': 0, 'blocked_until': 0}
            # Marker first: partial enrollment fails closed, never resets itself.
            self.marker.create(data['enrollment'])
            self._write(data, new=True)
            self._read()

    def authenticate(self, password):
        with self._locked():
            data = self._read()
            if data is None:
                raise AuthenticationError('Akun Administrator belum dibuat.')
            now = self.clock()
            if data['blocked_until'] > now:
                raise LoginLocked(f"Terlalu banyak percobaan. Coba lagi dalam {math.ceil(data['blocked_until'] - now)} detik.")
            if data['blocked_until']:
                data.update(failures=0, blocked_until=0)
            try:
                if not isinstance(password, str) or len(password) > 1024:
                    raise InvalidKey()
                Argon2id.verify_phc_encoded(password.encode('utf-8'), data['password_hash'])
            except (InvalidKey, UnicodeError):
                data['failures'] += 1
                if data['failures'] >= ATTEMPT_LIMIT:
                    data['blocked_until'] = now + LOCK_SECONDS
                self._write(data)
                if data['blocked_until']:
                    raise LoginLocked('Terlalu banyak percobaan. Login dikunci selama 60 detik.')
                raise WrongPassword('Password salah. Silakan coba lagi.') from None
            data.update(failures=0, blocked_until=0)
            self._write(data)
            return 'password_verified'
