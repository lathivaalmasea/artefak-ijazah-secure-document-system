"""Local WebAuthn relying party. Private keys/biometrics never reach this code."""
from contextlib import closing
from datetime import datetime, timezone
import hmac
import hashlib
import os
import tempfile
from pathlib import Path
import secrets
import sqlite3
import threading
import time

from fido2.server import Fido2Server
from fido2.cose import ES256
from fido2.webauthn import (
    AttestedCredentialData, AuthenticatorAttachment, AuthenticatorTransport,
    AuthenticationResponse, RegistrationResponse, PublicKeyCredentialDescriptor,
    PublicKeyCredentialParameters, PublicKeyCredentialRpEntity, PublicKeyCredentialType,
    PublicKeyCredentialUserEntity, ResidentKeyRequirement, UserVerificationRequirement,
)

ORIGIN = 'http://localhost:8766'
RP_ID = 'localhost'
CHALLENGE_TTL = 120
SESSION_TTL = 900


class PasskeyError(ValueError):
    def __init__(self, message, status=400, code='failed'):
        super().__init__(message)
        self.status = status
        self.code = code


class PasskeyService:
    def __init__(self, path, clock=time.monotonic, enrollment_marker=None):
        self.path = Path(path).resolve()
        self.enrollment_marker = enrollment_marker
        self.initial_user = secrets.token_bytes(32)
        self.clock = clock
        self.lock = threading.RLock()
        self.sessions = {}
        self.rp = Fido2Server(PublicKeyCredentialRpEntity(id=RP_ID, name='Uji Passkey Lokal'), attestation='none', verify_origin=lambda origin: origin == ORIGIN)
        self.rp.timeout = CHALLENGE_TTL * 1000
        self.rp.allowed_algorithms = [PublicKeyCredentialParameters(type=PublicKeyCredentialType.PUBLIC_KEY, alg=ES256.ALGORITHM)]
        if self.enrollment_marker is None:
            self._initialize_legacy_profile()
        self._read()

    def _initialize_legacy_profile(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if not self.path.exists():
            self.path.open('xb').close()
            with closing(sqlite3.connect(self.path)) as conn, conn:
                conn.executescript('''
                    CREATE TABLE metadata (id INTEGER PRIMARY KEY CHECK(id=1), user_id BLOB NOT NULL);
                    CREATE TABLE credential (id INTEGER PRIMARY KEY CHECK(id=1), data BLOB NOT NULL,
                        counter INTEGER NOT NULL, backup_eligible INTEGER NOT NULL,
                        created TEXT NOT NULL, last_auth TEXT);
                    PRAGMA user_version=1;
                ''')
                conn.execute('INSERT INTO metadata VALUES (?, ?)', (1, secrets.token_bytes(32)))

    def _marker(self):
        try:
            return self.enrollment_marker.read()
        except Exception:
            raise PasskeyError('Penanda pendaftaran Passkey tidak dapat dibaca; akses ditolak.',500) from None

    @staticmethod
    def marker_value(user_id, credential):
        return 'v1:' + hashlib.sha256(user_id + bytes(credential)).hexdigest()

    def _read(self):
        marker = self._marker() if self.enrollment_marker is not None else None
        if self.enrollment_marker is not None and not self.path.exists():
            if marker is not None:
                raise PasskeyError('Credential Passkey terdaftar hilang; pemulihan manual diperlukan.',500)
            return self.initial_user, None
        with closing(sqlite3.connect(self.path.as_uri()+'?mode=ro',uri=True)) as conn:
            if conn.execute('PRAGMA quick_check').fetchone()[0] != 'ok' or conn.execute('PRAGMA user_version').fetchone()[0] != 1:
                raise PasskeyError('Data prototipe rusak atau versinya tidak sesuai.', 500)
            users = conn.execute('SELECT user_id FROM metadata').fetchall()
            if len(users) != 1 or not isinstance(users[0][0], bytes) or len(users[0][0]) != 32:
                raise PasskeyError('Identitas akun uji tidak valid.', 500)
            records = conn.execute('SELECT data,counter,backup_eligible FROM credential').fetchall()
            if len(records) > 1:
                raise PasskeyError('Data credential tidak valid.', 500)
            record = records[0] if records else None
            if record:
                AttestedCredentialData(record[0])
            if self.enrollment_marker is not None:
                if record is None or not isinstance(marker,str) or not hmac.compare_digest(marker,self.marker_value(users[0][0],record[0])):
                    raise PasskeyError('Credential dan penanda Passkey tidak sesuai; tidak di-reset otomatis.',500)
            return users[0][0], record

    def session(self, session_id=None):
        with self.lock:
            now = self.clock()
            self.sessions = {key: value for key, value in self.sessions.items() if now - value['touched'] < SESSION_TTL}
            if session_id not in self.sessions:
                if len(self.sessions) >= 256:
                    raise PasskeyError('Terlalu banyak sesi uji; coba lagi nanti.', 429)
                session_id = secrets.token_urlsafe(32)
                self.sessions[session_id] = {'csrf': secrets.token_urlsafe(32), 'touched': now, 'pending': None, 'last_begin': -1000.0}
            session = self.sessions[session_id]
            session['touched'] = now
            return session_id, session

    def authorize(self, session_id, csrf):
        session = self.sessions.get(session_id)
        if not session or self.clock() - session['touched'] >= SESSION_TTL or not isinstance(csrf, str) or not hmac.compare_digest(csrf, session['csrf']):
            raise PasskeyError('Sesi tidak valid. Muat ulang halaman.', 403)
        session['touched'] = self.clock()
        return session

    def has_credential(self):
        with self.lock:
            return self._read()[1] is not None

    def status(self, session_id=None):
        with self.lock:
            session_id, session = self.session(session_id)
            _, record = self._read()
            return session_id, {'csrf': session['csrf'], 'registered': record is not None, 'origin': ORIGIN, 'rpId': RP_ID}

    def begin(self, kind, session_id, csrf):
        with self.lock:
            session = self.authorize(session_id, csrf)
            now = self.clock()
            if now - session['last_begin'] < 1:
                raise PasskeyError('Tunggu sebentar sebelum memulai pengujian baru.', 429)
            session['last_begin'] = now
            user_id, record = self._read()
            if kind == 'register':
                if record:
                    raise PasskeyError('Satu Passkey sudah terdaftar. Tidak ditimpa otomatis.', 409)
                options, state = self.rp.register_begin(
                    PublicKeyCredentialUserEntity(id=user_id, name='pengguna-uji', display_name='Pengguna Uji'),
                    resident_key_requirement=ResidentKeyRequirement.REQUIRED,
                    user_verification=UserVerificationRequirement.REQUIRED,
                    authenticator_attachment=AuthenticatorAttachment.CROSS_PLATFORM,
                    challenge=secrets.token_bytes(32),
                )
            elif kind == 'authenticate':
                if not record:
                    raise PasskeyError('Daftarkan Passkey terlebih dahulu.', 409)
                credential = AttestedCredentialData(record[0])
                descriptor = PublicKeyCredentialDescriptor(type=PublicKeyCredentialType.PUBLIC_KEY, id=credential.credential_id, transports=[AuthenticatorTransport.HYBRID])
                options, state = self.rp.authenticate_begin([descriptor], user_verification=UserVerificationRequirement.REQUIRED, challenge=secrets.token_bytes(32))
            else:
                raise PasskeyError('Operasi tidak dikenal.')
            session['pending'] = {'kind': kind, 'state': state, 'created': now}
            result = dict(options)
            result['publicKey']['hints'] = ['hybrid']
            result['expiresInMs'] = CHALLENGE_TTL * 1000
            return result

    def cancel(self, kind, session_id, csrf, reason='browser'):
        """Revoke an unfinished browser request; never authenticate from cancel."""
        with self.lock:
            session = self.authorize(session_id, csrf)
            pending = session['pending']
            session['pending'] = None
            if not pending or pending['kind'] != kind:
                raise PasskeyError('Permintaan tidak tersedia atau sudah selesai.')
            if self.clock() - pending['created'] >= CHALLENGE_TTL:
                return {'ok': False, 'title': 'Verifikasi Kedaluwarsa', 'message': 'Batas waktu challenge habis; tidak ada autentikasi yang diterima.'}
            if reason == 'user':
                return {'ok': False, 'title': 'Verifikasi Dibatalkan', 'message': 'Pengujian dibatalkan melalui tombol Batal; tidak ada autentikasi yang diterima.'}
            return {'ok': False, 'title': 'Verifikasi Gagal', 'message': 'Browser menghentikan permintaan sebelum batas waktu; penyebabnya tidak dapat dipastikan.'}

    @staticmethod
    def _client_policy(response):
        if response.type != PublicKeyCredentialType.PUBLIC_KEY or response.response.client_data.cross_origin:
            raise ValueError('Cross-origin or unsupported credential')

    def complete(self, kind, session_id, csrf, payload, before_store=None):
        with self.lock:
            session = self.authorize(session_id, csrf)
            pending = session['pending']
            session['pending'] = None  # One use, including failed verifications.
            if not pending or pending['kind'] != kind:
                raise PasskeyError('Challenge tidak tersedia atau sudah digunakan; mulai verifikasi baru.')
            if self.clock() - pending['created'] >= CHALLENGE_TTL:
                raise PasskeyError('Batas waktu challenge habis; mulai verifikasi baru.', code='expired')
            def commit_check():
                if self.clock()-pending['created']>=CHALLENGE_TTL:
                    raise PasskeyError('Challenge kedaluwarsa sebelum penyimpanan.',code='expired')
                if before_store is not None: before_store()
            try:
                user_id, record = self._read()
                if kind == 'register':
                    if record:
                        raise ValueError('Already registered')
                    response = RegistrationResponse.from_dict(payload)
                    self._client_policy(response)
                    auth_data = self.rp.register_complete(pending['state'], response)
                    credential = auth_data.credential_data
                    if credential is None or credential.credential_id != response.raw_id or credential.public_key.get(3) != ES256.ALGORITHM:
                        raise ValueError('Credential mismatch')
                    if set(credential.public_key) != {1, 3, -1, -2, -3}:
                        raise ValueError('Unexpected public-key fields')
                    if auth_data.is_backed_up() and not auth_data.is_backup_eligible():
                        raise ValueError('Invalid backup flags')
                    commit_check()
                    self._save_registration(user_id, credential, auth_data, commit_check)
                    return {'ok': True, 'title': 'Passkey Terdaftar', 'message': 'Respons pendaftaran valid dan kunci publik tersimpan lokal.'}
                if kind != 'authenticate' or record is None:
                    raise ValueError('No credential')
                response = AuthenticationResponse.from_dict(payload)
                self._client_policy(response)
                if response.response.user_handle is not None and response.response.user_handle != user_id:
                    raise ValueError('User mismatch')
                credential = AttestedCredentialData(record[0])
                self.rp.authenticate_complete(pending['state'], [credential], response)
                auth_data = response.response.authenticator_data
                if int(auth_data.is_backup_eligible()) != record[2] or (auth_data.is_backed_up() and not auth_data.is_backup_eligible()):
                    raise ValueError('Backup policy mismatch')
                # Synced passkeys commonly return 0; don't claim clone detection
                # from an unavailable counter. Nonzero counters must increase.
                if (record[1] or auth_data.counter) and auth_data.counter <= record[1]:
                    raise ValueError('Counter did not advance')
                commit_check()
                with closing(sqlite3.connect(self.path)) as conn, conn:
                    changed = conn.execute('UPDATE credential SET counter=?,last_auth=? WHERE id=? AND counter=?', (auth_data.counter, datetime.now(timezone.utc).isoformat(), 1, record[1])).rowcount
                    if changed != 1:
                        raise ValueError('Credential changed concurrently')
                return {'ok': True, 'title': 'Verifikasi Berhasil', 'message': 'Challenge, origin, RP ID, dan tanda tangan berhasil diverifikasi.'}
            except PasskeyError:
                raise
            except (ValueError, TypeError, KeyError, AssertionError, IndexError, sqlite3.Error):
                raise PasskeyError('Respons WebAuthn tidak valid; autentikasi tidak diterima.') from None

    def _save_registration(self,user_id,credential,auth_data,before_store):
        row=(1,bytes(credential),auth_data.counter,int(auth_data.is_backup_eligible()),datetime.now(timezone.utc).isoformat(),None)
        if self.enrollment_marker is None:
            with closing(sqlite3.connect(self.path)) as conn,conn:
                conn.execute('INSERT INTO credential VALUES (?,?,?,?,?,?)',row)
            return
        temporary=None
        try:
            if self.path.exists() or self._marker() is not None:
                raise PasskeyError('Passkey sudah tersedia; penggantian ditolak.',409)
            self.path.parent.mkdir(parents=True,exist_ok=True)
            with tempfile.NamedTemporaryFile(dir=self.path.parent,prefix='.passkey-',suffix='.tmp',delete=False) as stream:
                temporary=Path(stream.name)
            with closing(sqlite3.connect(temporary)) as conn,conn:
                conn.executescript('CREATE TABLE metadata (id INTEGER PRIMARY KEY CHECK(id=1),user_id BLOB NOT NULL); CREATE TABLE credential (id INTEGER PRIMARY KEY CHECK(id=1),data BLOB NOT NULL,counter INTEGER NOT NULL,backup_eligible INTEGER NOT NULL,created TEXT NOT NULL,last_auth TEXT); PRAGMA user_version=1;')
                conn.execute('INSERT INTO metadata VALUES (?,?)',(1,user_id))
                conn.execute('INSERT INTO credential VALUES (?,?,?,?,?,?)',row)
            if before_store is not None: before_store()
            # Marker first: interrupted publication fails closed, never auto-enrolls again.
            self.enrollment_marker.create(self.marker_value(user_id,credential))
            if before_store is not None: before_store()
            os.link(temporary,self.path)  # Exclusive publication, no overwrite.
            self._read()
        except PasskeyError: raise
        except Exception:
            raise PasskeyError('Penyimpanan pendaftaran tidak selesai; periksa profil tanpa mereset credential.',500) from None
        finally:
            if temporary is not None: temporary.unlink(missing_ok=True)
