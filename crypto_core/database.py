from .session_guard import commit_guard, require_session
"""Encrypted important messages, SQLite transactions and a dedicated DPAPI key."""
from contextlib import contextmanager
from datetime import datetime, timezone
import json
import base64
import binascii
import os
from pathlib import Path
import secrets
import sqlite3
import stat
import tempfile
import uuid

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from .database_keys import protect_database_key, recover_database_key

CHECK = b'ArtefakIjazah/Database/key-check/v1'
SCHEMA = '''
CREATE TABLE metadata (version INTEGER NOT NULL CHECK(version=1), nonce BLOB NOT NULL, key_check BLOB NOT NULL);
CREATE TABLE messages (
 id TEXT PRIMARY KEY, version INTEGER NOT NULL CHECK(version=1), created TEXT NOT NULL,
 title BLOB NOT NULL, title_nonce BLOB NOT NULL UNIQUE CHECK(length(title_nonce)=12),
 ciphertext BLOB NOT NULL, nonce BLOB NOT NULL UNIQUE CHECK(length(nonce)=12));
PRAGMA user_version=1;
'''


class DatabaseError(ValueError):
    def __init__(self, message, *, code='operation'):
        super().__init__(message)
        self.code = code


class DatabaseCommittedError(DatabaseError):
    """Commit completed; a later read/check failed. Never suggest a blind retry."""
    def __init__(self, message, record_id, *, code='operation'):
        super().__init__(message, code=code)
        self.record_id = record_id


def _sqlite_error(error):
    number = getattr(error, 'sqlite_errorcode', None)
    primary = number & 255 if isinstance(number, int) else None
    if primary in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED):
        return DatabaseError('Database sedang digunakan atau dikunci aplikasi lain. Simpan atau batalkan perubahan di DB Browser, lalu coba lagi.', code='busy')
    if primary in (sqlite3.SQLITE_CORRUPT, sqlite3.SQLITE_NOTADB):
        return DatabaseError('Struktur SQLite rusak atau bukan database yang valid. Data tidak diperbaiki otomatis.', code='corrupt')
    return DatabaseError('Operasi SQLite gagal; periksa akses penyimpanan dan aturan data.', code='storage')


class MessageStore:
    def __init__(self, folder):
        self.folder = Path(folder)
        self.path = self.folder / 'pesan_penting.db'
        self.key_path = self.folder / 'kunci_pesan.dpapi'

    def initialize(self):
        try:
            require_session()
            if self.path.exists():
                # Existing data is never migrated, rebuilt, or replaced.
                return self.list_messages()
            if self.key_path.exists():
                raise DatabaseError('Database pesan hilang tetapi kunci sudah ada. Pulihkan database yang sesuai; database kosong tidak dibuat ulang.')
            self._initialize_first()
            return self.list_messages()
        except DatabaseError:
            raise
        except (OSError, ValueError, sqlite3.Error):
            raise DatabaseError('Database tidak dapat dibuat atau dibaca; periksa akses dan data yang tersedia.') from None

    def _initialize_first(self):
        # A pair cannot be atomically published through two independent file
        # renames. Build/check the unchanged pair in a sibling directory, then
        # publish the directory itself on the same filesystem.
        parent = self.folder.absolute().parent
        parent.mkdir(parents=True, exist_ok=True)
        key = AESGCM.generate_key(bit_length=256)
        protected = protect_database_key(key)
        require_session()
        try:
            with tempfile.TemporaryDirectory(prefix='.pesan-init-', dir=parent) as name:
                staged = MessageStore(name)
                if staged.folder.resolve().parent != parent.resolve():
                    raise DatabaseError('Lokasi persiapan database tidak valid.')
                with staged.key_path.open('xb') as stream:
                    stream.write(protected)
                    stream.flush()
                    os.fsync(stream.fileno())
                conn = sqlite3.connect(staged.path)
                try:
                    with conn:
                        conn.executescript(SCHEMA)
                        nonce = secrets.token_bytes(12)
                        conn.execute('INSERT INTO metadata VALUES (?, ?, ?)',
                                     (1, nonce, AESGCM(key).encrypt(nonce, CHECK, CHECK)))
                finally:
                    conn.close()
                with staged.path.open('rb+') as stream:
                    os.fsync(stream.fileno())
                # Use the existing decoder/key check against the real staged
                # files, including real DPAPI recovery, before publication.
                if staged.list_messages() != []:
                    raise DatabaseError('Pemeriksaan database pertama gagal.')
                empty_target = self._empty_initial_target()
                require_session()
                self._publish_initial(staged.folder, empty_target)
        finally:
            key = protected = None  # References only; not forensic erasure.

    def _empty_initial_target(self):
        # Refuse unrelated files, existing keys/databases and reparse points.
        # rmdir at publication repeats the emptiness check atomically in the OS.
        try:
            attributes = self.folder.lstat()
        except FileNotFoundError:
            return False
        if (not stat.S_ISDIR(attributes.st_mode) or self.folder.is_symlink()
                or getattr(attributes, 'st_file_attributes', 0) & 0x400):
            raise DatabaseError('Folder database pertama tidak valid.')
        if any(self.folder.iterdir()):
            raise DatabaseError('Folder database tidak kosong; data yang ada tidak diganti.')
        return True

    def _publish_initial(self, staged, empty_target):
        # Preparation, SQLite schema and DPAPI work have already finished.
        # On Windows rename never overwrites an existing target. Removing an
        # EMPTY target may leave a missing directory after abrupt termination,
        # but cannot leave half a database/key pair or delete user files.
        removed_empty = False
        try:
            with commit_guard():
                if empty_target:
                    self.folder.rmdir()
                    removed_empty = True
                os.rename(staged, self.folder)
        except BaseException:
            if removed_empty:
                try:
                    self.folder.mkdir()  # Restore only absence, never replace.
                except FileExistsError:
                    pass
            raise

    def _key(self):
        try:
            if not self.key_path.is_file():
                raise DatabaseError('Kunci database hilang; pulihkan kunci_pesan.dpapi yang sesuai. Kunci tidak diganti.')
            if not 1 <= self.key_path.stat().st_size <= 4096:
                raise ValueError()
            return recover_database_key(self.key_path.read_bytes())
        except DatabaseError:
            raise
        except (OSError, ValueError):
            raise DatabaseError('Kunci database rusak atau tidak dapat dipulihkan oleh akun Windows ini.') from None

    @contextmanager
    def _connection(self, check=True):
        conn = None
        try:
            require_session()
            conn = sqlite3.connect(self.path.resolve().as_uri() + '?mode=rw', uri=True, timeout=5)
            conn.row_factory = sqlite3.Row
            conn.execute('PRAGMA secure_delete=ON')
            if check:
                if conn.execute('PRAGMA quick_check').fetchone()[0] != 'ok' or conn.execute('PRAGMA user_version').fetchone()[0] != 1:
                    raise DatabaseError('Struktur database rusak atau versinya tidak didukung.', code='corrupt')
                metadata = conn.execute('SELECT * FROM metadata').fetchall()
                if len(metadata) != 1 or metadata[0]['version'] != 1:
                    raise DatabaseError('Metadata database tidak valid.', code='corrupt')
                key = self._key()
                row = metadata[0]
                if AESGCM(key).decrypt(row['nonce'], row['key_check'], CHECK) != CHECK:
                    raise DatabaseError('Kunci database tidak sesuai.')
            try:
                yield conn
                if conn.in_transaction:
                    with commit_guard():
                        conn.commit()
            except BaseException:
                conn.rollback()  # Only uncommitted work; never undo a completed commit.
                raise
        except DatabaseError:
            raise
        except InvalidTag:
            raise DatabaseError('Autentikasi AES-GCM gagal; data atau kunci tidak sesuai. Record tidak diubah.', code='auth') from None
        except sqlite3.Error as error:
            raise _sqlite_error(error) from None
        except (ValueError, TypeError, UnicodeError, OSError):
            raise DatabaseError('Operasi database gagal; periksa data dan akses penyimpanan.') from None
        finally:
            if conn is not None:
                conn.close()

    @staticmethod
    def _aad(row, field):
        if row['version'] != 1 or not isinstance(row['id'], str) or not isinstance(row['created'], str):
            raise DatabaseError('Metadata pesan tidak valid.')
        return json.dumps(['ArtefakIjazah/Database', row['version'], row['id'], row['created'], field], separators=(',', ':'), ensure_ascii=True).encode('ascii')

    def _decode(self, row, key, field):
        nonce = row['title_nonce' if field == 'title' else 'nonce']
        ciphertext = row['title' if field == 'title' else 'ciphertext']
        if not isinstance(nonce, bytes) or len(nonce) != 12 or not isinstance(ciphertext, bytes) or len(ciphertext) < 16:
            raise DatabaseError('Data pesan terenkripsi tidak valid.', code='corrupt')
        return AESGCM(key).decrypt(nonce, ciphertext, self._aad(row, field)).decode('utf-8')

    def list_messages(self):
        with self._connection() as conn:
            key = self._key()
            return [{'id': row['id'], 'title': self._decode(row, key, 'title')} for row in conn.execute('SELECT * FROM messages ORDER BY created, id')]

    def save(self, title, message):
        if not isinstance(title, str) or not title.strip() or len(title) > 200:
            raise DatabaseError('Judul wajib diisi, maksimal 200 karakter.')
        if not isinstance(message, str) or not message.strip() or len(message.encode('utf-8')) > 1024 * 1024:
            raise DatabaseError('Isi pesan wajib diisi, maksimal 1 MiB UTF-8.')
        row = {'id': str(uuid.uuid4()), 'version': 1, 'created': datetime.now(timezone.utc).isoformat()}
        with self._connection() as conn:
            conn.execute('BEGIN IMMEDIATE')
            key = self._key()
            used = {bytes(r[0]) for r in conn.execute('SELECT nonce FROM metadata UNION SELECT nonce FROM messages UNION SELECT title_nonce FROM messages')}
            nonces = []
            for _ in range(2):
                nonce = secrets.token_bytes(12)
                while nonce in used:
                    nonce = secrets.token_bytes(12)
                used.add(nonce)
                nonces.append(nonce)
            title_ct = AESGCM(key).encrypt(nonces[0], title.encode('utf-8'), self._aad(row, 'title'))
            body_ct = AESGCM(key).encrypt(nonces[1], message.encode('utf-8'), self._aad(row, 'body'))
            with commit_guard():
                conn.execute('INSERT INTO messages VALUES (?, ?, ?, ?, ?, ?, ?)', (row['id'], 1, row['created'], title_ct, nonces[0], body_ct, nonces[1]))
            saved = conn.execute('SELECT * FROM messages WHERE id=?', (row['id'],)).fetchone()
            if self._decode(saved, key, 'title') != title or self._decode(saved, key, 'body') != message:
                raise DatabaseError('Pemeriksaan pesan tersimpan gagal.')
        # Read back after the transaction has actually committed. A failure
        # here must not erase the receipt or imply the INSERT was rolled back.
        try:
            if self.open(row['id']) != (title, message):
                raise DatabaseError('Pemeriksaan penyimpanan pesan gagal.', code='verification')
        except DatabaseError as error:
            raise DatabaseCommittedError(str(error), row['id'], code=error.code) from None
        except Exception:
            raise DatabaseCommittedError('Pemeriksaan setelah COMMIT tidak dapat diselesaikan.', row['id']) from None
        return row['id']

    def open(self, message_id):
        with self._connection() as conn:
            row = conn.execute('SELECT * FROM messages WHERE id=?', (message_id,)).fetchone()
            if row is None:
                raise DatabaseError('Pesan tidak ditemukan; daftar mungkin telah berubah.')
            key = self._key()
            return self._decode(row, key, 'title'), self._decode(row, key, 'body')

    def encrypted_record(self, message_id):
        """Read the stored bytes without re-encrypting or returning plaintext body."""
        with self._connection() as conn:
            row = conn.execute('SELECT * FROM messages WHERE id=?', (message_id,)).fetchone()
            if row is None:
                raise DatabaseError('Pesan tidak ditemukan; daftar mungkin telah berubah.')
            ciphertext = row['ciphertext']
            if not isinstance(ciphertext, bytes) or len(ciphertext) < 16:
                raise DatabaseError('Data pesan terenkripsi tidak valid.', code='corrupt')
            return {'title': self._decode(row, self._key(), 'title'), 'ciphertext': ciphertext}

    def verify_integrity_copy(self, message_id, encoded, original):
        """Authenticate an edited in-memory copy; never write it to SQLite."""
        try:
            candidate = base64.b64decode(encoded.translate(str.maketrans('', '', ' \t\r\n')), validate=True)
        except (ValueError, binascii.Error, UnicodeError):
            return 'format'
        with self._connection() as conn:
            row = conn.execute('SELECT * FROM messages WHERE id=?', (message_id,)).fetchone()
            if row is None:
                raise DatabaseError('Pesan tidak ditemukan; tutup dialog dan pilih kembali pesan.')
            if row['ciphertext'] != original:
                raise DatabaseError('Record asli berubah; tutup dialog dan muat ulang ciphertext.')
            key = self._key()
            # Verify the real stored record first. An already broken record/key
            # must never be reported as a successful tampering demonstration.
            self._decode(row, key, 'body')
            try:
                AESGCM(key).decrypt(row['nonce'], candidate, self._aad(row, 'body'))
            except InvalidTag:
                return 'detected'
            return 'unchanged' if candidate == original else 'authenticated_change'

    def delete(self, message_id):
        with self._connection() as conn:
            with commit_guard():
                if conn.execute('DELETE FROM messages WHERE id=?', (message_id,)).rowcount != 1:
                    raise DatabaseError('Pesan yang dipilih tidak ditemukan.')
        with self._connection() as conn:
            if conn.execute('SELECT 1 FROM messages WHERE id=?', (message_id,)).fetchone():
                raise DatabaseError('Penghapusan pesan belum berhasil.')

    def storage_snapshot(self):
        """Read raw SQLite storage through a read-only connection; no decryption."""
        conn = None
        try:
            require_session()
            conn = sqlite3.connect(self.path.resolve().as_uri() + '?mode=ro', uri=True, timeout=5)
            conn.row_factory = sqlite3.Row
            conn.execute('BEGIN')
            if conn.execute('PRAGMA quick_check').fetchone()[0] != 'ok' or conn.execute('PRAGMA user_version').fetchone()[0] != 1:
                raise DatabaseError('Struktur database rusak atau versinya tidak didukung.', code='corrupt')
            count = conn.execute('SELECT COUNT(*) FROM messages').fetchone()[0]
            rows = []
            for row in conn.execute('SELECT id, title, ciphertext, created FROM messages ORDER BY created, id'):
                if any(not isinstance(row[field], bytes) or len(row[field]) < 16 for field in ('title', 'ciphertext')):
                    raise DatabaseError('Data pesan terenkripsi tidak valid.', code='corrupt')
                rows.append(dict(row))
            return {'name': self.path.name, 'path': str(self.path.resolve()), 'count': count, 'rows': rows}
        except sqlite3.Error as error:
            raise _sqlite_error(error) from None
        except OSError:
            raise DatabaseError('Penyimpanan SQLite tidak dapat dibaca; periksa file dan akses database.') from None
        finally:
            if conn is not None:
                conn.close()
