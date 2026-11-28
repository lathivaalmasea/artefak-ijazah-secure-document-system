"""Backend Brankas; deliberately not connected to GUI yet.

authorize must return the current fully authenticated session identity, or None.
The caller must revoke that identity on lock/dongle removal. No default permit.
Pending rows are a durable cleanup journal across interrupted file/SQL writes.
"""
from contextlib import contextmanager
import hashlib
import json
from pathlib import Path
import secrets
import sqlite3
import uuid
import stat

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from .database_keys import protect_database_key, recover_database_key
from . import file_crypto


class VaultError(ValueError):
    pass


class VaultStore:
    def __init__(self, authorize, folder=None):
        if not callable(authorize):
            raise TypeError('Pemeriksaan sesi wajib tersedia.')
        self.authorize = authorize
        self.folder = Path(folder) if folder is not None else Path(__file__).resolve().parents[1] / 'Hasil' / 'Brankas'
        self.path = self.folder / 'dokumen.db'
        self.key_path = self.folder / 'kunci_metadata.dpapi'
        self.packages = self.folder / 'Dokumen'

    def _session(self, expected=None):
        current = self.authorize()
        if current is None or isinstance(current, bool) or (expected is not None and current != expected):
            raise VaultError('Sesi terkunci atau berubah; akses Brankas ditolak.')
        return current

    def _key(self):
        try:
            return recover_database_key(self.key_path.read_bytes())
        except (OSError, ValueError):
            raise VaultError('Kunci metadata hilang atau tidak dapat dipulihkan; kunci tidak diganti.') from None

    @contextmanager
    def _connection(self):
        conn = sqlite3.connect(self.path.resolve().as_uri() + '?mode=rw', uri=True, timeout=5)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute('PRAGMA synchronous=FULL')
            if conn.execute('PRAGMA quick_check').fetchone()[0] != 'ok' or conn.execute('PRAGMA user_version').fetchone()[0] != 1:
                raise VaultError('Database Brankas rusak atau tidak didukung.')
            nonce, check = conn.execute('SELECT nonce, ciphertext FROM key_check').fetchone()
            if AESGCM(self._key()).decrypt(nonce, check, b'Brankas/key/v1') != b'Brankas/key/v1':
                raise VaultError('Kunci Brankas tidak sesuai.')
            with conn:
                yield conn
        finally:
            conn.close()

    def initialize(self):
        session = self._session()
        self.folder.mkdir(parents=True, exist_ok=True)
        self.packages.mkdir(exist_ok=True)
        if not self.path.exists():
            # An existing key or packages indicate missing/interrupted storage;
            # never silently reset it as a fresh vault.
            if self.key_path.exists() or any(self.packages.iterdir()):
                raise VaultError('Database Brankas hilang atau inisialisasi terputus; perlu pemeriksaan manual.')
            key = AESGCM.generate_key(bit_length=256)
            protected = protect_database_key(key)
            self._session(session)
            with self.key_path.open('xb') as stream:
                stream.write(protected)
                stream.flush()
                import os
                os.fsync(stream.fileno())
            self.path.open('xb').close()
            conn = sqlite3.connect(self.path)
            try:
                with conn:
                    conn.executescript('''
                        CREATE TABLE key_check(nonce BLOB NOT NULL, ciphertext BLOB NOT NULL);
                        CREATE TABLE documents(id TEXT PRIMARY KEY, state TEXT NOT NULL CHECK(state IN ('pending','ready')),
                            nonce BLOB NOT NULL UNIQUE, metadata BLOB NOT NULL);
                        PRAGMA user_version=1;
                    ''')
                    nonce = secrets.token_bytes(12)
                    conn.execute('INSERT INTO key_check VALUES (?,?)', (nonce, AESGCM(key).encrypt(nonce, b'Brankas/key/v1', b'Brankas/key/v1')))
            finally:
                conn.close()
        self._session(session)
        self.recover_pending()

    def _package(self, identity):
        if not isinstance(identity, str) or uuid.UUID(identity).hex != identity:
            raise VaultError('ID dokumen tidak valid.')
        path = self.packages / (identity + '.artefak')
        for candidate in (self.folder, self.packages, path):
            if candidate.exists() or candidate.is_symlink():
                attributes = candidate.lstat()
                if candidate.is_symlink() or getattr(attributes, 'st_file_attributes', 0) & getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0x400):
                    raise VaultError('Lokasi paket tidak boleh berupa symbolic link atau reparse point.')
        return path

    def _seal(self, identity, metadata, operation):
        value = {**metadata, '_journal': dict(version=1, operation=operation, token=secrets.token_hex(16))}
        nonce = secrets.token_bytes(12)
        encrypted = AESGCM(self._key()).encrypt(nonce, json.dumps(value, ensure_ascii=False).encode('utf-8'), self._aad(identity))
        return nonce, encrypted

    def _decode_record(self, row, key=None):
        self._package(row['id'])
        value = json.loads(AESGCM(key if key is not None else self._key()).decrypt(
            row['nonce'], row['metadata'], self._aad(row['id'])))
        if not isinstance(value, dict):
            raise VaultError('Metadata Brankas tidak valid; pemulihan dihentikan.')
        expected = value.get('package_sha256')
        if not isinstance(expected, str) or len(expected) != 64 or any(c not in '0123456789abcdef' for c in expected):
            raise VaultError('Bukti keterkaitan paket tidak valid; pemulihan dihentikan.')
        journal = value.pop('_journal', None)
        # Legacy ready records stay readable without being rewritten. Legacy
        # pending records cannot prove intent and MUST be preserved for review.
        if journal is None:
            if row['state'] != 'ready':
                raise VaultError('Record pending tidak memiliki bukti niat terautentikasi; data tidak dihapus.')
        else:
            if (not isinstance(journal, dict) or set(journal) != {'version', 'operation', 'token'}
                    or type(journal['version']) is not int or journal['version'] != 1
                    or not isinstance(journal['token'], str) or len(journal['token']) != 32
                    or any(c not in '0123456789abcdef' for c in journal['token'])
                    or journal['operation'] not in ('stored', 'save', 'abort_save', 'delete')):
                raise VaultError('Bukti niat operasi tidak valid; data tidak dihapus.')
            expected_state = 'ready' if journal['operation'] == 'stored' else 'pending'
            if row['state'] != expected_state:
                raise VaultError('Status record tidak sesuai bukti niat terautentikasi; data tidak dihapus.')
        return value, journal

    def _assert_package(self, identity, metadata, missing_ok):
        path = self._package(identity)
        if not path.exists():
            if missing_ok:
                return False
            raise VaultError('Paket dokumen tidak tersedia; data tidak dihapus.')
        _, data = file_crypto.read_source(path, decrypting=True)
        if hashlib.sha256(data).hexdigest() != metadata['package_sha256']:
            raise VaultError('Paket tidak sesuai bukti record; data tidak dihapus.')
        return True

    def _recovery_plan(self, conn, session=None):
        rows = conn.execute('SELECT * FROM documents').fetchall()
        key = self._key()
        plan = []
        expected_files = set()
        # Validate the WHOLE plan before deleting anything, including records
        # forged from pending to ready or ready to pending.
        for row in rows:
            if session is not None:
                self._session(session)
            metadata, journal = self._decode_record(row, key)
            expected_files.add(row['id'] + '.artefak')
            self._assert_package(row['id'], metadata, missing_ok=row['state'] == 'pending')
            if row['state'] == 'pending':
                plan.append(row['id'])
        if any(path.name not in expected_files for path in self.packages.iterdir()):
            raise VaultError('File tanpa keterkaitan terautentikasi ditemukan; tidak ada file yang dihapus.')
        return plan

    def _finish_pending(self, conn, identity, operation=None, session=None):
        row = conn.execute('SELECT * FROM documents WHERE id=?', (identity,)).fetchone()
        if row is None:
            return
        metadata, journal = self._decode_record(row)
        if row['state'] != 'pending' or journal is None or (operation is not None and journal['operation'] != operation):
            raise VaultError('Niat pemulihan tidak sesuai; data tidak dihapus.')
        # Check again immediately before unlink, not just against a stale plan.
        present = self._assert_package(identity, metadata, missing_ok=True)
        if session is not None:
            self._session(session)
        if journal['operation'] == 'save' and present:
            # An authentic SAVE is permission to store, not permission to erase.
            # Finalizing a complete package also makes replay of an earlier
            # save intent nondestructive. Actual rollback has its own proof.
            nonce, encrypted = self._seal(identity, metadata, 'stored')
            conn.execute("UPDATE documents SET state='ready',nonce=?,metadata=? WHERE id=? AND state='pending'", (nonce, encrypted, identity))
            return
        if present:
            self._package(identity).unlink()
        conn.execute("DELETE FROM documents WHERE id=? AND state='pending'", (identity,))

    def _abort_save(self, identity, original_nonce, original_metadata):
        # Only the currently failing save may authorize rollback of its exact
        # original intent. Never reinterpret an unrelated or ready record.
        with self._connection() as conn:
            conn.execute('BEGIN IMMEDIATE')
            self._recovery_plan(conn)
            row = conn.execute('SELECT * FROM documents WHERE id=?', (identity,)).fetchone()
            if row is None:
                return
            metadata, journal = self._decode_record(row)
            if (row['nonce'] != original_nonce or row['metadata'] != original_metadata
                    or journal is None or journal['operation'] != 'save' or row['state'] != 'pending'):
                raise VaultError('Bukti pembatalan Simpan tidak sesuai; data tidak dihapus.')
            nonce, encrypted = self._seal(identity, metadata, 'abort_save')
            conn.execute('UPDATE documents SET nonce=?,metadata=? WHERE id=?', (nonce, encrypted, identity))
        # Abort is durable before touching a file, just like delete intent.
        with self._connection() as conn:
            conn.execute('BEGIN IMMEDIATE')
            self._recovery_plan(conn)
            self._finish_pending(conn, identity, operation='abort_save')

    def recover_pending(self):
        session = self._session()
        # SQLite write lock serializes recovery with package publication.
        with self._connection() as conn:
            conn.execute('BEGIN IMMEDIATE')
            plan = self._recovery_plan(conn, session)
            for identity in plan:
                self._finish_pending(conn, identity, session=session)

    @staticmethod
    def _aad(identity):
        return ('Brankas/metadata/v1/' + identity).encode('ascii')

    def save(self, filename, owner, nim, kind, notes=''):
        session = self._session()
        for value, maximum in ((owner, 200), (nim, 64), (kind, 100)):
            if not isinstance(value, str) or not value.strip() or len(value) > maximum:
                raise VaultError('Metadata wajib tidak valid.')
        if not isinstance(notes, str) or len(notes.encode('utf-8')) > 65536:
            raise VaultError('Catatan terlalu panjang atau tidak valid.')
        result = file_crypto.encrypt_file_auto(filename)
        self._session(session)
        identity = uuid.uuid4().hex
        metadata = dict(owner=owner, nim=nim, kind=kind, notes=notes,
                        name=result.source.name, size=result.original_size,
                        sha256=result.original_sha256,
                        package_sha256=hashlib.sha256(result.data).hexdigest())
        nonce, encrypted = self._seal(identity, metadata, 'save')
        destination = self._package(identity)
        # Durable intent first, before any package is published.
        with self._connection() as conn:
            self._session(session)
            conn.execute('INSERT INTO documents VALUES (?,?,?,?)', (identity, 'pending', nonce, encrypted))
        try:
            with self._connection() as conn:
                conn.execute('BEGIN IMMEDIATE')
                self._session(session)
                row = conn.execute("SELECT * FROM documents WHERE id=?", (identity,)).fetchone()
                if row is None:
                    raise VaultError('Penyimpanan sementara sudah dibatalkan; coba ulang.')
                decoded, journal = self._decode_record(row)
                if journal is None or journal['operation'] != 'save' or row['state'] != 'pending':
                    raise VaultError('Niat penyimpanan tidak valid; data tidak dihapus.')
                file_crypto.save_result(result, destination)
                self._session(session)
                self._assert_package(identity, decoded, missing_ok=False)
                ready_nonce, ready_metadata = self._seal(identity, decoded, 'stored')
                self._session(session)
                conn.execute("UPDATE documents SET state='ready',nonce=?,metadata=? WHERE id=? AND state='pending'", (ready_nonce, ready_metadata, identity))
        except Exception:
            # Keep journal if cleanup itself fails; initialize will retry safely.
            self._abort_save(identity, nonce, encrypted)
            raise
        return identity

    def list_documents(self):
        session = self._session()
        with self._connection() as conn:
            key = self._key()
            result = []
            for row in conn.execute('SELECT * FROM documents ORDER BY rowid'):
                metadata, journal = self._decode_record(row, key)
                if row['state'] == 'ready':
                    result.append(dict(id=row['id'], **metadata))
        self._session(session)
        return result

    def delete(self, identity):
        """Commit authorized deletion intent, then finish journaled cleanup.

        Reuse pending (already excluded from reads and recovered on initialize)
        rather than migrating the database. After intent commits, cleanup may
        finish even if the session is revoked; it never targets another ID.
        A failed cleanup leaves a tracked intent for the next authorized start.
        """
        session = self._session()
        package = self._package(identity)
        with self._connection() as conn:
            conn.execute('BEGIN IMMEDIATE')
            row = conn.execute('SELECT * FROM documents WHERE id=?', (identity,)).fetchone()
            if row is None or row['state'] != 'ready':
                raise VaultError('Dokumen tidak tersedia untuk dihapus.')
            metadata, journal = self._decode_record(row)
            self._assert_package(identity, metadata, missing_ok=False)
            nonce, encrypted = self._seal(identity, metadata, 'delete')
            self._session(session)
            conn.execute("UPDATE documents SET state='pending',nonce=?,metadata=? WHERE id=? AND state='ready'", (nonce, encrypted, identity))
            self._session(session)
        # The durable commit above is the point of no return, like saving a
        # committed transaction. No plaintext or original source path is used.
        try:
            with self._connection() as conn:
                conn.execute('BEGIN IMMEDIATE')
                self._recovery_plan(conn)
                self._finish_pending(conn, identity, operation='delete')
        except (OSError, sqlite3.Error, VaultError):
            raise VaultError('Penghapusan belum selesai. Periksa penyimpanan lalu masuk ulang untuk pemulihan.') from None

    def read(self, identity):
        session = self._session()
        records = {item['id']: item for item in self.list_documents()}
        if identity not in records:
            raise VaultError('Dokumen tidak tersedia.')
        path = self._package(identity)
        result = file_crypto.decrypt_file(path)
        metadata = records[identity]
        if (result.sha256 != metadata['sha256'] or len(result.data) != metadata['size']
                or hashlib.sha256(path.read_bytes()).hexdigest() != metadata['package_sha256']):
            raise VaultError('Paket tidak sesuai metadata Brankas.')
        self._session(session)
        return result.data
