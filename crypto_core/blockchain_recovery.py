"""Explicit snapshots and restoration for MANUAL JSON edits only.
No block mutation, automatic repair, or automatic restoration.
SHA-256 receipts detect corruption, not an attacker rewriting all local evidence.
"""
from pathlib import Path
from datetime import datetime, timezone
import hashlib
import re
import uuid
from .blockchain import (ChainError, canonical, parse, read_bytes, decode_chain,
                         validation_report, valid_hash, writer_lock, publish)
from .blockchain_view import ActiveChainView
from .session_guard import require_session


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


class ManualTestRecovery:
    def __init__(self, store):
        self.store = store
        self.view = ActiveChainView(store)
        self.folder = store.root / 'Cadangan'

    def _locations(self):
        self.view._admit()
        for path in (self.store.root, self.store.path.parent, self.folder):
            if path.is_symlink() or path.absolute() != path.resolve():
                raise ChainError('Lokasi Blockchain atau cadangan dialihkan; operasi ditolak.')

    def _installation(self):
        return digest(str(self.store.path.resolve()).casefold().encode('utf-8'))

    def _latest(self):
        self._locations()
        paths = sorted(self.folder.glob('persiapan-manual-*.json'))
        if not paths:
            raise ChainError('Belum ada cadangan dari Siapkan Uji Manipulasi pada instalasi ini.')
        # Never silently fall back to an older snapshot if the latest is damaged.
        return paths[-1]

    def _snapshot(self, receipt):
        receipt = Path(receipt)
        if (receipt.parent != self.folder or receipt.is_symlink()
                or not re.fullmatch(r'persiapan-manual-[0-9]{8}T[0-9]{12}Z-[0-9a-f]{32}\.json', receipt.name)):
            raise ChainError('Identitas cadangan persiapan tidak valid.')
        raw = read_bytes(receipt, 8192)
        data = parse(raw)
        fields = {'version', 'installation', 'chain_id', 'genesis_hash', 'block_count', 'backup', 'sha256'}
        expected_name = receipt.name.replace('persiapan-manual-', 'rantai-manual-', 1)
        if (not isinstance(data, dict) or set(data) != fields or type(data['version']) is not int
                or data['version'] != 1 or data['installation'] != self._installation()
                or data['backup'] != expected_name or type(data['block_count']) is not int
                or not all(valid_hash(data[k]) for k in ('sha256', 'genesis_hash'))):
            raise ChainError('Cadangan tidak sesuai dengan instalasi atau informasi integritas tidak valid.')
        backup = self.folder / data['backup']
        if backup.is_symlink():
            raise ChainError('Cadangan tidak boleh berupa tautan.')
        original = read_bytes(backup)
        if digest(original) != data['sha256']:
            raise ChainError('SHA-256 cadangan tidak cocok; pemulihan ditolak.')
        chain = decode_chain(original)
        if (chain['chain_id'] != data['chain_id'] or len(chain['blocks']) != data['block_count']
                or chain['blocks'][0]['current_hash'] != data['genesis_hash']):
            raise ChainError('Identitas atau isi cadangan tidak sesuai; pemulihan ditolak.')
        return raw, original, chain

    def inspect(self):
        result = self.view.inspect()
        try:
            self.preview()
            result['recovery_available'] = True
        except (ChainError, OSError):
            result['recovery_available'] = False
        return result

    def initialize(self):
        self.view.initialize()
        return self.inspect()

    def prepare(self):
        self._locations()
        self.folder.mkdir(parents=True, exist_ok=True)
        with writer_lock(self.store.path):
            original = read_bytes(self.store.path)
            chain = decode_chain(original)  # Original validator; invalid chains cannot be prepared.
            token = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ') + '-' + uuid.uuid4().hex
            backup = self.folder / ('rantai-manual-' + token + '.json')
            receipt = self.folder / ('persiapan-manual-' + token + '.json')
            publish(backup, original, new=True)
            if read_bytes(backup) != original:
                raise ChainError('Verifikasi cadangan gagal; persiapan dibatalkan.')
            data = {'version': 1, 'installation': self._installation(), 'chain_id': chain['chain_id'],
                    'genesis_hash': chain['blocks'][0]['current_hash'], 'block_count': len(chain['blocks']),
                    'backup': backup.name, 'sha256': digest(original)}
            if read_bytes(self.store.path) != original:
                raise ChainError('Rantai berubah selama pencadangan; ulangi persiapan setelah diperiksa.')
            publish(receipt, canonical(data), new=True)  # Receipt is published only after verified backup.
            self._snapshot(receipt)
            require_session()
        return {'backup_path': str(backup), 'message': 'Cadangan terverifikasi. Tutup aplikasi sebelum menyimpan edit JSON manual.'}

    def preview(self):
        receipt = self._latest()
        receipt_raw, original, saved = self._snapshot(receipt)
        current_raw = read_bytes(self.store.path)
        current = parse(current_raw)
        if not isinstance(current, dict) or current.get('chain_id') != saved['chain_id']:
            raise ChainError('Identitas rantai aktif tidak dapat dicocokkan; pemulihan otomatis ditolak.')
        report = validation_report(current)
        blocks = current.get('blocks')
        same_links = (isinstance(blocks, list) and len(blocks) == len(saved['blocks'])
                      and all(isinstance(a, dict) and a.get('index') == b['index']
                              and a.get('current_hash') == b['current_hash']
                              and a.get('previous_hash') == b['previous_hash']
                              for a, b in zip(blocks, saved['blocks'])))
        override = current != saved and (report['valid'] or not same_links)
        require_session()
        return {'receipt': str(receipt), 'receipt_sha256': digest(receipt_raw),
                'active_sha256': digest(current_raw), 'override_required': override,
                'saved_blocks': len(saved['blocks']),
                'current_blocks': len(blocks) if isinstance(blocks, list) else None}

    def restore(self, plan, approved=False, override_approved=False):
        self._locations()
        if approved is not True:
            raise ChainError('Pemulihan memerlukan konfirmasi pengguna.')
        # Re-read after confirmation; reject stale plans, changed receipts, and newly appended blocks.
        fresh = self.preview()
        if fresh != plan:
            raise ChainError('Rantai atau cadangan berubah setelah konfirmasi; periksa ulang sebelum memulihkan.')
        if fresh['override_required'] and override_approved is not True:
            raise ChainError('Ada perubahan sah, blok baru, atau perubahan struktur; diperlukan persetujuan khusus.')
        with writer_lock(self.store.path):
            receipt_raw, original, saved = self._snapshot(Path(fresh['receipt']))
            current_raw = read_bytes(self.store.path)
            if digest(receipt_raw) != fresh['receipt_sha256'] or digest(current_raw) != fresh['active_sha256']:
                raise ChainError('Data berubah selama persiapan pemulihan; tidak ada penggantian.')
            # Preserve even invalid current JSON before replacing anything.
            safety = self.store.backup(current_raw, name='sebelum-pemulihan-manual')
            if read_bytes(safety) != current_raw:
                raise ChainError('Cadangan pengaman gagal diverifikasi; pemulihan dibatalkan.')
            # Potentially blocking reads happen before the original atomic/session commit boundary.
            if read_bytes(Path(fresh['receipt'])) != receipt_raw or read_bytes(self.folder / parse(receipt_raw)['backup']) != original:
                raise ChainError('Cadangan berubah sebelum publikasi; pemulihan dibatalkan.')
            publish(self.store.path, original, expected=current_raw)
            restored = decode_chain(read_bytes(self.store.path))
            if restored != saved:
                raise ChainError('Pemeriksaan setelah pemulihan gagal; periksa cadangan pengaman.')
        result = self.inspect()
        result['message'] = 'Blockchain dipulihkan dan divalidasi; cadangan pengaman disimpan.'
        result['safety_path'] = str(safety)
        return result
