"""Read-only inspection of the active chain; integrity uses the original validator.
Old operational journals are preserved and never restored automatically.
"""
import re
from .blockchain import ChainError, FIELDS, MAX_BLOCKS, parse, read_bytes, validation_report, valid_hash
from .session_guard import require_session

class ActiveChainView:
    def __init__(self, store):
        self.store = store
        self.journal = store.path.parent / 'pemulihan-uji-blok.json'

    def _record(self):
        if not self.journal.exists():
            return None, None
        if self.journal.is_symlink():
            raise ChainError('Jurnal pemulihan tidak boleh berupa tautan.')
        raw = read_bytes(self.journal, 8192)
        record = parse(raw)
        fields = {'version', 'operation_id', 'phase', 'chain_id', 'index', 'backup', 'before_sha256', 'after_sha256'}
        if (not isinstance(record, dict) or set(record) != fields or type(record['version']) is not int or record['version'] != 1
                or record['phase'] not in ('prepared', 'restored')
                or not isinstance(record['operation_id'], str) or not re.fullmatch('[0-9a-f]{32}', record['operation_id'])
                or record['backup'] != 'uji-manipulasi-' + record['operation_id'] + '.json'
                or type(record['index']) is not int or record['index'] <= 0
                or not isinstance(record['chain_id'], str)
                or not all(valid_hash(record[k]) for k in ('before_sha256', 'after_sha256'))):
            raise ChainError('Jurnal pemulihan tidak valid; tidak ada data yang dipulihkan otomatis.')
        return record, raw

    @staticmethod
    def _displayable(chain):
        # UI type/size guard only. All integrity decisions still use the original validator.
        return (isinstance(chain, dict) and isinstance(chain.get('chain_id'), str)
                and isinstance(chain.get('blocks'), list) and 1 <= len(chain['blocks']) <= MAX_BLOCKS
                and all(isinstance(b, dict) and set(b) == FIELDS and type(b['index']) is int
                        and type(b['asset_size']) is int
                        and all(isinstance(b[k], str) for k in ('time', 'kind', 'asset_name', 'asset_sha256', 'previous_hash', 'current_hash'))
                        for b in chain['blocks']))

    def _unlocked(self):
        require_session()
        if self.store.path.is_symlink() or self.journal.is_symlink():
            raise ChainError('Lokasi rantai atau jurnal berupa tautan; operasi ditolak.')
        if self.store.path.with_name(self.store.path.name + '.lock').exists():
            raise ChainError('Blockchain sedang terkunci; tunggu operasi selesai. Jangan menghapus lock secara paksa.')

    def _warning(self):
        try:
            record, _ = self._record()
            if record is not None and record['phase'] != 'restored':
                return 'Jurnal pemulihan lama masih tertunda; operasi dokumen ditahan. Tidak ada pemulihan otomatis.'
        except (ChainError, OSError):
            return 'Jurnal pemulihan lama tidak dapat diverifikasi; operasi dokumen ditahan tanpa mengubah data.'
        return ''

    def inspect(self):
        self._unlocked()
        raw = read_bytes(self.store.path)
        try:
            chain = parse(raw)
            report = validation_report(chain)
        except ChainError as error:
            chain = None
            report = {'valid': False, 'error': str(error), 'blocks': [], 'total_blocks': 0}
        warning = self._warning()
        self._unlocked()
        return {'chain': chain if self._displayable(chain) else None,
                'report': report, 'write_blocked': bool(warning), 'warning': warning}

    def initialize(self):
        self._unlocked()
        if not self.store.path.exists():
            if self.journal.exists():
                raise ChainError('Rantai aktif hilang tetapi jurnal tersedia; rantai tidak dibuat ulang.')
            self.store.initialize()
        return self.inspect()

    def _admit(self):
        self._unlocked()
        warning = self._warning()
        if warning:
            raise ChainError(warning)
        require_session()

    def append(self, path):
        self._admit()
        return self.store.append(path)

    def verify_asset(self, index, path, expected_block_hash=None):
        self._admit()
        return self.store.verify_asset(index, path, expected_block_hash)
