"""In-process desktop broker: browser receives only a one-use claim capability."""
import secrets
import threading
import time
from .passkey_service import PasskeyError

class DesktopBridge:
    def __init__(self, service, clock=time.monotonic, notifier=None, require_authorization=False):
        self.service, self.clock = service, clock
        self.notifier = notifier
        self.require_authorization = require_authorization
        self.lock = threading.RLock()
        self.requests = {}
        self.sessions = {}

    def create(self, kind='authenticate', authorization=None):
        with self.lock:
            if kind not in ('register','authenticate'):
                raise PasskeyError('Jenis permintaan tidak valid.')
            if self.require_authorization and (authorization is None or not authorization()):
                raise PasskeyError('Dongle dan password Administrator belum diverifikasi.',403)
            # At most 32 pending desktop requests, no secrets on disk or in URLs sent to server.
            self.requests = {k:v for k,v in self.requests.items() if self.clock()-v['created'] < 180}
            if len(self.requests) >= 32:
                raise PasskeyError('Terlalu banyak permintaan desktop.')
            ticket, receipt = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
            self.requests[receipt] = dict(ticket=ticket, created=self.clock(), sid=None, begun=False, result=None, kind=kind, authorization=authorization)
            return receipt, ticket

    def claim(self, sid, csrf, ticket):
        with self.lock:
            self.service.authorize(sid, csrf)
            if sid in self.sessions or not isinstance(ticket, str):
                raise PasskeyError('Sesi desktop tidak valid.')
            for receipt, r in self.requests.items():
                if r['ticket'] and secrets.compare_digest(ticket, r['ticket']):
                    if self.clock()-r['created'] >= 180:
                        raise PasskeyError('Permintaan desktop kedaluwarsa.', code='expired')
                    self._authorized(r)
                    r['ticket'], r['sid'] = None, sid
                    self.sessions[sid] = receipt
                    return {'ok': True, 'kind': r['kind']}
            raise PasskeyError('Permintaan desktop tidak dikenal atau sudah digunakan.')

    def bound(self, sid):
        with self.lock:
            return sid in self.sessions

    def _authorized(self, r):
        if self.clock()-r['created']>=180:
            raise PasskeyError('Permintaan desktop kedaluwarsa.',code='expired')
        check=r['authorization']
        if (self.require_authorization and check is None) or (check is not None and not check()):
            raise PasskeyError('Otorisasi Administrator tidak lagi berlaku.',403)

    def operation(self, kind, complete, sid, csrf, body):
        with self.lock:
            receipt = self.sessions.get(sid)
            r = self.requests.get(receipt)
            if not r or r['result'] is not None or self.clock()-r['created'] >= 180:
                raise PasskeyError('Permintaan desktop tidak aktif.', code='expired')
            if kind != r['kind']:
                raise PasskeyError('Jenis operasi tidak sesuai dengan izin desktop.',403)
            try:
                self._authorized(r)
                if complete is False:
                    if r['begun']: raise PasskeyError('Permintaan sudah digunakan.')
                    r['begun'] = True
                    return self.service.begin(kind, sid, csrf)
                if not r['begun']: raise PasskeyError('Challenge desktop belum dibuat.')
                if complete is None:
                    result = self.service.cancel(kind, sid, csrf)
                    r['result'] = dict(ok=False, title=result['title'], message=result['message'])
                else:
                    result = self.service.complete(kind, sid, csrf, body, before_store=lambda: self._authorized(r))
                    r['result'] = result.copy()
                return dict(result, operation=r['kind'])
            except PasskeyError as e:
                r['result'] = dict(ok=False, title='Verifikasi Kedaluwarsa' if e.code=='expired' else 'Verifikasi Gagal', message=str(e))
                raise
            except Exception:
                r['result'] = dict(ok=False, title='Verifikasi Gagal', message='Server tidak dapat memverifikasi respons.')
                raise
            finally:
                # Wake-up only: no outcome or capability is trusted via this callback.
                if r['result'] is not None and self.notifier is not None:
                    try:
                        self.notifier()
                    except Exception:
                        pass  # Existing polling remains the fail-safe delivery path.


    def consume(self, receipt):
        with self.lock:
            r = self.requests.get(receipt)
            if not r: raise PasskeyError('Hasil tidak tersedia atau sudah digunakan.')
            if self.clock()-r['created'] >= 180:
                result = dict(ok=False, title='Verifikasi Kedaluwarsa', message='Batas waktu permintaan desktop telah habis.')
            else:
                result = r['result']
            if result is None: return None
            try:
                if self.clock()-r['created']<180: self._authorized(r)
            finally:
                del self.requests[receipt]
            # Keep session tombstone: subsequent browser requests cannot become ordinary ceremonies.
            return dict(result, operation=r['kind'])
