"""Loopback-only local prototype, not a production web server."""
import json
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import sqlite3

from .passkey_service import ORIGIN, PasskeyService, PasskeyError

ROOT = Path(__file__).resolve().parent
HOST, PORT = '127.0.0.1', 8766


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate JSON key')
        result[key] = value
    return result


def make_handler(service, bridge=None, integration_only=False, cookie_name=None):
    cookie_name = cookie_name or 'uji_integrasi_session' if integration_only else 'uji_session'
    class Handler(BaseHTTPRequestHandler):
        server_version = 'UjiPasskey'
        sys_version = ''

        def log_message(self, *args):
            pass  # No request/cookie/credential payload logging.

        def send(self, status, data, content_type='application/json; charset=utf-8', cookie=None):
            raw = json.dumps(data).encode('utf-8') if isinstance(data, dict) else data
            self.send_response(status)
            self.send_header('Content-Type', content_type)
            self.send_header('Content-Length', str(len(raw)))
            self.send_header('Cache-Control', 'no-store')
            self.send_header('X-Content-Type-Options', 'nosniff')
            self.send_header('X-Frame-Options', 'DENY')
            self.send_header('Referrer-Policy', 'no-referrer')
            self.send_header('Content-Security-Policy', "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
            self.send_header('Permissions-Policy', 'publickey-credentials-create=(self), publickey-credentials-get=(self)')
            if cookie:
                self.send_header('Set-Cookie', f'{cookie_name}={cookie}; HttpOnly; SameSite=Strict; Path=/')
            self.end_headers()
            self.wfile.write(raw)

        def trusted_host(self):
            if self.headers.get('Host') != f'localhost:{PORT}':
                self.send(403, {'ok': False, 'message': f'Gunakan {ORIGIN}.'})
                return False
            return True

        def session_id(self):
            cookie = SimpleCookie()
            try:
                cookie.load(self.headers.get('Cookie', ''))
                return cookie[cookie_name].value if cookie_name in cookie else None
            except Exception:
                return None

        def do_GET(self):
            if not self.trusted_host(): return
            try:
                if self.path == '/api/state':
                    session, state = service.status(self.session_id())
                    self.send(200, state, cookie=session)
                elif self.path in ('/', '/app.js', '/style.css'):
                    filename, content_type = {'/': ('index.html', 'text/html; charset=utf-8'), '/app.js': ('app.js', 'text/javascript; charset=utf-8'), '/style.css': ('style.css', 'text/css; charset=utf-8')}[self.path]
                    self.send(200, (ROOT / 'web' / filename).read_bytes(), content_type)
                elif self.path in tuple('/fonts/Poppins-'+face+'.ttf' for face in ('Regular','Medium','SemiBold','Bold')):
                    self.send(200, (ROOT.parent / 'assets' / 'fonts' / self.path.rsplit('/',1)[1]).read_bytes(), 'font/ttf')
                else:
                    self.send(404, {'ok': False, 'message': 'Halaman tidak ditemukan.'})
            except Exception:
                self.send(500, {'ok': False, 'message': 'Data prototipe tidak dapat dibaca; tidak di-reset otomatis.'})

        def do_POST(self):
            if not self.trusted_host(): return
            if self.headers.get('Origin') != ORIGIN or self.headers.get('Content-Type', '').split(';')[0].strip() != 'application/json':
                self.send(403, {'ok': False, 'message': 'Origin atau jenis permintaan tidak diizinkan.'})
                return
            try:
                length = int(self.headers.get('Content-Length', '0'))
                if not 1 <= length <= 1024 * 1024:
                    raise PasskeyError('Ukuran permintaan tidak valid.', 413)
                body = json.loads(self.rfile.read(length), object_pairs_hook=unique_object)
                if not isinstance(body, dict): raise ValueError()
                csrf = self.headers.get('X-CSRF-Token', '')
                session_id = self.session_id()
                routes = {'/api/register/begin': ('register', False), '/api/register/complete': ('register', True), '/api/authenticate/begin': ('authenticate', False), '/api/authenticate/complete': ('authenticate', True), '/api/register/cancel': ('register', None), '/api/authenticate/cancel': ('authenticate', None)}
                if self.path == '/api/desktop/claim' and bridge is not None:
                    with service.lock:
                        service.authorize(session_id, csrf)
                        new_sid, new_state = service.status()
                    result = bridge.claim(new_sid, new_state['csrf'], body.get('ticket'))
                    result['csrf'] = new_state['csrf']
                    self.send(200, result, cookie=new_sid)
                    return
                if self.path not in routes: raise PasskeyError('Endpoint tidak ditemukan.', 404)
                kind, complete = routes[self.path]
                if integration_only and (bridge is None or not bridge.bound(session_id)):
                    raise PasskeyError('Autentikasi harus dimulai dari aplikasi integrasi.', 403)
                if bridge is not None and bridge.bound(session_id):
                    result = bridge.operation(kind, complete, session_id, csrf, body)
                else:
                    result = service.cancel(kind, session_id, csrf, body.get('reason', 'browser')) if complete is None else service.complete(kind, session_id, csrf, body) if complete else service.begin(kind, session_id, csrf)
                self.send(200, result)
            except PasskeyError as error:
                self.send(error.status, {'ok': False, 'title': 'Verifikasi Kedaluwarsa' if error.code == 'expired' else 'Verifikasi Gagal', 'message': str(error)})
            except (ValueError, TypeError):
                self.send(400, {'ok': False, 'message': 'Data JSON tidak valid.'})
            except Exception:
                self.send(500, {'ok': False, 'message': 'Operasi server gagal; tidak ada keberhasilan yang dikonfirmasi.'})

    return Handler


if __name__ == '__main__':
    raise SystemExit('Jalankan main.py; pendaftaran Passkey memerlukan otorisasi desktop.')
