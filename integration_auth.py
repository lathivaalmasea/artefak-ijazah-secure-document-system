"""Three-factor experiment. All data and OS markers belong to this copy only."""
from pathlib import Path
import threading
import json
import os
import socket
import time
import errno
import sqlite3
from http.server import ThreadingHTTPServer
from PySide6.QtCore import Qt, QTimer, QUrl, Slot, QObject, Signal, QEvent
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout, QFrame, QSizePolicy, QMessageBox
from window_activation import request_foreground, foreground_matches
from ui.dongle import DongleController
from ui.crypto import button
from ui.documents import text
from ui.blockchain import ResultPanel
from crypto_core.administrator import AdministratorStore, WindowsEnrollmentMarker
from crypto_core.dongle import DongleStore
from passkey_runtime.passkey_service import PasskeyService, PasskeyError, ORIGIN
from passkey_runtime.desktop_bridge import DesktopBridge
from passkey_runtime.server import HOST, PORT, make_handler

ROOT = Path(__file__).resolve().parent
AUTH = ROOT / 'Hasil' / 'Autentikasi'

class PasskeyEnrollmentMarker(WindowsEnrollmentMarker):
    PATH = r'Software\ArtefakIjazahBaru\PasskeyV1'

class _ResultNotification(QObject):
    ready = Signal()


class PasskeyStartupError(RuntimeError):
    def __init__(self, kind, message):
        super().__init__(message)
        self.kind = kind


def passkey_port_owner(port):
    """Best-effort read-only Windows listener/window metadata; no process killed."""
    if os.name != 'nt':
        return None
    try:
        import ctypes
        from ctypes import wintypes
        class Row(ctypes.Structure):
            _fields_ = [(name, wintypes.DWORD) for name in
                        ('state', 'local_addr', 'local_port', 'remote_addr', 'remote_port', 'pid')]
        api = ctypes.WinDLL('iphlpapi', use_last_error=True).GetExtendedTcpTable
        api.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD), wintypes.BOOL,
                        wintypes.ULONG, ctypes.c_int, wintypes.ULONG]
        api.restype = wintypes.DWORD
        size = wintypes.DWORD()
        api(None, ctypes.byref(size), False, socket.AF_INET, 3, 0)
        if not 4 <= size.value <= 16 * 1024 * 1024:
            return None
        data = ctypes.create_string_buffer(size.value)
        if api(data, ctypes.byref(size), False, socket.AF_INET, 3, 0):
            return None
        count = wintypes.DWORD.from_buffer(data).value
        if 4 + count * ctypes.sizeof(Row) > len(data):
            return None
        for index in range(count):
            row = Row.from_buffer(data, 4 + index * ctypes.sizeof(Row))
            if socket.ntohs(row.local_port & 65535) != port:
                continue
            owner = dict(pid=int(row.pid), application=False, visible=False)
            user = ctypes.WinDLL('user32', use_last_error=True)
            callback = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
            user.EnumWindows.argtypes = [callback, wintypes.LPARAM]
            user.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
            user.GetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
            user.IsWindowVisible.argtypes = [wintypes.HWND]
            def inspect(window, unused):
                pid = wintypes.DWORD()
                user.GetWindowThreadProcessId(window, ctypes.byref(pid))
                if pid.value == owner['pid']:
                    title = ctypes.create_unicode_buffer(512)
                    user.GetWindowTextW(window, title, len(title))
                    if title.value.startswith('Artefak Ijazah'):
                        owner['application'] = True
                        owner['visible'] |= bool(user.IsWindowVisible(window))
                return True
            user.EnumWindows(callback(inspect), 0)
            return owner
    except (OSError, ValueError, AttributeError):
        return None
    return None


def server_startup_error(error):
    owner = passkey_port_owner(PORT) if isinstance(error, OSError) else None
    if isinstance(error, OSError) and (owner or error.errno == errno.EADDRINUSE
                                      or getattr(error, 'winerror', None) == 10048):
        if owner and owner['application']:
            if not owner['visible']:
                return PasskeyStartupError('background', f'Instance Artefak Ijazah sebelumnya masih berjalan di latar (PID {owner["pid"]}) dan memakai port {PORT}. Tutup instance tersebut sebelum membuka kembali aplikasi; jangan reset Passkey.')
            return PasskeyStartupError('instance', f'Artefak Ijazah sudah berjalan (PID {owner["pid"]}). Gunakan jendela yang sudah terbuka, bukan menjalankan aplikasi kedua.')
        pid = f' oleh PID {owner["pid"]}' if owner else ''
        return PasskeyStartupError('port', f'Port Passkey {HOST}:{PORT} sedang digunakan{pid}. Tutup proses pemilik port yang sudah dipastikan terkait, lalu coba kembali. Credential tidak perlu direset.')
    return PasskeyStartupError('server', 'Server Passkey gagal dimulai. Periksa izin akses port localhost dan kondisi sistem; kegagalan ini bukan bukti credential rusak.')

class _ExclusiveLoopbackServer(ThreadingHTTPServer):
    allow_reuse_address = False

    def server_bind(self):
        # Windows SO_REUSEADDR can otherwise allow a second loopback listener.
        if os.name == 'nt':
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()

class PasskeyRuntime:
    def __init__(self, path, enrollment_marker=None):
        marker=enrollment_marker if enrollment_marker is not None else PasskeyEnrollmentMarker()
        try:
            self.service = PasskeyService(path,enrollment_marker=marker)
        except (PasskeyError, sqlite3.Error, ValueError, OSError):
            raise PasskeyStartupError('credential', 'Data atau penanda Passkey tidak dapat dibaca atau tidak valid. Periksa akses dan kesesuaiannya; credential tidak dihapus atau didaftarkan ulang otomatis.') from None
        self.notification = _ResultNotification()
        self.bridge = DesktopBridge(self.service, notifier=self.notification.ready.emit, require_authorization=True)
        self.server = None
        self.closed = False
        try:
            self.server = _ExclusiveLoopbackServer((HOST, PORT), make_handler(self.service,self.bridge,integration_only=True))
            self.thread = threading.Thread(target=self.server.serve_forever,daemon=True)
            self.thread.start()
        except Exception as error:
            if self.server is not None:
                self.server.server_close()
            raise server_startup_error(error) from None

    def alive(self):
        return self.thread.is_alive() and self.server.socket.fileno() >= 0

    def close(self):
        if getattr(self, 'closed', False): return
        self.closed = True
        with self.bridge.lock: self.bridge.requests.clear()
        self.server.shutdown(); self.server.server_close()
        self.thread.join(timeout=2)

class IPhoneWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle('Artefak Ijazah — Verifikasi iPhone')
        self.resize(1100,700); self.setMinimumSize(600,500)
        content=QWidget(); content.setObjectName('workspace')
        outer=QVBoxLayout(content); outer.setContentsMargins(32,32,32,32); outer.addStretch()
        card=QFrame(); card.setObjectName('panel'); card.setMaximumWidth(460)
        card.setSizePolicy(QSizePolicy.Expanding,QSizePolicy.Preferred)
        form=QVBoxLayout(card); form.setContentsMargins(28,28,28,28); form.setSpacing(14)
        for label in (text('ARTEFAK IJAZAH','sectionTitle'),text('Verifikasi iPhone','heroTitle',True),text('Verifikasi Passkey untuk membuka aplikasi.','small',True)):
            label.setAlignment(Qt.AlignLeft|Qt.AlignVCenter); form.addWidget(label)
        self.verify_button=button('Verifikasi iPhone',True); form.addWidget(self.verify_button)
        self.status=ResultPanel(); self.status.show_result('Menunggu Verifikasi','Tekan Verifikasi iPhone untuk melanjutkan autentikasi.')
        form.addWidget(self.status)
        row=QHBoxLayout(); row.addStretch(); row.addWidget(card,1); row.addStretch(); outer.addLayout(row); outer.addStretch()
        self.setCentralWidget(content)

class IntegrationController(DongleController):
    def __init__(self, account_store=None, dongle_store=None, window_factory=None, runtime=None):
        account_store = account_store if account_store is not None else AdministratorStore(AUTH)
        dongle_store = dongle_store if dongle_store is not None else DongleStore(AUTH)
        self.factor_revoked=threading.Event(); self.factor_revoked.set()
        self.passkey_waiting=False
        self.receipt=None; self.passkey_generation=None; self.authorized_generation=None
        self.runtime=None; self.runtime_error=False
        self.startup_error=None
        super().__init__(account_store,dongle_store,window_factory)
        self.iphone=IPhoneWindow()
        self.iphone.verify_button.clicked.connect(self.start_passkey)
        try:
            self.runtime=runtime if runtime is not None else PasskeyRuntime(AUTH/'Passkey'/'passkeys.db')
        except PasskeyStartupError as error:
            self.startup_error=error
            self.runtime_error=True
        except Exception:
            self.startup_error=PasskeyStartupError('server', 'Startup server Passkey tidak dapat diselesaikan; akses aplikasi ditolak. Periksa lingkungan aplikasi tanpa mereset credential.')
            self.runtime_error=True
        for window in (self.gate, self.login, self.iphone):
            window.installEventFilter(self)
        if self.runtime is not None and hasattr(self.runtime, 'notification'):
            self.runtime.notification.ready.connect(self.poll_passkey, Qt.QueuedConnection)
        self.flow_trace=[]
        self.passkey_poll=QTimer(self); self.passkey_poll.setInterval(250); self.passkey_poll.timeout.connect(self.poll_passkey)
        self.passkey_poll.start()

    def eventFilter(self, watched, event):
        if (event.type() == QEvent.Type.Close and not getattr(self, 'stopped', True)
                and watched in tuple(getattr(self, name, None) for name in ('gate', 'login', 'iphone', 'window'))):
            # Deliver the original close handler once. Busy windows may reject
            # closing; accepted closes must stop polling before it reopens UI.
            watched.closeEvent(event)
            if event.isAccepted():
                self.stop()
                QTimer.singleShot(0, QApplication.instance().quit)
            return True
        return super().eventFilter(watched, event)

    def factors_current(self):
        return (self.dongle_valid and time.monotonic()-self.last_valid < 3
                and self.login.mode=='verified' and self.account.verified_generation==self.generation)

    def open_dashboard(self):
        # Called by the existing physical recheck after password verification.
        # It now opens the third factor instead of Dashboard.
        if not self.factors_current(): return
        self.factor_revoked.clear()
        self.passkey_waiting=True
        self.iphone.status.show_result('Menunggu Verifikasi','Tekan Verifikasi iPhone untuk melanjutkan autentikasi.')
        self.iphone.verify_button.setEnabled(self.runtime is not None and self.runtime.alive())
        if not self.iphone.verify_button.isEnabled():
            self.iphone.status.show_result('Verifikasi Gagal','Server Passkey tidak tersedia; akses tidak diberikan.','error')
        self.iphone.showMaximized(); self.gate.hide(); self.login.hide()

    def revoke_request(self):
        if self.runtime is not None and self.receipt is not None:
            with self.runtime.bridge.lock:
                self.runtime.bridge.requests.pop(self.receipt,None)
        self.receipt=None; self.passkey_generation=None

    def start_passkey(self):
        if self.receipt or not self.passkey_waiting: return
        if not self.factors_current():
            self.lock_access('Verifikasi dongle dan password diperlukan kembali.'); return
        try:
            if self.runtime is None or not self.runtime.alive(): raise RuntimeError()
            kind='authenticate' if self.runtime.service.has_credential() else 'register'
            if kind=='register':
                answer=QMessageBox.question(self.iphone,'Daftarkan Passkey Administrator',
                    'Daftarkan Passkey baru untuk Administrator ini? Dashboard tetap terkunci sampai autentikasi Passkey berhasil.',
                    QMessageBox.Yes|QMessageBox.No,QMessageBox.No)
                if answer!=QMessageBox.Yes: return
                if not self.factors_current() or self.factor_revoked.is_set():
                    raise RuntimeError('Otorisasi sudah berubah.')
            epoch=self.generation
            authorization=lambda: not self.factor_revoked.is_set() and epoch==self.generation and self.factors_current()
            self.receipt,ticket=self.runtime.bridge.create(kind,authorization)
            self.passkey_generation=epoch
            self.trace_flow("request_started")
            self.iphone.verify_button.setEnabled(False)
            self.iphone.status.show_result('Menunggu Verifikasi','Selesaikan autentikasi Passkey melalui browser dan iPhone.')
            if not QDesktopServices.openUrl(QUrl(ORIGIN+'/#desktop='+ticket)): raise RuntimeError()
        except Exception:
            self.revoke_request()
            self.iphone.status.show_result('Verifikasi Gagal','Permintaan Passkey tidak dapat dimulai; akses tidak diberikan.','error')
            self.iphone.verify_button.setEnabled(self.runtime is not None and self.runtime.alive())

    @Slot()
    def poll_passkey(self):
        if self.stopped: return
        if self.runtime is not None and not self.runtime.alive():
            if self.receipt is not None or (self.window is not None and self.window.isEnabled()):
                self.lock_access('Server Passkey terputus; autentikasi ulang diperlukan.')
            if self.passkey_waiting:
                self.iphone.status.show_result('Verifikasi Gagal','Server Passkey terputus; akses tidak diberikan.','error')
                self.iphone.verify_button.setEnabled(False)
            return
        if not self.receipt: return
        if not self.factors_current() or self.passkey_generation!=self.generation:
            self.lock_access('Sesi autentikasi berubah; ulangi verifikasi.'); return
        try:
            result=self.runtime.bridge.consume(self.receipt)
            if result is None: return
            self.trace_flow("result_received", verified=result.get("ok") is True)
            epoch=self.passkey_generation
            self.receipt=None; self.passkey_generation=None
            self.iphone.verify_button.setEnabled(True)
            if result.get('ok') is True:
                if epoch!=self.generation or not self.factors_current() or not self.runtime.alive():
                    self.lock_access('Sesi tidak lagi berlaku; akses ditolak.'); return
                if result.get('operation')=='register':
                    self.iphone.status.show_result('Passkey Terdaftar','Pendaftaran berhasil; tekan Verifikasi iPhone untuk autentikasi sebelum membuka Dashboard.','success')
                    return
                self.authorized_generation=epoch
                self.iphone.status.show_result('Verifikasi Berhasil','Passkey terverifikasi untuk sesi autentikasi ini.','success')
                self.finish_access()
            else:
                self.iphone.status.show_result(result.get('title','Verifikasi Gagal'),result.get('message','Autentikasi tidak diterima.'),'error')
        except Exception:
            self.trace_flow("desktop_update_failed")
            self.revoke_request()
            self.iphone.status.show_result('Verifikasi Gagal','Hasil server tidak dapat diverifikasi; akses tidak diberikan.','error')
            self.iphone.verify_button.setEnabled(self.runtime is not None and self.runtime.alive())

    def finish_access(self):
        if (self.authorized_generation!=self.generation or not self.factors_current()
                or self.runtime is None or not self.runtime.alive()): return
        # Consume the local admission proof too; no stale success can reopen access.
        self.authorized_generation=None
        super().open_dashboard()
        if self.window is not None and self.window.isEnabled():
            self.window.installEventFilter(self)
            self.trace_flow("dashboard_opened", visible=self.window.isVisible(), minimized=self.window.isMinimized())
            self.passkey_waiting=False; self.iphone.hide()
            self.present_dashboard(self.window, self.generation)

    def presentation_current(self, window, generation):
        return (not self.stopped and self.window is window and generation == self.generation
                and window.isEnabled() and self.factors_current()
                and self.runtime is not None and self.runtime.alive())

    def trace_flow(self, event, **details):
        # Nonsecret diagnostics distinguish receipt, GUI update and foreground denial.
        # Test stores keep traces in their own temporary tree.
        if event == 'request_started': self.flow_trace=[]
        self.flow_trace.append(dict(event=event, monotonic=time.monotonic(), **details))
        self.flow_trace=self.flow_trace[-20:]
        try:
            folder=self.account.store.folder/'Diagnostics'
            folder.mkdir(parents=True,exist_ok=True)
            (folder/'fokus-terakhir.json').write_text(json.dumps(self.flow_trace,indent=2),encoding='utf-8')
        except (OSError,AttributeError):
            pass  # Diagnostics must never grant access or break authentication.

    def present_dashboard(self, window, generation):
        # Both the queued server notification and polling run in the Qt GUI thread.
        if not self.presentation_current(window, generation): return
        # Every authentication transition and browser return uses the same state.
        window.showMaximized()
        window.raise_()
        window.activateWindow()
        native=request_foreground(int(window.winId()))
        self.trace_flow('activation_requested',visible=window.isVisible(),minimized=window.isMinimized(),**native)
        # One short retry allows the browser/native Passkey popup to finish closing.
        QTimer.singleShot(200, lambda: self.retry_activation(window, generation))
        QTimer.singleShot(500, lambda: self.alert_dashboard(window, generation))

    def retry_activation(self, window, generation):
        if not self.presentation_current(window, generation) or not window.isVisible(): return
        if not window.isActiveWindow() or foreground_matches(int(window.winId())) is False:
            window.raise_(); window.activateWindow()
            native=request_foreground(int(window.winId()))
            self.trace_flow('activation_retried',**native)

    def alert_dashboard(self, window, generation):
        if (self.presentation_current(window, generation) and window.isVisible()
                and (not window.isActiveWindow() or foreground_matches(int(window.winId())) is False)):
            QApplication.alert(window, 0)
            self.trace_flow("taskbar_alert", visible=window.isVisible(), active=False)

    def lock_access(self,message):
        self.factor_revoked.set()
        self.revoke_request(); self.authorized_generation=None; self.passkey_waiting=False
        if hasattr(self,'iphone'): self.iphone.hide()
        super().lock_access(message)

    def stop(self):
        if self.stopped: return
        self.factor_revoked.set()
        self.revoke_request()
        if hasattr(self,'passkey_poll'): self.passkey_poll.stop()
        if self.runtime is not None: self.runtime.close()
        super().stop()
