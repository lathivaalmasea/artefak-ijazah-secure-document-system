"""USB startup/session gate. Existing password page and modules stay untouched."""
import ctypes
from ctypes import wintypes
import time
from PySide6.QtCore import QObject, QRunnable, QThreadPool, QTimer, Signal, Slot, Qt, QAbstractNativeEventFilter
from PySide6.QtWidgets import QApplication, QMainWindow, QWidget, QFrame, QVBoxLayout, QHBoxLayout, QComboBox, QDialog, QMessageBox, QSizePolicy
from .login import LoginWindow
from .crypto import button
from .documents import text
from .blockchain import ResultPanel
from .file_crypto import results_root
from crypto_core.dongle import DongleStore, DongleError
from crypto_core.administrator import AdministratorStore, AuthenticationError


class _BoundAccountStore:
    """Reject a password result that spans a device loss or session revocation."""
    def __init__(self, store, controller):
        self.store, self.controller = store, controller
        self.verified_generation = None

    def status(self):
        return self.store.status()

    def enroll(self, *args):
        return self.store.enroll(*args)

    def authentication_attempt(self):
        epoch = self.controller.generation
        return lambda password: self.authenticate_for_generation(password, epoch)

    def authenticate(self, password):
        return self.authenticate_for_generation(password, self.controller.generation)

    def authenticate_for_generation(self, password, epoch):
        owner = self.controller
        if epoch != owner.generation:
            raise AuthenticationError('Sesi login sudah tidak berlaku; ulangi autentikasi.')
        if not (owner.bootstrap or owner.dongle_valid):
            raise AuthenticationError('Dongle belum valid; akses password ditahan.')
        result = self.store.authenticate(password)
        if epoch != owner.generation or not (owner.bootstrap or owner.dongle_valid):
            raise AuthenticationError('Perangkat berubah selama login; ulangi autentikasi.')
        self.verified_generation = epoch
        return result


class _Signals(QObject):
    done = Signal(object)


class _Job(QRunnable):
    def __init__(self, store, operation, args=(), request_id=None):
        super().__init__()
        self.store, self.operation, self.args = store, operation, args
        self.request_id = request_id
        self.signals = _Signals()

    @Slot()
    def run(self):
        try:
            payload = {'operation': self.operation, 'result': getattr(self.store, self.operation)(*self.args)}
        except Exception as error:
            # No token, identities, password or raw OS exceptions in the UI/log.
            from crypto_core.usb_devices import USBError
            from crypto_core.administrator import AuthenticationError
            message = str(error) if isinstance(error, (DongleError, USBError, AuthenticationError)) else 'Perangkat tidak dapat diperiksa; akses ditolak.'
            payload = {'operation': self.operation, 'error': message}
        payload['request_id'] = self.request_id
        self.signals.done.emit(payload)


class DongleWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle('Artefak Ijazah — Verifikasi Dongle')
        self.resize(1100, 700)
        self.setMinimumSize(600, 500)
        content = QWidget()
        content.setObjectName('workspace')
        outer = QVBoxLayout(content)
        outer.setContentsMargins(32, 32, 32, 32)
        outer.addStretch()
        card = QFrame()
        card.setObjectName('panel')
        card.setMaximumWidth(460)
        layout = QVBoxLayout(card)
        layout.setContentsMargins(28, 28, 28, 28)
        layout.setSpacing(14)
        layout.addWidget(text('ARTEFAK IJAZAH', 'sectionTitle'))
        self.heading = text('Verifikasi Dongle USB', 'heroTitle', True)
        layout.addWidget(self.heading)
        self.status = ResultPanel()
        self.status.show_result('Memeriksa Dongle', 'Perangkat USB sedang diperiksa melalui Windows.')
        layout.addWidget(self.status)
        self.device_label = text('USB Administrator', 'fieldLabel')
        layout.addWidget(self.device_label)
        self.devices = QComboBox()
        self.devices.setObjectName('formInput')
        self.devices.setMinimumHeight(42)
        self.devices.setMinimumWidth(0)
        self.devices.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Fixed)
        self.devices.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        layout.addWidget(self.devices)
        actions = QHBoxLayout()
        self.refresh_button = button('Periksa Lagi')
        self.register_button = button('Daftarkan Dongle', True)
        actions.addWidget(self.refresh_button)
        actions.addStretch()
        actions.addWidget(self.register_button)
        layout.addLayout(actions)
        row = QHBoxLayout()
        row.addStretch()
        row.addWidget(card, 1)
        row.addStretch()
        outer.addLayout(row)
        outer.addStretch()
        self.setCentralWidget(content)
        self.registration_mode(False)

    def registration_mode(self, enabled):
        self.heading.setText('Daftarkan Dongle USB' if enabled else 'Verifikasi Dongle USB')
        for widget in (self.device_label, self.devices, self.register_button):
            widget.setVisible(enabled)


class _RemovalEvents(QAbstractNativeEventFilter):
    def __init__(self, controller):
        super().__init__()
        self.controller = controller

    def nativeEventFilter(self, event_type, message):
        try:
            msg = wintypes.MSG.from_address(int(message))
            # Immediate conservative lock on removal/pending-removal. Device
            # validation then determines actual state; no timer wait required.
            if msg.message == 0x0219 and msg.wParam in (0x8001, 0x8003, 0x8004):
                if self.controller.dongle_valid:
                    self.controller.lock_access('Perangkat sedang dilepas; verifikasi dongle dan password diperlukan kembali.')
        except (ValueError, TypeError, OSError):
            if self.controller.dongle_valid:
                self.controller.lock_access('Status perangkat tidak dapat dipastikan; akses dikunci.')
        return False, 0


class DongleController(QObject):
    """Bootstrap: password then physical registration, no Dashboard access.

    Normal startup: dongle -> password -> Dashboard (biometrics future stage).
    Invalid state, native removal, or stale device checks revoke the UI session.
    There is no skip button, command-line flag, or simulated production provider.
    """
    def __init__(self, account_store=None, dongle_store=None, window_factory=None):
        super().__init__()
        self.store = dongle_store if dongle_store is not None else DongleStore(results_root() / 'Autentikasi')
        self.generation = 0
        self.was_registered = False
        self.account = _BoundAccountStore(account_store if account_store is not None else AdministratorStore(results_root() / 'Autentikasi'), self)
        self.login = LoginWindow(self.account)
        self.gate = DongleWindow()
        self.window = None
        self.window_factory = window_factory
        self.dongle_valid = False
        self.last_valid = 0.0
        self.bootstrap = False
        self.bootstrap_until = 0.0
        self.pending_password = 0.0
        self.busy = False
        self.request_id = 0
        self.stopped = False
        self.pool = QThreadPool(self)
        self.pool.setMaxThreadCount(1)
        self.login.password_verified.connect(self.password_completed)
        self.gate.refresh_button.clicked.connect(self.scan)
        self.gate.register_button.clicked.connect(self.register)
        self.gate.devices.currentIndexChanged.connect(self.refresh_controls)
        self.poll = QTimer(self)
        self.poll.setInterval(1000)
        self.poll.timeout.connect(self.scan)
        self.watchdog = QTimer(self)
        self.watchdog.setInterval(250)
        self.watchdog.timeout.connect(self.check_freshness)
        self.native = _RemovalEvents(self)
        app = QApplication.instance()
        app.installNativeEventFilter(self.native)
        app.aboutToQuit.connect(self.stop)

    def show(self):
        self.gate.showMaximized()
        self.poll.start()
        self.watchdog.start()
        self.scan()

    def stop(self):
        self.stopped = True
        self.request_id += 1
        self.pool.clear()
        self.login.reset_session()
        self.poll.stop()
        self.watchdog.stop()
        QApplication.instance().removeNativeEventFilter(self.native)

    def scan(self):
        if not self.stopped and not self.busy:
            self.run('inspect')

    def run(self, operation, *args):
        self.busy = True
        self.refresh_controls()
        self.request_id += 1
        self.job = _Job(self.store, operation, args, self.request_id)
        self.job.signals.done.connect(self.completed)
        self.pool.start(self.job)

    def refresh_controls(self):
        permitted = self.bootstrap and time.monotonic() < self.bootstrap_until
        self.gate.register_button.setEnabled(permitted and not self.busy and self.gate.devices.currentIndex() >= 0)
        self.gate.refresh_button.setEnabled(not self.busy)

    def password_completed(self):
        if self.login.mode != 'verified':
            return
        if self.account.verified_generation != self.generation:
            self.lock_access('Perangkat berubah selama login; ulangi autentikasi.')
            return
        if self.bootstrap:
            self.bootstrap_until = time.monotonic() + 120
            self.gate.registration_mode(True)
            self.gate.showMaximized()
            self.login.hide()
            self.scan()
        elif self.dongle_valid and time.monotonic() - self.last_valid < 3:
            # Recheck the physical dongle after Argon2id, before opening access.
            self.pending_password = time.monotonic() + 10
            self.gate.showMaximized()
            self.login.hide()
            self.scan()
        else:
            self.lock_access('Dongle tidak dapat dipastikan; ulangi verifikasi perangkat dan password.')

    def register(self):
        if self.busy or not self.bootstrap or time.monotonic() >= self.bootstrap_until:
            return
        root = self.gate.devices.currentData()
        if not root:
            return
        answer = QMessageBox.question(self.gate, 'Daftarkan Dongle', 'Simpan token dongle baru pada USB yang dipilih? File pengguna tidak akan ditimpa.', QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No, QMessageBox.StandardButton.No)
        if answer == QMessageBox.StandardButton.Yes:
            # The enrollment proof must still be current after the dialog.
            if time.monotonic() >= self.bootstrap_until:
                self.require_bootstrap_password()
                return
            self.run('register', root)

    def require_bootstrap_password(self):
        self.bootstrap_until = 0
        self.gate.registration_mode(False)
        self.login.configure_mode('login')
        self.login.password.clear()
        self.login.confirmation.clear()
        self.login.status.setText('Verifikasi password Administrator untuk mendaftarkan USB.')
        self.login.update_controls()
        self.login.showMaximized()
        self.gate.hide()

    def check_freshness(self):
        if self.dongle_valid and time.monotonic() - self.last_valid > 3:
            self.lock_access('Pemeriksaan dongle kedaluwarsa; akses dikunci sampai autentikasi ulang.')
        if self.bootstrap_until and time.monotonic() >= self.bootstrap_until:
            self.require_bootstrap_password()

    def lock_access(self, message):
        self.generation += 1
        self.request_id += 1
        self.pool.clear()
        self.job = None
        self.busy = False
        self.account.verified_generation = None
        self.bootstrap_until = 0
        self.dongle_valid = False
        self.pending_password = 0
        self.gate.status.show_result('Dongle Tidak Valid', message, 'error')
        self.gate.registration_mode(False)
        self.gate.showMaximized()
        if self.window is not None:
            self.window.setEnabled(False)
            # Prevent access through a still-open result/file dialog as well.
            for widget in QApplication.topLevelWidgets():
                ancestor = widget
                while ancestor is not None and ancestor is not self.window:
                    ancestor = ancestor.parentWidget()
                if ancestor is self.window and widget is not self.window:
                    if isinstance(widget, QDialog):
                        widget.reject()
                    widget.hide()
            self.window.hide()
        self.login.reset_session()
        self.login.hide()

    def open_dashboard(self):
        if not self.dongle_valid or time.monotonic() - self.last_valid >= 3 or self.login.mode != 'verified':
            return
        if self.window is None:
            if self.window_factory is None:
                from .window import MainWindow
                self.window = MainWindow()
            else:
                self.window = self.window_factory()
        self.window.setEnabled(True)
        self.window.showMaximized()
        self.gate.hide()
        self.login.hide()

    @Slot(object)
    def completed(self, payload):
        if payload.get('request_id') != self.request_id:
            return
        self.busy = False
        self.job = None
        if self.stopped:
            return
        if 'error' in payload:
            self.bootstrap = False
            self.bootstrap_until = 0
            self.lock_access(payload['error'])
        else:
            result = payload['result']
            state = result['state']
            if state == 'unregistered':
                if self.was_registered:
                    self.lock_access('Pendaftaran dongle tidak lagi tersedia; pemulihan manual diperlukan.')
                    return
                if not self.bootstrap:
                    self.bootstrap = True
                    self.login.showMaximized()
                    self.gate.hide()
                if self.bootstrap_until:
                    chosen = self.gate.devices.currentData()
                    self.gate.devices.blockSignals(True)
                    self.gate.devices.clear()
                    for device in result['devices']:
                        self.gate.devices.addItem(f'{device.root}  {device.label}', device.root)
                    index = self.gate.devices.findData(chosen)
                    if index >= 0:
                        self.gate.devices.setCurrentIndex(index)
                    self.gate.devices.blockSignals(False)
                    self.gate.status.show_result('Dongle Terdeteksi' if result['devices'] else 'Dongle Tidak Terhubung', 'Pilih USB yang benar untuk menyimpan token pendaftaran.' if result['devices'] else 'Hubungkan flashdisk USB removable untuk pendaftaran.')
            elif state == 'valid':
                self.was_registered = True
                self.bootstrap = False
                self.bootstrap_until = 0
                self.dongle_valid = True
                self.last_valid = time.monotonic()
                self.gate.registration_mode(False)
                self.gate.status.show_result('Dongle Valid', 'Token dan identitas perangkat sesuai dengan pendaftaran.', 'success')
                if payload['operation'] == 'register':
                    self.pending_password = 0
                    self.login.configure_mode('login')
                    self.login.update_controls()
                if self.pending_password > time.monotonic():
                    self.pending_password = 0
                    self.open_dashboard()
                elif (self.window is None or not self.window.isEnabled()) and not getattr(self, 'passkey_waiting', False):
                    if self.login.mode == 'verified':
                        self.login.configure_mode('login')
                        self.login.update_controls()
                    self.login.showMaximized()
                    self.gate.hide()
            else:
                self.bootstrap = False
                self.lock_access('Hubungkan dongle Administrator yang terdaftar.' if state == 'missing' else 'Token atau identitas USB tidak sesuai dengan dongle terdaftar.')
                if state == 'missing':
                    self.gate.status.show_result('Dongle Tidak Terhubung', 'Hubungkan dongle Administrator yang terdaftar.')
        self.refresh_controls()
