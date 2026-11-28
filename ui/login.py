"""Startup password screen; protected pages are constructed only after login."""
from PySide6.QtCore import QObject, QRunnable, QThreadPool, Qt, Signal, Slot
from PySide6.QtGui import QAction
from PySide6.QtWidgets import (
    QFrame, QHBoxLayout, QLineEdit, QMainWindow, QScrollArea,
    QSizePolicy, QVBoxLayout, QWidget,
)
from .crypto import button, eye_icon
from .documents import text
from .file_crypto import results_root
from .module_layout import status_tone
from crypto_core.administrator import AdministratorStore, AuthenticationError


class _Signals(QObject):
    done = Signal(object)


class _LoginJob(QRunnable):
    def __init__(self, store, operation, args, request_id):
        super().__init__()
        self.store, self.operation, self.args = store, operation, args
        self.request_id = request_id
        self.call = (store.authentication_attempt() if operation == 'authenticate'
                     and hasattr(store, 'authentication_attempt') else getattr(store, operation))
        self.signals = _Signals()

    @Slot()
    def run(self):
        try:
            payload = {'operation': self.operation, 'result': self.call(*self.args)}
        except AuthenticationError as error:
            payload = {'operation': self.operation, 'error': str(error)}
        except Exception:
            payload = {'operation': self.operation, 'error': 'Autentikasi tidak dapat diproses; akses tidak diberikan.'}
        self.args = None
        self.call = None
        payload['request_id'] = self.request_id
        self.signals.done.emit(payload)


class LoginWindow(QMainWindow):
    password_verified = Signal()

    def __init__(self, store=None):
        super().__init__()
        self.store = store if store is not None else AdministratorStore(results_root() / 'Autentikasi')
        self.busy = False
        self.request_id = 0
        self.mode = None
        self.started = False
        self.pool = QThreadPool(self)
        self.pool.setMaxThreadCount(1)
        self.setWindowTitle('Artefak Ijazah — Login Administrator')
        self.resize(1100, 700)
        self.setMinimumSize(600, 500)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        content = QWidget()
        content.setObjectName('workspace')
        outer = QVBoxLayout(content)
        outer.setContentsMargins(32, 32, 32, 32)
        outer.setSpacing(20)
        outer.addStretch()
        self.card = QFrame()
        self.card.setObjectName('panel')
        self.card.setMaximumWidth(460)
        self.card.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        form = QVBoxLayout(self.card)
        form.setContentsMargins(28, 28, 28, 28)
        form.setSpacing(14)
        brand = text('ARTEFAK IJAZAH', 'sectionTitle')
        brand.setAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        form.addWidget(brand)
        self.heading = text('Administrator', 'heroTitle', True)
        self.heading.setAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        form.addWidget(self.heading)
        self.hint = text('Memeriksa data autentikasi…', 'small', True)
        self.hint.setAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        form.addWidget(self.hint)
        password_label = text('Password Administrator', 'fieldLabel')
        password_label.setAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        form.addWidget(password_label)
        self.password, self.eye = self.password_field('Masukkan password Administrator')
        form.addWidget(self.password)
        self.confirm_label = text('Konfirmasi Password', 'fieldLabel')
        self.confirm_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.confirmation, self.confirm_eye = self.password_field('Masukkan kembali password Administrator')
        form.addWidget(self.confirm_label)
        form.addWidget(self.confirmation)
        self.confirm_label.hide()
        self.confirmation.hide()
        self.submit_button = button('Login', True)
        form.addWidget(self.submit_button)
        self.status = text('', 'small', True)
        self.status.setMinimumHeight(36)
        form.addWidget(self.status)
        center = QHBoxLayout()
        center.addStretch()
        center.addWidget(self.card, 1)
        center.addStretch()
        outer.addLayout(center)
        outer.addStretch()
        scroll.setWidget(content)
        self.setCentralWidget(scroll)
        self.submit_button.clicked.connect(self.submit)
        self.password.returnPressed.connect(self.submit)
        self.confirmation.returnPressed.connect(self.submit)
        self.password.textChanged.connect(self.update_controls)
        self.confirmation.textChanged.connect(self.update_controls)
        self.update_controls()

    def password_field(self, placeholder):
        field = QLineEdit()
        field.setObjectName('formInput')
        field.setMinimumHeight(42)
        field.setMaxLength(1024)
        field.setPlaceholderText(placeholder)
        field.setAccessibleName(placeholder)
        field.setEchoMode(QLineEdit.EchoMode.Password)
        field.setAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        action = QAction(eye_icon(), 'Tampilkan password', field)
        action.setCheckable(True)
        def toggle(visible):
            field.setEchoMode(QLineEdit.EchoMode.Normal if visible else QLineEdit.EchoMode.Password)
            action.setText('Sembunyikan password' if visible else 'Tampilkan password')
        action.toggled.connect(toggle)
        field.addAction(action, QLineEdit.ActionPosition.TrailingPosition)
        return field, action

    def showEvent(self, event):
        super().showEvent(event)
        if not self.started:
            self.started = True
            self.start('status')

    def update_controls(self):
        available = not self.busy and self.mode in ('setup', 'login')
        self.password.setEnabled(available)
        self.confirmation.setEnabled(available)
        self.eye.setEnabled(available)
        self.confirm_eye.setEnabled(available)
        filled = bool(self.password.text()) and (self.mode != 'setup' or bool(self.confirmation.text()))
        self.submit_button.setEnabled(available and filled)

    def configure_mode(self, mode):
        self.mode = mode
        setup = mode == 'setup'
        self.heading.setText('Buat Password Administrator' if setup else 'Login Administrator')
        self.hint.setText('Buat password minimal 12 karakter untuk satu akun Administrator.' if setup else 'Masukkan password untuk membuka aplikasi.')
        self.confirm_label.setVisible(setup)
        self.confirmation.setVisible(setup)
        self.submit_button.setText('Buat Password' if setup else 'Login')

    def submit(self):
        if not self.submit_button.isEnabled():
            return
        if self.mode == 'setup':
            self.start('enroll', self.password.text(), self.confirmation.text())
        elif self.mode == 'login':
            self.start('authenticate', self.password.text())

    def start(self, operation, *args):
        if self.busy:
            return
        self.busy = True
        self.update_controls()
        self.status.setText('Memeriksa data akun…' if operation == 'status' else 'Sedang memproses…')
        status_tone(self.status)
        self.request_id += 1
        self.job = _LoginJob(self.store, operation, args, self.request_id)
        self.job.signals.done.connect(self.completed)
        self.pool.start(self.job)

    @Slot(object)
    def completed(self, payload):
        if payload.get('request_id') != self.request_id:
            return
        operation = payload['operation']
        self.busy = False
        self.job = None
        if 'error' in payload:
            self.status.setText(payload['error'])
            status_tone(self.status, 'error')
            if operation == 'status':
                self.mode = 'error'
                self.hint.setText('Data akun tidak dapat digunakan. Akses aplikasi ditolak.')
            if operation == 'authenticate':
                self.password.clear()
        elif operation == 'status':
            self.configure_mode(payload['result'])
            self.status.clear()
        elif operation == 'enroll':
            self.configure_mode('login')
            self.password.clear()
            self.confirmation.clear()
            self.eye.setChecked(False)
            self.confirm_eye.setChecked(False)
            self.status.setText('Password tersimpan. Silakan masuk.')
            status_tone(self.status, 'success')
        elif operation == 'authenticate' and payload['result'] == 'password_verified':
            self.password.clear()
            self.confirmation.clear()
            self.mode = 'verified'
            self.status.clear()
            self.password_verified.emit()
        self.update_controls()

    def reset_session(self):
        # QRunnable crypto cannot safely be killed; invalidate its callback instead.
        self.request_id += 1
        self.pool.clear()
        self.job = None
        self.busy = False
        self.password.clear()
        self.confirmation.clear()
        self.eye.setChecked(False)
        self.confirm_eye.setChecked(False)
        self.status.clear()
        status_tone(self.status)
        if self.mode in ('login', 'verified'):
            self.configure_mode('login')
        else:
            # Unknown/error/setup state is checked again when shown; never bypass status.
            self.mode = None
            self.started = False
        self.update_controls()

    def closeEvent(self, event):
        if self.busy:
            event.ignore()
        else:
            self.password.clear()
            self.confirmation.clear()
            super().closeEvent(event)


class LoginController:
    """Single startup gate. Future required factors belong before open_dashboard.

    Only password is implemented now. Dongle must precede it and biometrics
    follow it when implemented; never expose a separate skip/startup entry.
    """
    def __init__(self, store=None, window_factory=None):
        self.login = LoginWindow(store)
        self.window = None
        self.window_factory = window_factory
        self.login.password_verified.connect(self.open_dashboard)

    def show(self):
        self.login.show()

    def open_dashboard(self):
        if self.login.mode != 'verified' or self.window is not None:
            return
        if self.window_factory is None:
            from .window import MainWindow
            self.window = MainWindow()
        else:
            self.window = self.window_factory()
        self.window.show()
        self.login.close()
