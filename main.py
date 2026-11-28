"""Entry point GUI Artefak Ijazah. Tidak mengakses data aplikasi lain."""
import sys

from PySide6.QtWidgets import QApplication
from PySide6.QtGui import QFont

from ui.theme import STYLESHEET
from ui.fonts import load_poppins


def create_app():
    app = QApplication.instance() or QApplication(sys.argv)
    app.setApplicationName("Artefak Ijazah — Dashboard")
    load_poppins()
    app.setFont(QFont("Poppins", 10))
    app.setStyle("Fusion")
    app.setStyleSheet(STYLESHEET)
    return app


if __name__ == "__main__":
    app = create_app()
    from integration_auth import IntegrationController
    from ui.vault_controller import create_vault_window
    controller = IntegrationController(window_factory=lambda: create_vault_window(controller))
    if controller.runtime is None:
        controller.stop()
        message = str(controller.startup_error) if controller.startup_error is not None else 'Server Passkey gagal dimulai; akses aplikasi ditolak.'
        print('Aplikasi tidak dibuka: ' + message, file=sys.stderr)
        sys.exit(1)
    controller.show()
    sys.exit(app.exec())
