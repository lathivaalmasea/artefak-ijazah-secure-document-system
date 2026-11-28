"""Bundled Poppins faces; no system installation or network at runtime."""
from pathlib import Path
from PySide6.QtGui import QFontDatabase

FACES = ('Regular', 'Medium', 'SemiBold', 'Bold')
_loaded = False


def load_poppins():
    global _loaded
    if _loaded:
        return
    folder = Path(__file__).resolve().parents[1] / 'assets' / 'fonts'
    for face in FACES:
        font_id = QFontDatabase.addApplicationFont(str(folder / f'Poppins-{face}.ttf'))
        if font_id < 0 or 'Poppins' not in QFontDatabase.applicationFontFamilies(font_id):
            raise RuntimeError('Font Poppins lokal tidak lengkap; pulihkan folder assets/fonts beserta lisensinya.')
    _loaded = True
