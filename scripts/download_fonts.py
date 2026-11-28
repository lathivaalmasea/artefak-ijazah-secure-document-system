"""Download the original Poppins font assets without placing font binaries in Git.

All downloads are verified against the hashes of files originally shipped with
this educational application. Never overwrite an already valid local copy.
"""
from pathlib import Path
import hashlib
import os
import sys
import tempfile
import urllib.error
import urllib.request

FONTS = {'Regular': '7e65201e9b79159e2300267cc885e16c8dcef2424cdfa09a29bfb0980a94a7ba', 'Medium': '90373e7d838d32468438fc3e152dca0bdb12edcab99ea639f158790b1ba1fd05', 'SemiBold': 'd3bf1bdaf0550e83da9ac0b1d1d9fe6db086835a83aa28578e609a394b9a0286', 'Bold': '983676516167748b74de6f4771fb384c664fd913acb8b471122ecacf5da5ea6c'}
ROOT = Path(__file__).resolve().parents[1] / "assets" / "fonts"
BASE_URL = "https://raw.githubusercontent.com/google/fonts/main/ofl/poppins/"


def verify(path: Path, expected: str) -> bool:
    return path.is_file() and hashlib.sha256(path.read_bytes()).hexdigest() == expected


def main() -> int:
    ROOT.mkdir(parents=True, exist_ok=True)
    for weight, digest in FONTS.items():
        filename = f"Poppins-{weight}.ttf"
        destination = ROOT / filename
        if verify(destination, digest):
            print(f"[OK] {filename} tersedia dan valid")
            continue
        if destination.exists():
            print(f"[ERROR] {filename} sudah ada tetapi SHA-256 tidak cocok. Tidak ditimpa.", file=sys.stderr)
            return 1
        temporary = None
        try:
            req = urllib.request.Request(BASE_URL + filename, headers={"User-Agent": "ArtefakIjazah-FontSetup/1"})
            with urllib.request.urlopen(req, timeout=25) as response:
                content = response.read(1024 * 1024)
            if hashlib.sha256(content).hexdigest() != digest:
                print(f"[ERROR] Hash {filename} dari sumber tidak cocok; gunakan font asli dari paket proyek.", file=sys.stderr)
                return 1
            with tempfile.NamedTemporaryFile(dir=ROOT, prefix=".font-", suffix=".tmp", delete=False) as handle:
                temporary = Path(handle.name)
                handle.write(content)
            os.replace(temporary, destination)
            print(f"[OK] {filename} berhasil diperoleh dan diverifikasi")
        except (OSError, urllib.error.URLError) as error:
            print(f"[ERROR] Tidak dapat mengambil {filename}: {error}", file=sys.stderr)
            return 1
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
