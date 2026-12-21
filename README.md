# Artefak Ijazah — Secure Document System

**Aplikasi desktop Windows untuk penyimpanan dan verifikasi dokumen ijazah dengan pendekatan kriptografi, autentikasi berlapis, steganografi, dan pencatatan hash berbasis blockchain lokal.**

![Python](https://img.shields.io/badge/Python-3.13-3776AB?logo=python&logoColor=white) ![PySide6](https://img.shields.io/badge/GUI-PySide6-41CD52) ![Platform](https://img.shields.io/badge/Platform-Windows%2064--bit-0078D4) ![Type](https://img.shields.io/badge/Project-Academic%20Portfolio-3A5473)

> **Status:** implementasi proyek akademik. Fitur keamanan ini ditujukan untuk pembelajaran dan demonstrasi, **belum diaudit untuk penggunaan produksi**.

## Tampilan aplikasi

![Dashboard Artefak Ijazah](docs/screenshots/01-dashboard.png)

| Brankas dokumen | Super enkripsi teks |
| --- | --- |
| ![Brankas](docs/screenshots/02-brankas.png) | ![Super enkripsi](docs/screenshots/03-super-enkripsi.png) |

| Enkripsi file | Visualisasi blockchain lokal |
| --- | --- |
| ![Enkripsi file](docs/screenshots/04-enkripsi-file.png) | ![Blockchain (nama dokumen disamarkan)](docs/screenshots/06-blockchain-disamarkan.png) |

<details>
<summary>Lihat autentikasi Passkey</summary>

![Halaman WebAuthn lokal](docs/screenshots/05-passkey.png)

</details>

*Catatan: Data identitas dan dokumen tertentu pada tangkapan layar telah disamarkan demi privasi.*

## Fitur utama

| Modul | Implementasi |
| --- | --- |
| Autentikasi berlapis | Password Administrator (Argon2id), dongle flashdisk USB terdaftar, dan Passkey/WebAuthn melalui browser lokal |
| Brankas ijazah | Penyimpanan serta pembukaan kembali dokumen PDF dalam paket terenkripsi |
| Super enkripsi teks | Vigenère dilanjutkan AES-256-GCM, derivasi kunci dengan scrypt |
| Enkripsi file | Paket `.artefak` menggunakan ChaCha20-Poly1305; mode berbasis password (Argon2id) dan mode kunci terlindungi Windows DPAPI |
| Enkripsi database | Pesan terenkripsi di SQLite menggunakan AES-GCM serta perlindungan kunci DPAPI CurrentUser |
| Steganografi | Penyisipan pesan LSB pada gambar; hasil keluaran PNG dan verifikasi hash payload SHA-256 |
| Blockchain lokal | Pencatatan hash dokumen, verifikasi integritas rantai, percobaan manipulasi, dan pemulihan data sesuai alur aplikasi |

**Catatan:** blockchain di proyek ini merupakan **rantai blok lokal untuk pencatatan dan verifikasi**, bukan blockchain publik atau jaringan terdistribusi.

## Teknologi

**Python 3.13**, **PySide6/Qt**, `cryptography`, `pypdf`, **Pillow**, `python-fido2`, **SQLite**, **WebAuthn**, **Windows DPAPI**, dan HTTP lokal pada `localhost:8766` untuk alur Passkey.

Dependensi dan versi persis tersedia pada [`requirements.txt`](requirements.txt).

## Cara menjalankan (Windows)

**Kebutuhan:** Windows 64-bit, Python 3.13 x64, koneksi internet saat pemasangan awal, flashdisk USB pribadi, browser yang mendukung WebAuthn/Passkey, dan perangkat Passkey yang kompatibel.

1. Unduh repository (menu **Code → Download ZIP**) lalu ekstrak ke folder lokal yang dapat ditulis, atau clone menggunakan Git.
2. Jalankan `setup.cmd` untuk menyiapkan `.venv`, memasang dependensi, dan mengunduh font Poppins dari sumber resmi. Jika pengunduhan font gagal, salin `Poppins-Regular.ttf`, `Poppins-Medium.ttf`, `Poppins-SemiBold.ttf`, dan `Poppins-Bold.ttf` secara manual ke `assets/fonts/`, lalu jalankan kembali `setup.cmd`.
3. Jalankan `jalankan.cmd`.
4. Pada profil Windows baru, hubungkan USB yang ingin didaftarkan dan ikuti langkah pendaftaran dongle serta password Administrator.
5. Gunakan tombol verifikasi Passkey/iPhone untuk mendaftarkan lalu mengautentikasi kredensial dari browser dan perangkat yang kompatibel. Setelah ketiga faktor terpenuhi, dashboard dapat dibuka.

> **Penting:** pendaftaran ditautkan pada profil Windows dan USB yang terdaftar. Jangan menghapus penanda registrasi, berkas autentikasi, atau data aplikasi untuk "mengulang" login. Simpan backup pribadi yang sesuai.

### Menjalankan pemeriksaan kode

```powershell
python -m compileall -q crypto_core ui passkey_runtime main.py integration_auth.py window_activation.py
python -m unittest discover -s tests -v
```

Tes otomatis yang disertakan hanya memeriksa beberapa fungsi kriptografi teks.

## Struktur repository

```text
artefak-ijazah-secure-document-system/
├── main.py                 # Titik awal aplikasi Qt
├── integration_auth.py     # Alur autentikasi tiga faktor
├── crypto_core/            # Algoritma, penyimpanan, verifikasi
├── ui/                     # Antarmuka desktop
├── passkey_runtime/        # WebAuthn dan layanan HTTP lokal
├── assets/fonts/           # Lisensi/sumber; font diunduh saat setup
├── docs/                   # Arsitektur dan screenshot pilihan
├── scripts/                # Utilitas pengadaan font
├── tests/                  # Pengujian ringan modul teks
├── setup.cmd               # Persiapan environment Windows
├── jalankan.cmd            # Jalankan aplikasi
└── requirements.txt        # Dependensi Python
```

Lihat [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) untuk alur komponen dan batasan desain.

## Privasi dan keamanan data

- **Jangan commit** `Hasil/`, dokumen ijazah asli, transkrip, file terenkripsi pribadi, database, token USB, kredensial autentikasi, kunci DPAPI, atau log sensitif.
- Folder `Hasil/` dibuat saat runtime dan sengaja tidak disertakan dalam repository ini.
- Gunakan dokumen sintetis saat membuat demonstrasi baru.
- Lihat [`SECURITY.md`](SECURITY.md) untuk rincian kebijakan dan batasan keamanan proyek.

## Lisensi

Lisensi untuk kode aplikasi belum ditentukan. Kehadiran *source code* di GitHub **tidak otomatis memberikan izin penggunaan ulang atau distribusi**. Lisensi font pihak ketiga tersedia di `assets/fonts/OFL.txt`.
