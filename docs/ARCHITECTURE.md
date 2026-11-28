# Arsitektur Artefak Ijazah

Dokumen ini menjelaskan rancangan berdasarkan source code dalam repository, bukan klaim hasil audit keamanan.

## Gambaran komponen

```mermaid
flowchart TD
    U[Pengguna Windows] --> GUI[UI Desktop PySide6]
    GUI --> AUTH[IntegrationController]
    AUTH --> A[Password Administrator - Argon2id]
    AUTH --> B[Dongle USB lokal]
    AUTH --> C[Passkey WebAuthn]
    C --> HTTP[Server HTTP loopback localhost:8766]
    AUTH --> CORE[crypto_core]
    GUI --> CORE
    CORE --> VAULT[Brankas PDF terenkripsi]
    CORE --> FILE[Paket file .artefak]
    CORE --> DB[SQLite terenkripsi]
    CORE --> BLOCK[Rantai hash dokumen lokal]
    CORE --> STEG[Steganografi LSB]
    VAULT --> DATA[Hasil/ - data pribadi, bukan repository]
    FILE --> DATA
    DB --> DATA
    BLOCK --> DATA
    STEG --> DATA
```

## Pembagian modul

- `main.py`: membangun QApplication, memuat font/style, dan memulai controller.
- `integration_auth.py`: menggabungkan autentikasi Windows, USB dan WebAuthn sebelum mengizinkan akses dashboard.
- `crypto_core/`: operasi kriptografi dokumen/teks, pencatatan hash, pemulihan, pengelolaan SQLite, dan pengelolaan autentikasi lokal.
- `ui/`: tampilan dan interaksi modul pengguna, termasuk operasi yang memerlukan sesi terotorisasi.
- `passkey_runtime/`: server HTTP yang di-bind ke loopback lokal dan operasi challenge/response Passkey.
- `Hasil/`: ruang penyimpanan data hasil penggunaan dan autentikasi, **dikecualikan dari Git**.

## Batasan yang perlu dipahami

1. **Terikat pada Windows:** mekanisme Registry, enumerasi USB, dan DPAPI CurrentUser tidak dirancang untuk macOS/Linux.
2. **Passkey lokal:** RP ID `localhost`, origin `http://localhost:8766`, dan ketergantungan pada browser/perangkat yang kompatibel. Ini bukan server autentikasi publik.
3. **Kunci DPAPI:** data tertentu hanya dapat dipulihkan pada lingkungan akun Windows yang sesuai. Backup file saja belum tentu cukup.
4. **Blockchain:** struktur chain disimpan secara lokal dan digunakan sebagai demonstrasi integritas dokumen; bukan konsensus terdistribusi.
5. **Keamanan:** proteksi kriptografi tidak berarti sistem telah melalui penetration test, threat modeling formal, atau pengujian produksi.

## Pemeriksaan kualitas

Workflow GitHub Actions melakukan kompilasi sintaks seluruh berkas Python dan tes kecil pada enkripsi teks di Python 3.13. Pemeriksaan itu **tidak** menguji GUI atau interaksi USB/Passkey pada Windows.
