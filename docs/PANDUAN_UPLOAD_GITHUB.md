# Panduan unggah ke GitHub

Gunakan **folder sumber proyek hasil ekstraksi** sebagai repository, bukan mengunggah berkas `.zip` sebagai satu file.

## Metode yang disarankan: GitHub Desktop (Windows)

1. Ekstrak `Artefak_Ijazah_GitHub_Portofolio.zip` sehingga folder `artefak-ijazah-secure-document-system` tersedia di komputer.
2. Buka [GitHub Desktop](https://desktop.github.com/) dan login akun GitHub.
3. Di menu **File → Add Local Repository...**, pilih folder `artefak-ijazah-secure-document-system`. Bila diminta, pilih **Create a Repository** pada folder itu. Biarkan nama sesuai foldernya.
4. Di tab **Changes**, periksa daftar file: pastikan ada `README.md`, `crypto_core/`, `ui/`, `docs/`, dan **tidak ada** `Hasil/`, ijazah, token, kunci atau database.
5. Isi **Summary** commit: `Initial commit: Artefak Ijazah portfolio` lalu pilih **Commit to main** (atau nama branch default yang muncul).
6. Klik **Publish repository**. Pilih akun, nama `artefak-ijazah-secure-document-system`, dan hilangkan centang **Keep this code private** apabila setelah audit kamu memang ingin menjadikan portofolio publik. Publikasi ke Private terlebih dahulu lebih aman sampai isi repo diverifikasi.
7. Di GitHub.com buka repository dan periksa tampilan `README.md`, gambar dan semua file. Atur bagian **About** dengan deskripsi dan topik yang dicontohkan di bawah.

**Jika tidak ada tombol Create a Repository:** buka menu **File → New Repository...** di GitHub Desktop, pilih *Name* tersebut dan lokasi yang cocok, lalu salin seluruh isi folder sumber siap-publikasi ke folder repo yang baru. Kembali ke GitHub Desktop untuk commit dan publish.

## Alternatif: upload lewat browser

1. Di GitHub pilih **New repository**, beri nama, pilih visibilitas, dan **jangan** membuat README, `.gitignore`, atau license otomatis karena file tersebut sudah tersedia dalam paket.
2. Masuk ke repository kosong, pilih **uploading an existing file** atau **Add file → Upload files**. Unggah **isi folder** repository yang sudah diekstrak, termasuk folder dan dotfile `.gitignore`/`.gitattributes`, **bukan ZIP-nya**.
3. Lihat daftar file, periksa privasi, lalu **Commit changes**. Gunakan GitHub Desktop jika browser gagal mempertahankan struktur atau dotfile.

## Metadata yang disarankan

- **Repository:** `artefak-ijazah-secure-document-system`
- **Description:** `Windows desktop app for secure diploma document storage, multi-factor authentication, cryptography, steganography, and local blockchain verification.`
- **Topics:** `python`, `pyside6`, `cryptography`, `cybersecurity`, `webauthn`, `steganography`, `blockchain`, `desktop-app`, `document-security`, `academic-project`
- **Website:** kosongkan sampai ada tautan demo yang benar-benar tersedia.

## Setelah publikasi

- Pastikan README merender gambar dari `docs/screenshots/`.
- Pastikan tidak ada data operasional `Hasil/` atau file dokumen nyata yang ikut terunggah, termasuk riwayat commit.
- Periksa tab Actions setelah GitHub menjalankan workflow; CI hanya menguji sintaks dan modul kriptografi teks, tidak menguji GUI Windows.
- Gunakan **Pin** dari halaman profil GitHub untuk menampilkan repository ini sebagai proyek unggulan.
- Jangan klaim "production ready" atau "fully secure" sebelum pengujian pada Windows dan audit memadai.

Referensi resmi: [Membuat repository](https://docs.github.com/en/repositories/creating-and-managing-repositories/creating-a-new-repository) · [Publish dengan GitHub Desktop](https://docs.github.com/en/desktop/overview/creating-your-first-repository-using-github-desktop).
