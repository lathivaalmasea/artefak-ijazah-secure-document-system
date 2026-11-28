# Security & privacy notes

Repository ini merupakan proyek edukasi tentang pengamanan dokumen, **bukan produk keamanan yang telah diaudit**. Jangan menggunakan ijazah asli, identitas, atau material rahasia ketika mendemonstrasikan proyek secara publik.

## Informasi yang tidak boleh diunggah

- Seluruh isi direktori `Hasil/` termasuk file terenkripsi, hasil dekripsi, database, cadangan, log dan rekam autentikasi.
- File ijazah, transkrip, foto identitas, kartu mahasiswa, PDF asli atau hasil ekstraksi screenshot berisi identitas.
- Kunci privat, kredensial Passkey, token USB, password, file DPAPI, data registrasi di Windows Registry, dan konfigurasi rahasia.

`.gitignore` diterapkan sebelum commit pertama, tetapi **tidak menghapus konten yang sudah terlanjur masuk sejarah Git**. Jika data sensitif pernah ter-push, segera batasi akses repository dan tindak lanjuti penghapusan dari riwayat serta rotasi kredensial sesuai jenis data.

## Pelaporan isu

Jika menemukan masalah keamanan, jangan membuka issue publik berisi password, dokumen nyata, atau langkah eksploitasi dengan data pribadi. Hubungi pemilik repository melalui saluran komunikasi privat yang tersedia di profil GitHub pemilik.

## Batasan

Aplikasi menggunakan kode OS-spesifik Windows, registrasi terkait akun Windows/USB, dan penyimpanan local-first. Tidak ada jaminan pemulihan lintas perangkat, kepatuhan peraturan, ataupun kesiapan institusional.
