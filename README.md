# LocalVault v0.1.0

[English](README.en.md) · [Format dan model ancaman](SECURITY.md) · [Hasil pengujian](TESTING.md)

LocalVault adalah CLI Rust berlisensi MIT untuk membuat snapshot terenkripsi dari beberapa file lokal. Program berjalan offline setelah dibangun. Build pertama memerlukan dependensi Rust yang tersedia di cache Cargo atau akses ke crates.io.

## Mulai

Gunakan toolchain Rust stable dengan linker untuk platform Anda. Di Windows, toolchain MSVC membutuhkan Visual Studio Build Tools dengan komponen C++ dan Windows SDK.

```sh
cargo install --path . --locked
localvault create arsip.lv dokumen.txt gambar.png
localvault list arsip.lv
localvault verify arsip.lv
localvault extract arsip.lv 2 gambar-pulih.png
localvault backup arsip.lv cadangan.lv
localvault restore cadangan.lv arsip-pulih.lv
```

Saat membuat vault, masukkan dan ulangi password minimal 12 karakter di terminal. Gunakan password yang panjang dan unik. Input password disembunyikan. Simpan password dengan aman karena kehilangan password membuat snapshot tidak dapat dipulihkan lewat LocalVault.

`list` memberikan indeks mulai dari 1, ukuran dalam byte, dan nama file. Gunakan indeks dan pilih sendiri nama tujuan saat ekstraksi. Indeks juga membedakan dua file yang bernama sama. Vault menyimpan isi dan basename UTF-8 dari file reguler. Direktori, symlink, junction Windows, dan komponen `..` ditolak. Struktur direktori, izin, dan timestamp sumber tidak disimpan. Untuk mengubah isi, buat snapshot baru.

Perintah yang menulis file memerlukan direktori tujuan yang sudah ada dan nama file tujuan yang masih kosong. File sumber tetap berada di disk. `backup` dan `restore` memverifikasi salinan terenkripsi sebelum menerbitkannya. Simpan backup di media atau lokasi yang berbeda dengan vault utama bila ingin melindungi data dari kerusakan media.

Jika proses dihentikan paksa, tujuan yang sudah terbit dapat diperiksa dengan `verify` untuk vault atau dibandingkan dengan hash sumber untuk hasil ekstraksi. Berkas sementara bernama `.localvault-stage-*` bisa tertinggal. Hapus hanya berkas yang diketahui berasal dari proses yang sudah berhenti. Berkas sementara ekstraksi bisa berisi plaintext. Gunakan direktori yang akses tulis dan bacanya Anda kontrol.

Desain menargetkan Windows, Linux, dan macOS. Lihat [hasil pengujian](TESTING.md) untuk platform dan skenario yang benar-benar dijalankan.

Di macOS, gunakan path fisik seperti `/private/tmp` untuk file di direktori sementara yang biasanya diakses lewat symlink `/tmp`.
