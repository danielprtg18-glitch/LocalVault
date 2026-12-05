# LocalVault v0.1.0 — verification / pengujian

Pengujian tanggal 5 Desember 2026 memakai data sintetis. Sistem uji adalah Windows x64 (build 26300), dengan Rust 1.100.1 dan toolchain MSVC.

| Pemeriksaan | Hasil aktual |
| --- | --- |
| Format, lint, build | `cargo fmt --all -- --check`, Clippy dengan `-D warnings`, dan build release lulus. Build dan tes Rust dijalankan dengan `--locked --offline`. |
| Tes Rust release | 5 lulus. Cakupan mencakup file kosong, nama UTF-8, lebih dari satu chunk, indeks di luar jangkauan, password salah, perubahan bit, pemotongan dan penghapusan tag akhir, data tambahan, panjang frame berlebihan, pertukaran urutan chunk, penolakan traversal dan nama perangkat Windows, serta dua penulis yang memperebutkan satu tujuan. |
| CLI Windows | Create, list, verify, extract, backup, restore, password salah, konfirmasi berbeda, output yang sudah ada, tag akhir rusak, penolakan junction, dan password tanpa echo diuji melalui pseudoterminal. |
| File besar dan pemulihan | File sintetis 128 MiB dipulihkan setelah vault awal dihapus dan backup direstorasi. SHA-256 sumber dan hasil identik. Hash vault, backup, dan vault hasil restore juga identik. |
| Penghentian paksa | Proses create dan extract dihentikan setelah file sementara mencapai 1 MiB. Tujuan belum terbit. Percobaan ulang selesai dan datanya diverifikasi. Ekstraksi dapat meninggalkan file sementara plaintext. |
| Target Linux dan macOS | `cargo check --locked --offline --all-targets` lulus untuk `x86_64-unknown-linux-gnu` dan `aarch64-apple-darwin`. Linker dan runtime native belum diuji. Workflow GitHub Actions menyediakan pengujian native untuk kedua platform. |
| Audit dependensi | `cargo-audit 0.23.0` selesai dengan kode 0. Dari 41 entri lockfile dan 1.617 advisori RustSec, hasil JSON mencatat 0 kerentanan dan 0 peringatan. Pemeriksaan terpisah pada indeks crates.io yang di-cache mencatat 0 versi yanked dari 40 paket registry. |

SHA-256 fixture 128 MiB `83339797914e5f340af8b03e3c303e70b196ea46441cb6467eed40c832e1a620`.

Audit menggunakan [snapshot database RustSec tanggal 5 Desember 2026](https://github.com/RustSec/advisory-db/commit/7720381ba9643c278c87f0a39c94c5e129d1522d).

## Reproduce / Ulangi

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo build --locked --release
cargo test --locked --release
cargo audit --deny warnings
```

Windows terminal acceptance test with Python 3.11+.

```powershell
python -m pip install pywinpty==3.1.2
python -X utf8 tests/windows_e2e.py target/release/localvault.exe
```

## Security review / Tinjauan keamanan

Tinjauan kode memeriksa batas alokasi parser, autentikasi frame akhir sebelum publikasi, nama arsip yang tidak digunakan sebagai path, validasi junction dan traversal, serta publikasi tanpa menimpa tujuan. Risiko yang tersisa dijelaskan di [SECURITY.md](SECURITY.md). Uji penghentian proses tidak mencakup mati listrik atau kegagalan media. Audit kriptografi independen dan fuzzing jangka panjang belum dilakukan.

Source review covered bounded parser allocations, final-frame authentication before publishing, explicit extraction destinations, path rejection, and no-clobber output. Windows release tests and terminal exercises used synthetic fixtures. Linux and macOS passed compile-only checks. Forced process termination was exercised. Power loss, native Linux/macOS execution, long-running fuzzing, and an independent cryptographic review remain untested.

The local audit found zero known vulnerabilities and zero warnings in the pinned lockfile against the recorded RustSec snapshot. A separate check of the cached crates.io index found zero yanked versions.
