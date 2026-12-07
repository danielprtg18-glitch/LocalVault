# Security / Keamanan

## Threat model

LocalVault aims to protect file contents and encrypted filename metadata when someone obtains a closed vault. Its visible header and frame lengths expose vault size and structure. An observer can infer file sizes and filename lengths in many cases. The format permits replay of an older valid snapshot. Password guessing can be attempted offline. The application does not protect against malware, a compromised account or OS, password capture, and plaintext in backups, paging files, crash dumps, or disk remnants.

Keep source and destination directory trees under your control. The implementation checks each path component and rejects symlinks and Windows reparse points. Those checks and subsequent filesystem operations are separate calls, so a concurrent process with write permission to those directories may swap a path between them. Treat such directories as unsupported. Vault filenames are display-only during extraction. LocalVault publishes only to an explicitly supplied path and never uses archived filenames to resolve a destination. File content can change while it is being read. Keep inputs unchanged for a consistent snapshot.

Writes stage in the destination directory and sync the output before publishing it without overwriting an existing file. The no-overwrite guarantee assumes a local filesystem that supports the platform's publication mechanism. Unix also syncs the parent directory after publication. An error from that sync can mean the destination is already visible. Windows does not explicitly sync the parent directory. This implementation does not promise durability after power loss or support network filesystems. A forced exit can leave staging files, including plaintext from extraction. Use a private destination directory with restrictive permissions or ACLs.

## Model ancaman

LocalVault melindungi isi file dan metadata nama ketika vault tertutup disalin pihak lain. Header dan panjang frame terlihat, sehingga ukuran file dan panjang nama sering dapat diperkirakan. Vault lama yang autentik dapat diputar ulang dan password dapat ditebak secara offline. Perlindungan ini tidak mencakup malware, kompromi akun atau OS, pencurian password, maupun salinan plaintext di backup, paging, crash dump, atau sisa data pada disk.

Gunakan direktori di bawah kendali Anda. Pemeriksaan symlink dan reparse point serta pembukaan file adalah operasi terpisah. Proses lain yang bisa menulis ke direktori tersebut dapat mengganti komponen path di antara operasi itu. Nama dalam arsip hanya untuk tampilan. Ekstraksi menggunakan lokasi yang Anda tentukan. Jaga file sumber tetap konstan selama pembuatan snapshot.

Isi file sementara disinkronkan sebelum hasil diterbitkan tanpa penimpaan. Di Unix, direktori induk juga disinkronkan. Jika sinkronisasi direktori gagal, hasil mungkin sudah terlihat. Windows tidak menyinkronkan direktori induk secara eksplisit. Ketahanan terhadap mati listrik dan operasi di filesystem jaringan tidak dijamin. Penghentian paksa bisa meninggalkan berkas sementara, termasuk plaintext hasil ekstraksi. Gunakan direktori privat dengan izin atau ACL yang sesuai.

## Vault format version 1

- Header: 8 bytes `4c 56 4c 54 01 00 00 00`, 16-byte random Argon2 salt, and 19-byte random STREAM nonce.
- Argon2id v1.3 derives a 32-byte key using 65,536 KiB, 3 passes, and 4 lanes. RustCrypto XChaCha20-Poly1305 and STREAM BE32 provide frame authentication, ordering, and final-frame binding.
- Each frame has a big-endian 32-bit ciphertext length followed by the ciphertext with its 16-byte tag. Metadata plaintext is an unsigned 64-bit big-endian file size followed by the UTF-8 basename. Data frames contain up to 1 MiB, with sizes determined by the authenticated file size. Empty files have no data frame.
- The last frame authenticates an empty plaintext with the STREAM final flag. EOF must follow immediately. The parser bounds frame allocations and requires one or more file records.
- The source password and several plaintext buffers use zeroization. Application memory, terminal behavior, and operating system storage prevent a full erasure guarantee.

This version has had a source-level review and functional testing. Independent cryptographic review remains pending. See [test results](TESTING.md) for the dependency audit.

## Additional hardening and remaining limits

Unix now compares device/inode identities before and after opening inputs and before publishing staged files, and explicitly restricts staging file permissions to 0600. These checks reduce but do not eliminate TOCTOU races: path-based operations are still separate, and Windows does not have equivalent identity checks in this revision. Use only trusted directory trees. Windows staging inherits filesystem ACLs; use a private directory. Forced termination may still leave plaintext; deletion is not secure erasure.

The scheduled mutation campaign flips one bit at each byte offset of a small valid synthetic vault. This is bounded regression testing, not coverage-guided fuzzing. Normal stage abandonment and existing Windows forced-termination tests do not simulate physical power loss. Independent cryptographic review is still required before high-assurance use.

## Follow-up hardening

Windows input opens now request FILE_FLAG_OPEN_REPARSE_POINT and share-read only, rejecting reparse handles and preventing ordinary concurrent write/delete opens while the input handle is held. Ancestor races and destination publication races remain outside this guarantee. Do not use attacker-writable directories.

The coverage-guided fuzz target exercises the production decoder with a fixed synthetic key to avoid expensive password derivation on every input. It does not validate Argon2id or constitute an independent cryptographic audit. The scheduled workflow is time-bounded, not evidence of completed long-duration fuzzing until logs exist.
