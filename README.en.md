# LocalVault v0.1.0

[Format and threat model](SECURITY.md) · [Test results](TESTING.md) · [Security review checklist](SECURITY-REVIEW.md)

LocalVault is an MIT-licensed Rust CLI for creating encrypted snapshots of local files. It runs offline once built. The first build needs dependencies in the Cargo cache or access to crates.io.

## Getting started

Use stable Rust and a linker for your platform. On Windows, the MSVC toolchain requires Visual Studio Build Tools with C++ support and a Windows SDK.

```sh
cargo install --path . --locked
localvault create snapshot.lv notes.txt picture.png
localvault list snapshot.lv
localvault verify snapshot.lv
localvault extract snapshot.lv 2 recovered.png
localvault backup snapshot.lv backup.lv
localvault restore backup.lv restored.lv
```

When creating a vault, enter and confirm a password with at least 12 characters. Use a long, unique password. The terminal hides password input. Keep the password safe. LocalVault has no password recovery mechanism.

`list` shows a one-based index, the size in bytes, and the filename. Extract by index to a path you choose. Indices also distinguish duplicate basenames. The vault stores regular-file contents and UTF-8 basenames. Directories, symlinks, Windows junctions, and `..` components are rejected. Directory hierarchy, permissions, and timestamps are omitted. Create a new snapshot to change its contents.

Write commands require an existing parent directory and an unused destination filename. The source files remain on disk. `backup` and `restore` verify an encrypted copy before publishing it. Keep a backup on separate media or in a separate location to protect against media failure.

After a forced exit, check a published vault with `verify` or compare an extracted file against the source hash. Temporary files named `.localvault-stage-*` may remain. Delete only files known to belong to a stopped process. Extraction staging files may contain plaintext. Use directories whose read and write access you control.

The design targets Windows, Linux, and macOS. See the [test results](TESTING.md) for the platforms and cases actually exercised.

On macOS, use a physical path such as `/private/tmp` for temporary files ordinarily accessed through the `/tmp` symlink.
