# LunaCrypt 0.2.0

This release adds an optional cipher cascade for new vaults and includes
security fixes for existing vaults.

## Cipher cascade

- Use `lunacrypt create archive.luna --size 2GiB --cipher cascade`, or set
  `CreateOptions::cipher` to `CipherId::Cascade` in the library.
- Both headers, both catalog copies, and file contents use AES-256-GCM-SIV
  followed by XChaCha20-Poly1305. This uses more CPU time and adds 16 bytes
  per stored chunk compared with either single-cipher option.
- The cascade creates a format 2 vault. The public version identifies the suite.
  Note that the key schedule and file-format integration have not had independent review.

## Security fixes

- On macOS, LunaCrypt checks output permissions before writing a vault or
  extracting plaintext to a path. Use a destination that enforces
  file ownership and gives new files owner-only access.
- On Windows, files created, published, or cleaned up on a network share use
  the share named by the open directory handle. Directory imports also list
  entries on that share.
- Tree extraction checks for destination directory aliases, including Windows
  short names, before publishing any files.
- Header recovery stops if the supplied password decrypts a malformed older
  header and the vault's master key authenticates that copy. A stale header
  from an interrupted password change can still be repaired with the new password.
- Locking or unlocking a vault on a slow filesystem allows other vaults in
  the same process to open and close independently. Opening a vault requires
  the filesystem to supply a file identifier for coordinating those locks.

## Compatibility and upgrading

- Building from source requires Rust 1.87 or newer. Downloaded executables run
  without Rust.
- Existing vaults and new single-cipher vaults use format 1. The default is
  XChaCha20-Poly1305. A cascade vault requires LunaCrypt 0.2.0 or later.
  To migrate, create a new vault, transfer the contents, and verify it.
- Code that exhaustively matches `CipherId` must handle the new `Cascade`
  variant. Opening a vault still detects the suite automatically.
- A cryptographic failure while preparing the first catalog commit record
  returns the underlying error. The volume must still be reopened. A failed
  write of that record or a failure updating the second copy can return
  `CommitUncertain`.
- Library users should update LunaCrypt and their application's `Cargo.lock`.
  LunaCrypt's lockfile does not control dependency versions in consuming
  applications.

## Downloads

| Archive target | Build and test environment |
| --- | --- |
| `x86_64-unknown-linux-gnu` | Ubuntu 22.04; requires glibc 2.35 or newer. |
| `x86_64-pc-windows-msvc` | Windows Server 2022. |
| `x86_64-apple-darwin` | macOS 15, Intel. |
| `aarch64-apple-darwin` | macOS 15, Apple Silicon. |

Extract the archive and run `./lunacrypt --help`, or `.\lunacrypt.exe --help` in
PowerShell. These executables are unsigned. Each archive includes documentation,
the GPLv3 license, and dependency notices. The source archive contains the code
and build scripts for this version.

Each download has a matching `.sha256` file. On Linux, check it with
`sha256sum --check <archive>.sha256`; on macOS, use
`shasum -a 256 --check <archive>.sha256`. In PowerShell, use
`Get-FileHash <archive> -Algorithm SHA256` and compare it with the checksum file.

## Things to know

The vault's file-data and catalog capacities are fixed when it is created.
Headers and catalogs have recovery copies; file contents do not. `verify`
detects damaged file contents but cannot repair them.

Changing the password keeps the same master key. It does not revoke access to
older copies of the vault. If the master key is exposed, transfer the contents
into a new vault with a new key.

Key memory must be locked successfully or opening fails. Passwords, decrypted
file contents, and catalog buffers are wiped when released, but are not locked
against swapping. LunaCrypt has not had an independent security audit.

See `README.md` for usage and `SECURITY.md` for the protections and their limits.
