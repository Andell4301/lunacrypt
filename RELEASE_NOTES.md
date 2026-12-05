# LunaCrypt 0.3.0

This release adds file and folder moves and guarded publication of staged
files inside a vault.

## Editing vault contents

- Use `lunacrypt move archive.luna drafts saved` or `Volume::move_entry` to
  rename or move an entry to a free path. Moving a folder moves its contents
  in the same catalog update.
- Library callers can use `Volume::file_revision` and `Volume::publish_file`
  to authenticate a staged file and move it to a free path or replace a file
  at a specific revision. This prevents stale edits from overwriting newer
  contents.

## Compatibility and upgrading

- Building from source requires Rust 1.87 or newer. Downloaded executables run
  without Rust.
- Existing vaults need no migration. Editing preserves both vault formats.
  Single-cipher vaults use format 1. Cascade vaults use format 2 and require
  LunaCrypt 0.2.0 or later.
- Code that exhaustively matches `VaultError` must handle
  `VaultError::EntryChanged`, which signals a failed publication guard.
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
