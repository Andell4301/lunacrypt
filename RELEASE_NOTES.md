# LunaCrypt 0.4.0

Library callers can choose Argon2id settings when creating a vault or changing
its password.

## Password derivation settings

- `KdfParams::argon2id` validates memory in KiB, pass count, and lane count.
  It accepts 8–128 MiB, one to six passes, and one to eight lanes. Default
  creation uses 64 MiB, three passes, and four lanes.
- Use `Volume::create_container_with_kdf_and_options` to create a vault at a
  path, or `Volume::create_container_on_file_with_kdf_and_options` to create
  one on an application-supplied file handle.
- Use `Volume::change_password_with_kdf` to set a new password and Argon2id
  settings together. `Volume::change_password` preserves the vault's current
  settings. `Volume::kdf_params` reports the authenticated settings of an open
  vault.

Anyone with a copy of the vault can try password guesses offline. Argon2id
makes each guess cost memory and computation. Lower memory or pass counts make
guessing cheaper.

## Compatibility and upgrading

- Building from source requires Rust 1.87 or newer. Downloaded executables run
  without Rust.
- Existing vaults open directly with their stored settings. Newly created vaults
  use the same formats. Single-cipher vaults use format 1. Cascade vaults use
  format 2 and require LunaCrypt 0.2.0 or later.
- Library users can access the new APIs by updating LunaCrypt and their
  application's `Cargo.lock`.

## Downloads

| Archive target | Build and test environment |
| --- | --- |
| `x86_64-unknown-linux-gnu` | Ubuntu 22.04. Requires glibc 2.35 or newer. |
| `x86_64-pc-windows-msvc` | Windows Server 2022. |
| `x86_64-apple-darwin` | macOS 15, Intel. |
| `aarch64-apple-darwin` | macOS 15, Apple Silicon. |

Extract the archive and run `./lunacrypt --help`, or `.\lunacrypt.exe --help` in
PowerShell. These executables are unsigned. Each archive includes documentation,
the GPLv3 license, and dependency notices. The source archive includes the code,
build scripts, and vendored dependencies for this version.

Each download has a matching `.sha256` file. On Linux, check it with
`sha256sum --check <archive>.sha256`; on macOS, use
`shasum -a 256 --check <archive>.sha256`. In PowerShell, use
`Get-FileHash <archive> -Algorithm SHA256` and compare it with the checksum file.

## Things to know

The vault's file-data and catalog capacities are fixed when it is created.
Headers and catalogs have recovery copies. `verify` detects damaged file
contents. Keep backups to restore them.

Changing the password or Argon2id settings keeps the same master key. Older
vault copies still open with their previous password. If the master key is
exposed, transfer the contents into a new vault with a new key.

Opening a vault requires the OS to lock its key memory. The library wipes
passwords, decrypted file contents, and catalog buffers when released. Those
buffers use ordinary memory that the OS can swap. LunaCrypt has yet to undergo
an independent security audit.

See `README.md` for usage and `SECURITY.md` for the protections and their limits.
