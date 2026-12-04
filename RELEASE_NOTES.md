# LunaCrypt 0.1.4

This patch release improves vault key handling, file locking, directory imports,
and preview reads.

## Security fixes

- Encrypt and decrypt vault header payloads in locked memory for both ciphers.
  On Linux that memory is also excluded from ordinary core dumps.
- Coordinate vault file locks across sessions in the same process, including
  when an application supplies duplicate file handles.
- Stream local directory entries so traversal memory scales with depth.
- Wipe the entire caller buffer when an exact preview read fails, including
  when it reaches the end of the file early.

## Compatibility and upgrading

- Building from source requires Rust 1.87 or newer. Downloaded executables run
  without Rust.
- Existing vaults open directly in 0.1.4. Header processing uses one additional
  locked memory page while it runs.
- Directory imports visit entries in filesystem order. Applications using
  external file handles should open a fresh handle in each process and leave
  locking to LunaCrypt.
- CLI users should replace their executable with the 0.1.4 download. Source
  builds should use `--locked` to select this release's dependency versions.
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
