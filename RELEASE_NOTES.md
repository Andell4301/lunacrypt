# LunaCrypt 0.5.1

LunaCrypt supports higher Argon2id costs for custom vaults and lets you set
lower resource limits when opening a vault from an untrusted source.

## Password derivation settings

| Build | Maximum memory | Maximum passes | Maximum lanes |
| --- | ---: | ---: | ---: |
| 64-bit | 4 GiB | 128 | 32 |
| 32-bit | 1 GiB | 32 | 32 |

New vaults use 64 MiB, three passes, and four lanes by default. Opening and
importing accept stored settings up to the platform limits. Higher costs can
make unlocking slower and require more RAM on each device that opens the vault.

- Use `--max-kdf-memory` and `--max-kdf-passes` to lower either limit for a CLI
  command. `lunacrypt info` shows the authenticated Argon2id settings after
  opening the vault.
- Library callers can pass `KdfLimits` to `open_container_with_kdf_limits`,
  `open_container_file_with_kdf_limits`, and
  `import_container_from_reader_with_kdf_limits`. These limits are checked
  before deriving the password key.

## Other changes

- Updated the locked `serde_json` version to 1.0.157 to address
  [RUSTSEC-2026-0649](https://rustsec.org/advisories/RUSTSEC-2026-0649.html) and
  [RUSTSEC-2026-0650](https://rustsec.org/advisories/RUSTSEC-2026-0650.html).
- Updated `serde`, `serde_core`, and `serde_derive` to 1.0.230 to replace the
  yanked versions that blocked the v0.5.0 release build.
- Added the LunaCrypt logo to the README and included both logo assets in the
  repository.

## Compatibility and upgrading

- Building from source requires Rust 1.87 or newer. Downloaded executables run
  without Rust.
- The vault formats are unchanged. Existing vaults open with their stored
  settings. Vaults using settings above the old ceilings require a release
  newer than 0.4.0. Settings above the 32-bit ceilings require a 64-bit build.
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
