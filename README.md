# ps4-unpkg

[![CI](https://github.com/Alexandersonis/ps4-unpkg/actions/workflows/ci.yml/badge.svg)](https://github.com/Alexandersonis/ps4-unpkg/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Alexandersonis/ps4-unpkg)](https://github.com/Alexandersonis/ps4-unpkg/releases/latest)
[![License](https://img.shields.io/github/license/Alexandersonis/ps4-unpkg)](LICENSE)

A small command line tool for Linux with one job: extracting PS4 `.pkg` files (games, patches
and DLC) into the directory layout the [shadPS4](https://github.com/shadps4-emu/shadPS4)
emulator expects.

It is a Rust rewrite of the [ShadPs4Plus](https://github.com/AzaharPlus/shadPS4Plus) PKG
extractor (C++), which was built on PKG code that used to be part of shadPS4. Like that code, it
handles fake-signed (fPKG) packages.

## Features

- A single self-contained binary, with no CryptoPP, zlib or AppImage to set up.
- Files are extracted in parallel, with a progress line on the terminal.
- `install` sorts games, patches and DLC into the right shadPS4 directories, in the right
  order. It skips content that is already installed, patches that are not newer, and patches
  or DLC whose game is missing. This replaces the old `install_pkg.sh` / `batch_install.sh`
  scripts.
- Directories can be passed instead of single files; they are searched recursively for PKGs.
- `--dry-run` shows what would happen without writing anything.
- Before extracting, the free disk space is checked, so a full disk is reported at once and
  not after gigabytes have been written.
- `verify` and `--verify` check a PKG against the SHA-256 digests it stores, which also finds
  damage that extraction cannot notice.
- Proper error messages and exit codes. File names from the PKG are checked, so a damaged or
  malicious PKG cannot write outside the output directory.

## Download

Static binaries for x86_64 and aarch64 Linux are attached to each
[release](https://github.com/Alexandersonis/ps4-unpkg/releases/latest). They run on any
distribution. What changed in each version is listed in [CHANGELOG.md](CHANGELOG.md).
To download, check and install one (set `version` to the latest release):

```sh
version=v0.1.0 arch=x86_64          # or arch=aarch64
name=ps4-unpkg-$version-$arch-unknown-linux-musl
url=https://github.com/Alexandersonis/ps4-unpkg/releases/download/$version/$name.tar.gz
curl -LO "$url" -LO "$url.sha256"
sha256sum -c "$name.tar.gz.sha256"
tar xzf "$name.tar.gz"
install -Dm755 "$name/ps4-unpkg" ~/.local/bin/ps4-unpkg
```

## Building

Requires Rust 1.88 or newer.

```sh
cargo build --release          # binary at target/release/ps4-unpkg
cargo install --path .         # or install it to ~/.cargo/bin
```

For a fully static binary that runs on any Linux distribution:

```sh
rustup target add x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl
```

## Usage

```sh
# Show title, title ID, content type and version (files or whole directories)
ps4-unpkg info game.pkg
ps4-unpkg info ~/Downloads/CUSA00004

# List the files inside a PKG
ps4-unpkg list game.pkg

# Check PKGs for damage (e.g. after a download), without extracting anything
ps4-unpkg verify ~/Downloads/CUSA00004

# Extract into the current directory (or -o DIR); existing files are overwritten
ps4-unpkg extract game.pkg update.pkg dlc.pkg
ps4-unpkg extract -o ~/ps4 *.pkg

# Install into the shadPS4 directories (see shadPS4: Settings > Paths)
ps4-unpkg install --games-dir ~/Games/PS4 --addons-dir ~/Games/PS4-addons ~/Downloads/CUSA00004
```

`install` also reads its directories from environment variables, so they only need to be set
once:

```sh
export PS4_UNPKG_GAMES_DIR=~/Games/PS4
export PS4_UNPKG_ADDONS_DIR=~/Games/PS4-addons
ps4-unpkg install -n ~/Downloads     # dry run: show the plan
ps4-unpkg install ~/Downloads
```

### Options

| Option | Commands | Effect |
|---|---|---|
| `-n`, `--dry-run` | extract, install | Print what would be installed or skipped, write nothing. |
| `-t`, `--title ID` | extract, install | Only process PKGs of this title ID; can be repeated. |
| `--games-dir DIR` | install | shadPS4 games directory (`PS4_UNPKG_GAMES_DIR`). |
| `--addons-dir DIR` | install | shadPS4 addons directory (`PS4_UNPKG_ADDONS_DIR`). |
| `--merge-patch` | install | Write patches into the game folder instead of `<TITLE_ID>-patch`. |
| `--overwrite` | install | Reinstall content that is already installed, and patches that are not newer. |
| `--no-base-check` | install | Install patches and DLC even if their game is not installed. |
| `--no-space-check` | extract, install | Extract even if the filesystem reports too little free space (e.g. on btrfs or ZFS with compression). |
| `--verify` | extract, install | Check each PKG's digests before extracting it; a damaged PKG is not extracted. Reads the PKG twice. |
| `-q`, `--quiet` | all | Print errors only. |
| `-j`, `--jobs N` | all | Limit the number of files extracted in parallel. |

### Output layout

| PKG type | Detected by                    | `extract -o DIR`           | `install`                                |
|----------|--------------------------------|----------------------------|------------------------------------------|
| Game     | `CATEGORY` `gd…` in `param.sfo` | `<DIR>/<TITLE_ID>`        | `<GAMES_DIR>/<TITLE_ID>`                 |
| Patch    | a `*PATCH*` content flag or `CATEGORY` `gp…` | `<DIR>/<TITLE_ID>-patch` | next to its game: `<TITLE_ID>-patch` |
| DLC      | `CATEGORY` `ac`                | `<DIR>/<TITLE_ID>/<LABEL>` | `<ADDONS_DIR>/<TITLE_ID>/<LABEL>`        |

PKGs with any other `CATEGORY`, or none, are refused.

`<LABEL>` is the entitlement label, the last part of the content ID. The files of the PKG entry
table (`param.sfo`, `license.dat`, …) are written to `sce_sys/`; the encrypted NP entries are
decrypted on the way.

### Verifying PKGs

fPKGs have fake signatures, but they store plain SHA-256 digests of their parts, and
`verify` / `--verify` check all of them:

| Digest | Covers |
|---|---|
| header | the PKG header |
| body | the entry table and all `sce_sys` entries |
| entries | each entry on its own, so a damaged file is named (`license.dat`, …) |
| PFS header | the first 64 KiB of the PFS image |
| PFS image | the whole PFS image with the game data |

Extraction on its own already fails on most damage to the game data, through the zlib
checksum of each compressed block. Blocks that are stored uncompressed and the `sce_sys`
entries have no such checksum: damage there is only found by `verify`. Digests a PKG does not
store are reported and skipped; DLC PKGs, for example, store no PFS image digest. `--verify`
checks before extracting, so nothing is written for a damaged PKG, but it reads the PFS image
twice.

### How `install` decides

1. All PKGs are opened first and sorted: games, then patches (newest first per title), then DLC.
   So a game, its update and its DLC can be installed with a single command, in any file order.
2. **Game:** an installed game is a `<TITLE_ID>` folder with `sce_sys/param.sfo` and
   `eboot.bin`, directly in the games directory or up to three levels below it. If one exists,
   the game is skipped (`--overwrite` reinstalls it in place).
3. **Patch:** it needs its game, either installed or part of the same run (`--no-base-check`
   turns this off). It is installed next to the game, or into it with `--merge-patch`. If
   several patches of a title are given, only the newest is used. A patch is skipped if the
   installed version (`APP_VER` of the game or of an existing patch folder) is the same or
   newer.
4. **DLC:** it needs its game as well, which filters out DLC of other regions or other games
   in a mixed folder. DLC that is already installed is skipped.

New folders are extracted into `<folder>.partial` first and renamed at the end, so an
interrupted run never leaves a half extracted folder that would count as installed.

### Exit codes

`0` means every PKG was processed successfully; skipped PKGs count as success. `1` means at
least one PKG failed; the tool carries on with the remaining ones and prints an `error:` line
for each failure. `2` means the
command line is invalid.

## How it works

1. **PKG header and entry table**: the entry table lists the `sce_sys` files and the key entries.
2. **Keys**: RSA-2048 unwraps DK3 from `ENTRY_KEYS`. DK3 together with SHA-256 and AES-128-CBC
   unwraps the image key, and RSA unwraps EKPFS from that. HMAC-SHA256 over EKPFS and the PFS
   seed gives the XTS data and tweak keys.
3. **PFS image**: the outer image is XTS-AES-128 encrypted in 4 KiB sectors. It contains a
   PFSC container made of zlib-compressed 64 KiB blocks. Every compressed block must inflate to
   exactly 64 KiB and pass the Adler-32 checksum of its zlib stream; blocks stored uncompressed
   have no checksum.
4. **Inner file system**: the superblock, inode table and directory blocks are read and the tree
   is walked from `uroot`. Then each file is decrypted, decompressed and written.

Sources: `src/pkg.rs` (container and keys), `src/pfs.rs` (file system), `src/verify.rs` (digests), `src/crypto.rs`,
`src/psf.rs` (`param.sfo`), `src/main.rs` (CLI).

## Testing

```sh
cargo test
```

The tests use published AES-XTS and AES-CBC test vectors. They also build synthetic PKGs in
memory (`src/testgen.rs`), with real encryption, compressed and uncompressed blocks, nested
directories, empty files and NP entries, and check that extraction reproduces every byte.
Setting `PS4_UNPKG_SAMPLE_DIR=/some/dir` keeps the generated PKGs, so they can be fed to other
extractors for comparison.

**Status:** the synthetic game, patch and DLC PKGs extract byte for byte identically with this
tool and with the ShadPs4Plus extractor. The one exception is an NP entry whose size is not a
multiple of 16: ShadPs4Plus reads past its buffer there (see below), while this tool
produces the correct plaintext.

Tested with real PKGs:

| PKG | Size | Result |
|---|---|---|
| CUSA01127 (game) | 1.25 GiB | identical to ShadPs4Plus (27 files) |
| CUSA00004 v1.00 (game) | 22.2 GiB | identical to ShadPs4Plus except `sce_sys/npbind.dat` (1795 + 18 files) |
| CUSA00004 v1.07 (patch) | 3.7 GiB | identical to ShadPs4Plus except `sce_sys/npbind.dat` |
| CUSA00004 1.07, game and patch merged into one fPKG | 22.4 GiB | the same 1898 game files as v1.00 + patch, byte for byte; only package metadata differs |
| 16 DLC PKGs (CUSA00004, CUSA00223, CUSA00575, CUSA00897) | ~1 MiB each | open, plan and install correctly |

The extracted CUSA00004 1.07 files also match independent checksums: all 1860 files under
`art/` match the list in [iss_pc](https://github.com/HayatoG/iss_pc)
(`port/tools/verify/CUSA00004-107-art.json`), and the ELF inside `eboot.bin` matches the
SHA-256 of the 1.07 executable used there.

`verify` accepts all of these PKGs: every digest they store matches (the DLC PKGs store no
PFS image digest). Damaged copies are refused: truncated files, broken headers, keys and
`param.sfo` fail with an error. Of 16 single bit flips in the PFS image of the patch, 15
change a file: extraction alone catches 14 of them through the zlib checksums, and `verify`
catches all 16. `-j 1` extracts the same bytes as a parallel run.

`npbind.dat` is 532 bytes, not a multiple of 16. Its last 20 bytes are a SHA-1 of the rest of
the file. That checksum matches the output of this tool, while ShadPs4Plus gets the last
4 bytes wrong. Extraction speed on 16 cores: 48 s for the 22 GiB game, compared with 163 s
for ShadPs4Plus.

## Differences from ShadPs4Plus

- Linux and command line only.
- The default output directory is the current directory, like `tar` and `unzip`.
- The directory tree is walked from the PFS superroot and `uroot`. ShadPs4Plus scanned
  blocks one after the other and relied on the order of the metadata blocks.
- An NP entry whose size is not a multiple of 16 is decrypted using the padding bytes stored in
  the PKG, instead of reading past the end of a buffer.
- Fails with an error on damaged data (bad sizes, failed decompression, zlib checksums, unsafe
  names) instead of crashing or writing garbage.
- The content type comes from `CATEGORY` in `param.sfo`. A PKG whose `param.sfo` is damaged or
  has no game, patch or DLC category is refused, instead of being treated as a game.

## License

GPL-2.0-or-later, see [LICENSE](LICENSE). The format knowledge, the entry name table and the
keysets come from the shadPS4 project (Copyright 2024 shadPS4 Emulator Project).
