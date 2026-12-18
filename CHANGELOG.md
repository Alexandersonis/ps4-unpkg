# Changelog

All notable changes to ps4-unpkg. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.2.0] - 2026-12-18

### Added

- `extract` and `install` check the free disk space before writing anything, and fail at once
  with what is needed and what is free. `--no-space-check` turns this off, for filesystems
  that compress.
- The release archives contain this changelog.

### Changed

- `install`: when several PKGs hold the same game, patch or DLC, the reason for skipping one
  names both the skipped file and the file that is used. Before, both printed the same
  description.

## [0.1.0] - 2026-12-18

First release.

### Added

- `info`, `list`, `extract` and `install` for PS4 games, patches and DLC, including
  fake-signed (fPKG) packages, in the directory layout shadPS4 expects.
- Parallel extraction with a progress line, `-j` to limit it.
- `install` puts games, patches and DLC into the shadPS4 folders in the right order, and skips
  content that is installed already, patches that are not newer, and patches or DLC whose game
  is missing. Interrupted installs leave only a `.partial` folder behind.
- Directories as input (searched recursively), `--title` filter and `--dry-run`.
- `verify` and `--verify` check a PKG against the SHA-256 digests it stores: header, body,
  each `sce_sys` entry and the whole PFS image.
- Damaged PKGs fail with an error instead of extracting garbage: every compressed block must
  inflate to exactly 64 KiB and pass its zlib checksum, `param.sfo` is parsed strictly, and a
  PKG without a game, patch or DLC `CATEGORY` is refused instead of being taken for a game.
- Static Linux binaries for x86_64 and aarch64 with each release.

[Unreleased]: https://github.com/Alexandersonis/ps4-unpkg/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/Alexandersonis/ps4-unpkg/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/Alexandersonis/ps4-unpkg/releases/tag/v0.1.0
