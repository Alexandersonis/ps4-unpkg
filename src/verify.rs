// SPDX-License-Identifier: GPL-2.0-or-later

//! Checks the SHA-256 digests a PKG stores about itself (`verify` and `--verify`).
//!
//! fPKGs carry fake signatures, but these digests are plain SHA-256 values that PKG tools fill
//! in. Together they cover every byte the extractor reads:
//!
//! | Digest     | Stored at              | Covers                                                 |
//! |------------|------------------------|--------------------------------------------------------|
//! | header     | header 0xFE0           | header bytes 0x000..0xFE0                              |
//! | body       | header 0x160           | the PKG body: entry table and `sce_sys` entries        |
//! | entries    | entry 0x0001 `digests` | each entry as stored (encrypted ones padded to 16)     |
//! | PFS header | header 0x460           | the first `pfs_signed_size` bytes of the PFS image     |
//! | PFS image  | header 0x440           | the whole PFS image, including blocks without checksum |
//!
//! A digest of all zeros is not stored and is skipped: DLC PKGs, for example, leave the PFS
//! image digest empty.

use std::io::IsTerminal;
use std::os::unix::fs::FileExt;
use std::time::{Duration, Instant};

use anyhow::{Result, bail, ensure};
use sha2::{Digest, Sha256};

use crate::extract::human_size;
use crate::pkg::Pkg;

const DIGESTS_ENTRY: u32 = 0x0001;
const DIGEST_SIZE: usize = 32;
const CHUNK_SIZE: u64 = 8 << 20;

/// What [`verify`] checked.
#[derive(Debug, Default)]
pub struct Report {
    /// Digests that matched.
    pub verified: Vec<String>,
    /// Digests the PKG does not store.
    pub not_stored: Vec<String>,
}

impl Report {
    pub fn summary(&self) -> String {
        let mut text = format!("verified {}", self.verified.join(", "));
        if !self.not_stored.is_empty() {
            text += &format!("; not stored: {}", self.not_stored.join(", "));
        }
        text
    }
}

#[derive(Default)]
struct Checker {
    report: Report,
    damaged: Vec<String>,
}

impl Checker {
    /// Compares a stored digest with `actual`, which is only computed if a digest is stored.
    fn check(
        &mut self,
        name: &str,
        stored: &[u8],
        actual: impl FnOnce() -> Result<[u8; DIGEST_SIZE]>,
    ) -> Result<()> {
        if is_unset(stored) {
            self.report.not_stored.push(name.to_owned());
        } else if actual()? == stored {
            self.report.verified.push(name.to_owned());
        } else {
            self.damaged.push(name.to_owned());
        }
        Ok(())
    }

    fn fail_if_damaged(&self) -> Result<()> {
        if !self.damaged.is_empty() {
            bail!(
                "PKG is damaged: SHA-256 does not match for {}",
                self.damaged.join(", ")
            );
        }
        Ok(())
    }
}

fn is_unset(digest: &[u8]) -> bool {
    digest.iter().all(|&b| b == 0)
}

/// Checks all digests stored in `pkg`. Fails if one of them does not match, or if the PKG
/// stores none at all. The PFS image is only read if everything else matched.
pub fn verify(pkg: &Pkg, quiet: bool) -> Result<Report> {
    let header = pkg.header();
    let be32 = |offset: usize| u32::from_be_bytes(header[offset..offset + 4].try_into().unwrap());
    let be64 = |offset: usize| u64::from_be_bytes(header[offset..offset + 8].try_into().unwrap());
    let mut checker = Checker::default();

    checker.check("header", &header[0xFE0..0x1000], || {
        Ok(crate::crypto::sha256(&header[..0xFE0]))
    })?;
    checker.check("body", &header[0x160..0x180], || {
        hash_range(pkg, be64(0x20), be64(0x28), None)
    })?;
    verify_entries(pkg, &mut checker)?;
    let (pfs_offset, pfs_size) = (pkg.pfs_image_offset(), pkg.pfs_image_size());
    checker.check("PFS header", &header[0x460..0x480], || {
        let signed_size = be32(0x438) as u64;
        ensure!(
            signed_size <= pfs_size,
            "the signed part of the PFS image is larger than the image"
        );
        hash_range(pkg, pfs_offset, signed_size, None)
    })?;
    // Do not read gigabytes when the PKG is already known to be damaged.
    checker.fail_if_damaged()?;

    let progress = !quiet && std::io::stderr().is_terminal();
    checker.check("PFS image", &header[0x440..0x460], || {
        hash_range(pkg, pfs_offset, pfs_size, progress.then_some("verify"))
    })?;
    checker.fail_if_damaged()?;
    if checker.report.verified.is_empty() {
        bail!("PKG stores no digests, so it cannot be verified");
    }
    Ok(checker.report)
}

/// Checks each entry against the `digests` entry, which holds one SHA-256 per entry of the
/// entry table, in table order. Its own slot cannot hold its own digest and is skipped.
fn verify_entries(pkg: &Pkg, checker: &mut Checker) -> Result<()> {
    let Some(digests_entry) = pkg.entry(DIGESTS_ENTRY) else {
        checker.report.not_stored.push("entries".to_owned());
        return Ok(());
    };
    let digests = pkg.read_entry(digests_entry)?;
    let mut verified = 0;
    for (index, entry) in pkg.entries.iter().enumerate() {
        if entry.id == DIGESTS_ENTRY {
            continue;
        }
        let Some(stored) = digests.get(index * DIGEST_SIZE..(index + 1) * DIGEST_SIZE) else {
            checker
                .damaged
                .push(format!("{} (no digest stored)", entry.file_name()));
            continue;
        };
        if is_unset(stored) {
            continue;
        }
        let stored_size = if entry.is_encrypted() {
            (entry.size as u64).next_multiple_of(16)
        } else {
            entry.size as u64
        };
        if hash_range(pkg, entry.offset as u64, stored_size, None)? == stored {
            verified += 1;
        } else {
            checker.damaged.push(entry.file_name());
        }
    }
    if verified > 0 {
        checker.report.verified.push(format!("{verified} entries"));
    }
    Ok(())
}

/// SHA-256 of `len` bytes of the PKG file at `offset`, read in large chunks. With a `label`,
/// prints a progress line.
fn hash_range(pkg: &Pkg, offset: u64, len: u64, label: Option<&str>) -> Result<[u8; DIGEST_SIZE]> {
    let file_size = pkg.file.metadata()?.len();
    ensure!(
        offset.checked_add(len).is_some_and(|end| end <= file_size),
        "digested range 0x{offset:X}+0x{len:X} lies outside the file"
    );
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; len.min(CHUNK_SIZE) as usize];
    let mut done = 0;
    let mut last_print = Instant::now();
    let print = |done: u64| {
        let percent = (done * 100).checked_div(len).unwrap_or(100);
        eprint!(
            "\r  {} {percent:>3}%  {} / {}   ",
            label.unwrap_or_default(),
            human_size(done),
            human_size(len)
        );
    };
    while done < len {
        let chunk = &mut buffer[..(len - done).min(CHUNK_SIZE) as usize];
        pkg.file.read_exact_at(chunk, offset + done)?;
        hasher.update(&*chunk);
        done += chunk.len() as u64;
        if label.is_some() && last_print.elapsed() >= Duration::from_millis(200) {
            print(done);
            last_print = Instant::now();
        }
    }
    if label.is_some() {
        print(done);
        eprintln!();
    }
    Ok(hasher.finalize().into())
}
