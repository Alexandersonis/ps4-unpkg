// SPDX-FileCopyrightText: Copyright 2024 shadPS4 Emulator Project
// SPDX-License-Identifier: GPL-2.0-or-later

//! PKG container: header, entry table, content keys and the `sce_sys` entries.

use std::fs::{self, File};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};

use crate::crypto::{self, Keyset};
use crate::entry_names::entry_name;
use crate::psf::Psf;

const PKG_MAGIC: u32 = 0x7F43_4E54; // "\x7FCNT"
const HEADER_SIZE: usize = 0x1000;
const ENTRY_SIZE: usize = 0x20;

const ENTRY_KEYS: u32 = 0x0010;
const IMAGE_KEY: u32 = 0x0020;
const PARAM_SFO: u32 = 0x1000;
/// license.dat, license.info, nptitle.dat and npbind.dat are stored encrypted.
const NP_ENTRIES: [u32; 4] = [0x0400, 0x0401, 0x0402, 0x0403];

/// Content flags as reported by shadPS4. Several of them share bits, so a single set bit can
/// make more than one name show up; the patch detection depends on exactly this behavior.
const CONTENT_FLAGS: [(u32, &str); 10] = [
    (0x0010_0000, "FIRST_PATCH"),
    (0x0020_0000, "PATCHGO"),
    (0x0040_0000, "REMASTER"),
    (0x0080_0000, "PS_CLOUD"),
    (0x0200_0000, "GD_AC"),
    (0x0400_0000, "NON_GAME"),
    (0x0800_0000, "UNKNOWN_0x8000000"),
    (0x4000_0000, "SUBSEQUENT_PATCH"),
    (0x4100_0000, "DELTA_PATCH"),
    (0x6000_0000, "CUMULATIVE_PATCH"),
];

/// What a PKG contains, which decides where it is installed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContentKind {
    Game,
    Patch,
    /// Additional content, identified by its entitlement label.
    Dlc {
        label: String,
    },
}

/// One row of the PKG entry table.
#[derive(Debug, Clone)]
pub struct Entry {
    pub id: u32,
    raw: [u8; ENTRY_SIZE],
    pub offset: u32,
    pub size: u32,
}

impl Entry {
    fn parse(raw: [u8; ENTRY_SIZE]) -> Self {
        let field = |i: usize| u32::from_be_bytes(raw[i * 4..i * 4 + 4].try_into().unwrap());
        Self {
            id: field(0),
            raw,
            offset: field(4),
            size: field(5),
        }
    }

    /// Whether the entry is stored encrypted (bit 31 of the first flags word). Encrypted
    /// entries are stored padded to the AES block size.
    pub fn is_encrypted(&self) -> bool {
        self.raw[8] & 0x80 != 0
    }

    /// The `sce_sys` relative output path; unknown entries are named after their decimal ID.
    pub fn file_name(&self) -> String {
        entry_name(self.id).map_or_else(|| self.id.to_string(), str::to_owned)
    }

    /// Per-entry AES IV and key: SHA-256 over the entry (with its padding zeroed) and DK3.
    fn iv_key(&self, dk3: &[u8; 32]) -> [u8; 32] {
        let mut input = [0u8; 64];
        input[..24].copy_from_slice(&self.raw[..24]);
        input[32..].copy_from_slice(dk3);
        crypto::sha256(&input)
    }
}

pub struct Pkg {
    pub path: PathBuf,
    pub file: File,
    header: Vec<u8>,
    pub entries: Vec<Entry>,
    pub sfo: Psf,
}

impl Pkg {
    pub fn open(path: &Path) -> Result<Self> {
        let file = File::open(path).with_context(|| format!("cannot open {}", path.display()))?;
        let file_size = file.metadata()?.len();
        ensure!(
            file_size >= HEADER_SIZE as u64,
            "file is too small to be a PKG"
        );

        let mut header = vec![0u8; HEADER_SIZE];
        file.read_exact_at(&mut header, 0)?;
        let mut pkg = Self {
            path: path.to_owned(),
            file,
            header,
            entries: Vec::new(),
            sfo: Psf::default(),
        };

        ensure!(
            pkg.be32(0x00) == PKG_MAGIC,
            "not a PS4 PKG file (bad magic)"
        );
        ensure!(
            pkg.pkg_size() <= file_size,
            "PKG is truncated: header says {} bytes, file has {file_size}",
            pkg.pkg_size()
        );
        ensure!(
            pkg.be64(0x30).saturating_add(pkg.be64(0x38)) <= pkg.pkg_size(),
            "PKG content size is bigger than the PKG"
        );

        let count = pkg.be32(0x10) as usize;
        ensure!(
            pkg.be32(0x18) as u64 + (count * ENTRY_SIZE) as u64 <= file_size,
            "PKG entry table lies outside the file"
        );
        let mut table = vec![0u8; count * ENTRY_SIZE];
        pkg.file
            .read_exact_at(&mut table, pkg.be32(0x18) as u64)
            .context("cannot read the PKG entry table")?;
        pkg.entries = table
            .as_chunks::<ENTRY_SIZE>()
            .0
            .iter()
            .map(|&raw| Entry::parse(raw))
            .collect();

        let sfo_entry = pkg.entry(PARAM_SFO).context("PKG has no param.sfo")?;
        let sfo = pkg.read_entry(sfo_entry)?;
        pkg.sfo = Psf::parse(&sfo).context("cannot parse param.sfo")?;
        pkg.category()?;
        Ok(pkg)
    }

    /// The first 4 KiB of the PKG.
    pub fn header(&self) -> &[u8] {
        &self.header
    }

    fn be32(&self, offset: usize) -> u32 {
        u32::from_be_bytes(self.header[offset..offset + 4].try_into().unwrap())
    }

    fn be64(&self, offset: usize) -> u64 {
        u64::from_be_bytes(self.header[offset..offset + 8].try_into().unwrap())
    }

    pub fn pkg_size(&self) -> u64 {
        self.be64(0x430)
    }

    pub fn pfs_image_offset(&self) -> u64 {
        self.be64(0x410)
    }

    pub fn pfs_image_size(&self) -> u64 {
        self.be64(0x418)
    }

    pub fn content_id(&self) -> String {
        String::from_utf8_lossy(&self.header[0x40..0x64])
            .trim_end_matches('\0')
            .to_owned()
    }

    /// The title ID is embedded in the content ID, e.g. `UP0000-CUSA12345_00-...`.
    pub fn title_id(&self) -> String {
        String::from_utf8_lossy(&self.header[0x47..0x50]).into_owned()
    }

    pub fn content_flags(&self) -> Vec<&'static str> {
        let flags = self.be32(0x78);
        CONTENT_FLAGS
            .iter()
            .filter(|(bits, _)| flags & bits != 0)
            .map(|&(_, name)| name)
            .collect()
    }

    /// The `CATEGORY` of `param.sfo`: `gd...` for applications, `gp...` for their patches and
    /// `ac` for DLC. Anything else, or none, is an error: guessing would put the content in the
    /// wrong place, for example DLC into a game folder. [`Pkg::open`] checks it.
    fn category(&self) -> Result<&str> {
        let category = self
            .sfo
            .get_str("CATEGORY")
            .context("param.sfo has no CATEGORY")?;
        ensure!(
            category == "ac" || category.starts_with("gd") || category.starts_with("gp"),
            "unsupported CATEGORY {category:?} in param.sfo (not a game, patch or DLC)"
        );
        Ok(category)
    }

    pub fn kind(&self) -> ContentKind {
        let category = self.category().unwrap_or_default();
        if category.starts_with("gp")
            || self
                .content_flags()
                .iter()
                .any(|name| name.contains("PATCH"))
        {
            return ContentKind::Patch;
        }
        if category == "ac" {
            // The entitlement label is the third part of the content ID.
            let content_id = self
                .sfo
                .get_str("CONTENT_ID")
                .map_or_else(|| self.content_id(), str::to_owned);
            let label = content_id.split('-').nth(2).unwrap_or_default().to_owned();
            return ContentKind::Dlc { label };
        }
        ContentKind::Game
    }

    /// Directory the content is extracted into, using the layout shadPS4 expects:
    /// `<base>/<TITLE_ID>`, `<base>/<TITLE_ID>-patch` or `<base>/<TITLE_ID>/<LABEL>`.
    pub fn destination(&self, base: &Path) -> Result<PathBuf> {
        let title_id = self.title_id();
        ensure!(
            is_safe_name(&title_id),
            "PKG has an invalid title ID {title_id:?}"
        );
        Ok(match self.kind() {
            ContentKind::Game => base.join(title_id),
            ContentKind::Patch => base.join(format!("{title_id}-patch")),
            ContentKind::Dlc { label } => {
                ensure!(
                    is_safe_name(&label),
                    "DLC has an invalid entitlement label {label:?}"
                );
                base.join(title_id).join(label)
            }
        })
    }

    pub fn entry(&self, id: u32) -> Option<&Entry> {
        self.entries.iter().find(|entry| entry.id == id)
    }

    pub fn read_entry(&self, entry: &Entry) -> Result<Vec<u8>> {
        ensure!(
            entry.offset as u64 + entry.size as u64 <= self.file.metadata()?.len(),
            "PKG entry 0x{:04X} lies outside the file",
            entry.id
        );
        let mut data = vec![0u8; entry.size as usize];
        self.file
            .read_exact_at(&mut data, entry.offset as u64)
            .with_context(|| format!("cannot read PKG entry 0x{:04X}", entry.id))?;
        Ok(data)
    }

    /// Unwraps DK3, which protects the NP entries and the image key.
    fn dk3(&self) -> Result<[u8; 32]> {
        let entry = self
            .entry(ENTRY_KEYS)
            .context("PKG has no ENTRY_KEYS entry")?;
        let data = self.read_entry(entry)?;
        // Layout: seed digest (32), 7 digests (7 * 32), 7 RSA wrapped keys (7 * 256).
        let key3 = data
            .get(1024..1280)
            .context("ENTRY_KEYS entry is truncated")?;
        crypto::rsa_decrypt_key(Keyset::PkgDerivedKey3, key3.try_into().unwrap())
    }

    /// Unwraps EKPFS, the key the PFS image keys are derived from.
    pub fn ekpfs(&self) -> Result<[u8; 32]> {
        let dk3 = self.dk3()?;
        let entry = self
            .entry(IMAGE_KEY)
            .context("PKG has no IMAGE_KEY entry")?;
        let mut image_key = self.read_entry(entry)?;
        ensure!(image_key.len() >= 256, "IMAGE_KEY entry is truncated");
        image_key.truncate(256);
        crypto::aes_cbc_decrypt(&entry.iv_key(&dk3), &mut image_key);
        crypto::rsa_decrypt_key(Keyset::Fake, image_key.as_slice().try_into().unwrap())
    }

    /// Decrypts an NP entry. AES-CBC works on whole blocks, so a size that is not a multiple of 16
    /// is completed with the bytes that follow the entry (entry data is 16 byte aligned).
    fn read_np_entry(&self, entry: &Entry, dk3: &[u8; 32]) -> Result<Vec<u8>> {
        let size = entry.size as usize;
        let available = self
            .file
            .metadata()?
            .len()
            .saturating_sub(entry.offset as u64);
        let mut data = vec![0u8; size.next_multiple_of(16)];
        let readable = data
            .len()
            .min(usize::try_from(available).unwrap_or(usize::MAX));
        ensure!(
            readable >= size,
            "PKG entry 0x{:04X} lies outside the file",
            entry.id
        );
        self.file
            .read_exact_at(&mut data[..readable], entry.offset as u64)?;
        crypto::aes_cbc_decrypt(&entry.iv_key(dk3), &mut data);
        data.truncate(size);
        Ok(data)
    }

    /// Writes every entry of the entry table to `<dest>/sce_sys`, decrypting the NP entries.
    pub fn extract_sce_sys(&self, dest: &Path) -> Result<()> {
        let dk3 = self.dk3()?;
        let sce_sys = dest.join("sce_sys");
        for entry in &self.entries {
            let path = sce_sys.join(entry.file_name());
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)
                    .with_context(|| format!("cannot create {}", parent.display()))?;
            }
            let data = if NP_ENTRIES.contains(&entry.id) {
                self.read_np_entry(entry, &dk3)?
            } else {
                self.read_entry(entry)?
            };
            fs::write(&path, data).with_context(|| format!("cannot write {}", path.display()))?;
        }
        Ok(())
    }
}

/// A single path component that cannot escape the directory it is joined to.
pub fn is_safe_name(name: &str) -> bool {
    !name.is_empty() && name != "." && name != ".." && !name.contains(['/', '\0'])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_names() {
        assert!(is_safe_name("CUSA12345"));
        assert!(is_safe_name("eboot.bin"));
        for bad in ["", ".", "..", "a/b", "/etc", "a\0b"] {
            assert!(!is_safe_name(bad), "{bad:?}");
        }
    }

    #[test]
    fn entry_names_fall_back_to_decimal_id() {
        let mut raw = [0u8; ENTRY_SIZE];
        raw[..4].copy_from_slice(&0x1000u32.to_be_bytes());
        assert_eq!(Entry::parse(raw).file_name(), "param.sfo");
        raw[..4].copy_from_slice(&0x0002u32.to_be_bytes());
        assert_eq!(Entry::parse(raw).file_name(), "2");
    }
}
