// SPDX-FileCopyrightText: Copyright 2024 shadPS4 Emulator Project
// SPDX-License-Identifier: GPL-2.0-or-later

//! The PFS image inside a PKG.
//!
//! The outer PFS image is XTS encrypted. It embeds a PFSC container, a zlib compressed block
//! device of 64 KiB blocks, which holds the inner PFS file system with the actual game files.

use std::collections::HashSet;
use std::fs::File;
use std::io::{Read, Write};
use std::os::unix::fs::FileExt;
use std::path::PathBuf;

use anyhow::{Context, Result, bail, ensure};
use flate2::read::ZlibDecoder;

use crate::crypto::{self, PfsKeys, XTS_SECTOR_SIZE};
use crate::pkg::{Pkg, is_safe_name};

pub const BLOCK_SIZE: usize = 0x10000;
const PFSC_MAGIC: u32 = 0x4353_4650; // "PFSC"
const PFSC_SEARCH_START: u64 = 0x20000;
const SEED_OFFSET: u64 = 0x370;

const INODE_SIZE: usize = 0xA8;
const INODES_PER_BLOCK: usize = BLOCK_SIZE / INODE_SIZE;
const MODE_SIGNED: u16 = 0x1;
const MODE_64BIT: u16 = 0x2;

const DIRENT_FILE: i32 = 2;
const DIRENT_DIR: i32 = 3;
const DIRENT_SELF: i32 = 4;
const DIRENT_PARENT: i32 = 5;
const DIRENT_HEADER_SIZE: usize = 0x10;

#[derive(Debug, Clone, Copy)]
struct Inode {
    size: u64,
    /// Number of 64 KiB blocks.
    blocks: u32,
    /// First block; the blocks of an inode are stored contiguously.
    first_block: u32,
}

/// A file or directory of the inner file system, relative to its root.
#[derive(Debug, Clone)]
pub struct Node {
    pub path: PathBuf,
    pub is_dir: bool,
    pub size: u64,
    inode: Inode,
}

pub struct Pfs<'a> {
    file: &'a File,
    image_offset: u64,
    image_size: u64,
    keys: PfsKeys,
    pfsc_offset: u64,
    /// Offsets of the compressed blocks relative to the PFSC start, plus the end offset.
    block_map: Vec<u64>,
}

impl<'a> Pfs<'a> {
    pub fn open(pkg: &'a Pkg) -> Result<Self> {
        let image_offset = pkg.pfs_image_offset();
        let image_size = pkg.pfs_image_size();
        ensure!(
            image_offset
                .checked_add(image_size)
                .is_some_and(|end| end <= pkg.pkg_size()),
            "PFS image lies outside the PKG"
        );

        let mut seed = [0u8; 16];
        pkg.file
            .read_exact_at(&mut seed, image_offset + SEED_OFFSET)
            .context("cannot read the PFS seed")?;
        let keys = crypto::pfs_gen_crypto_key(&pkg.ekpfs()?, &seed);

        let mut pfs = Self {
            file: &pkg.file,
            image_offset,
            image_size,
            keys,
            pfsc_offset: 0,
            block_map: Vec::new(),
        };
        pfs.pfsc_offset = pfs.find_pfsc()?;

        let header = pfs.read_image(pfs.pfsc_offset, 0x30)?;
        let le64 =
            |offset: usize| u64::from_le_bytes(header[offset..offset + 8].try_into().unwrap());
        let (block_size, map_offset, data_length) = (le64(0x10), le64(0x18), le64(0x28));
        ensure!(
            block_size == BLOCK_SIZE as u64,
            "unsupported PFSC block size 0x{block_size:X}"
        );

        let count = usize::try_from(data_length / block_size)? + 1;
        let map = pfs.read_image(pfs.pfsc_offset.saturating_add(map_offset), count * 8)?;
        pfs.block_map = map
            .as_chunks::<8>()
            .0
            .iter()
            .map(|&b| u64::from_le_bytes(b))
            .collect();
        ensure!(pfs.block_map.is_sorted(), "PFSC block map is corrupt");
        Ok(pfs)
    }

    /// The PFSC container starts at a 64 KiB boundary somewhere after the outer PFS metadata.
    fn find_pfsc(&self) -> Result<u64> {
        let mut offset = PFSC_SEARCH_START;
        while offset + 4 <= self.image_size {
            let sector = self.read_image(offset, 4)?;
            if u32::from_le_bytes(sector[..4].try_into().unwrap()) == PFSC_MAGIC {
                return Ok(offset);
            }
            offset += BLOCK_SIZE as u64;
        }
        bail!("no PFSC container found in the PFS image (wrong keys or unsupported PKG)")
    }

    /// Reads and decrypts `len` bytes at `offset` of the outer PFS image.
    fn read_image(&self, offset: u64, len: usize) -> Result<Vec<u8>> {
        let sector_size = XTS_SECTOR_SIZE as u64;
        let start = offset / sector_size * sector_size;
        let end = offset
            .checked_add(len as u64)
            .map(|end| end.next_multiple_of(sector_size))
            .filter(|&end| end <= self.image_size)
            .context("read beyond the end of the PFS image")?;

        let mut buffer = vec![0u8; (end - start) as usize];
        self.file
            .read_exact_at(&mut buffer, self.image_offset + start)
            .context("cannot read the PFS image")?;
        self.keys.decrypt_sectors(&mut buffer, start / sector_size);
        let skip = (offset - start) as usize;
        buffer.drain(..skip);
        buffer.truncate(len);
        Ok(buffer)
    }

    pub fn block_count(&self) -> u64 {
        self.block_map.len() as u64 - 1
    }

    /// Reads one 64 KiB block of the inner file system.
    fn read_block(&self, index: u64, out: &mut [u8; BLOCK_SIZE]) -> Result<()> {
        ensure!(
            index < self.block_count(),
            "block {index} is outside the PFSC container"
        );
        let start = self.block_map[index as usize];
        let size = (self.block_map[index as usize + 1] - start) as usize;
        match size {
            0 => out.fill(0),
            BLOCK_SIZE => out.copy_from_slice(&self.read_image(self.pfsc_offset + start, size)?),
            1..BLOCK_SIZE => {
                let compressed = self.read_image(self.pfsc_offset + start, size)?;
                inflate_block(&compressed, out)
                    .with_context(|| format!("cannot decompress block {index}"))?;
            }
            _ => bail!("block {index} has an invalid compressed size 0x{size:X}"),
        }
        Ok(())
    }

    /// Lists all directories and files below the root (`uroot`) of the inner file system.
    /// Directories come before their contents.
    pub fn nodes(&self) -> Result<Vec<Node>> {
        let mut block = Box::new([0u8; BLOCK_SIZE]);
        self.read_block(0, &mut block)?;
        let le = |offset: usize, len: usize| {
            let mut bytes = [0u8; 8];
            bytes[..len].copy_from_slice(&block[offset..offset + len]);
            u64::from_le_bytes(bytes)
        };
        let mode = le(0x1C, 2) as u16;
        let block_size = le(0x20, 4);
        let inode_count = usize::try_from(le(0x30, 8))?;
        let superroot = usize::try_from(le(0x48, 8))?;
        ensure!(
            mode & (MODE_SIGNED | MODE_64BIT) == 0,
            "unsupported inner PFS mode 0x{mode:X}"
        );
        ensure!(
            block_size == BLOCK_SIZE as u64,
            "unsupported inner PFS block size 0x{block_size:X}"
        );

        let inodes = self.read_inodes(inode_count)?;
        let inode = |ino: i32| -> Result<Inode> {
            usize::try_from(ino)
                .ok()
                .and_then(|i| inodes.get(i))
                .copied()
                .with_context(|| format!("invalid inode {ino}"))
        };

        let superroot = *inodes.get(superroot).context("invalid superroot inode")?;
        let uroot = self
            .read_dir(superroot)?
            .into_iter()
            .find(|dirent| dirent.kind == DIRENT_DIR && dirent.name == "uroot")
            .context("inner PFS has no uroot directory")?;

        let mut nodes = Vec::new();
        let mut visited = HashSet::from([uroot.ino]);
        let mut pending = vec![(PathBuf::new(), inode(uroot.ino)?)];
        while let Some((dir_path, dir_inode)) = pending.pop() {
            for dirent in self.read_dir(dir_inode)? {
                if dirent.kind != DIRENT_FILE && dirent.kind != DIRENT_DIR {
                    continue;
                }
                ensure!(
                    is_safe_name(&dirent.name),
                    "PFS contains an unsafe file name {:?}",
                    dirent.name
                );
                let node_inode = inode(dirent.ino)?;
                let node = Node {
                    path: dir_path.join(&dirent.name),
                    is_dir: dirent.kind == DIRENT_DIR,
                    size: node_inode.size,
                    inode: node_inode,
                };
                if node.is_dir {
                    ensure!(
                        visited.insert(dirent.ino),
                        "PFS directory tree contains a cycle"
                    );
                    pending.push((node.path.clone(), node_inode));
                }
                nodes.push(node);
            }
        }
        Ok(nodes)
    }

    /// Inodes are packed into the blocks following the superblock, never crossing a block.
    fn read_inodes(&self, count: usize) -> Result<Vec<Inode>> {
        ensure!(
            count.div_ceil(INODES_PER_BLOCK) < self.block_count() as usize,
            "inner PFS inode count {count} is corrupt"
        );
        let mut inodes = Vec::with_capacity(count);
        let mut block = Box::new([0u8; BLOCK_SIZE]);
        for index in 0..count {
            let slot = index % INODES_PER_BLOCK;
            if slot == 0 {
                self.read_block(1 + (index / INODES_PER_BLOCK) as u64, &mut block)?;
            }
            let raw = &block[slot * INODE_SIZE..(slot + 1) * INODE_SIZE];
            let u32_at =
                |offset: usize| u32::from_le_bytes(raw[offset..offset + 4].try_into().unwrap());
            let size = i64::from_le_bytes(raw[0x08..0x10].try_into().unwrap());
            inodes.push(Inode {
                size: size.max(0) as u64,
                blocks: u32_at(0x60),
                first_block: u32_at(0x64),
            });
        }
        Ok(inodes)
    }

    fn read_dir(&self, inode: Inode) -> Result<Vec<Dirent>> {
        let mut dirents = Vec::new();
        let mut block = Box::new([0u8; BLOCK_SIZE]);
        for index in 0..inode.blocks as u64 {
            self.read_block(inode.first_block as u64 + index, &mut block)?;
            let mut offset = 0;
            while offset + DIRENT_HEADER_SIZE <= BLOCK_SIZE {
                let i32_at = |o: usize| {
                    i32::from_le_bytes(block[offset + o..offset + o + 4].try_into().unwrap())
                };
                let (ino, kind, name_len, entry_size) =
                    (i32_at(0), i32_at(4), i32_at(8), i32_at(12));
                if entry_size <= 0 {
                    break;
                }
                if kind == DIRENT_SELF || kind == DIRENT_PARENT {
                    offset += entry_size as usize;
                    continue;
                }
                if ino == 0 {
                    break;
                }
                let name_start = offset + DIRENT_HEADER_SIZE;
                let name = usize::try_from(name_len)
                    .ok()
                    .and_then(|len| block.get(name_start..name_start + len))
                    .context("PFS directory entry is corrupt")?;
                dirents.push(Dirent {
                    ino,
                    kind,
                    name: String::from_utf8_lossy(name).into_owned(),
                });
                offset += entry_size as usize;
            }
        }
        Ok(dirents)
    }

    /// Writes the contents of a file node, calling `progress` with the number of bytes written.
    pub fn extract_file(
        &self,
        node: &Node,
        out: &mut impl Write,
        mut progress: impl FnMut(u64),
    ) -> Result<()> {
        let inode = node.inode;
        ensure!(
            inode.blocks as u64 * BLOCK_SIZE as u64 >= inode.size,
            "{} is larger than its allocated blocks",
            node.path.display()
        );
        let mut block = Box::new([0u8; BLOCK_SIZE]);
        let mut remaining = inode.size;
        for index in 0..inode.blocks as u64 {
            if remaining == 0 {
                break;
            }
            self.read_block(inode.first_block as u64 + index, &mut block)?;
            let len = remaining.min(BLOCK_SIZE as u64);
            out.write_all(&block[..len as usize])?;
            remaining -= len;
            progress(len);
        }
        Ok(())
    }
}

struct Dirent {
    ino: i32,
    kind: i32,
    name: String,
}

/// Decompresses one PFSC block, which must be a complete zlib stream of exactly 64 KiB.
///
/// Damaged deflate data often still inflates without an error, but rarely to exactly 64 KiB.
/// So a stream that ends early or goes on is an error, and the stream is always read to its
/// end, which makes the decoder check its Adler-32 checksum. The PFSC container has no other
/// checksum.
fn inflate_block(compressed: &[u8], out: &mut [u8; BLOCK_SIZE]) -> Result<()> {
    let mut decoder = ZlibDecoder::new(compressed);
    let mut filled = 0;
    while filled < BLOCK_SIZE {
        match decoder.read(&mut out[filled..])? {
            0 => bail!("block ends after {filled} of {BLOCK_SIZE} bytes"),
            n => filled += n,
        }
    }
    ensure!(
        decoder.read(&mut [0u8; 1])? == 0,
        "block is larger than {BLOCK_SIZE} bytes"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testgen::zlib as compress;

    fn inflate(compressed: &[u8]) -> Result<Box<[u8; BLOCK_SIZE]>> {
        let mut out = Box::new([0xEEu8; BLOCK_SIZE]);
        inflate_block(compressed, &mut out).map(|()| out)
    }

    fn sample_block() -> Vec<u8> {
        (0..BLOCK_SIZE).map(|i| (i % 251) as u8).collect()
    }

    #[test]
    fn inflates_a_full_block() {
        let block = sample_block();
        assert_eq!(&inflate(&compress(&block)).unwrap()[..], &block[..]);
    }

    #[test]
    fn rejects_a_bad_checksum() {
        // Only the Adler-32 trailer is wrong; the deflate data itself is intact.
        let mut compressed = compress(&sample_block());
        *compressed.last_mut().unwrap() ^= 0x01;
        assert!(inflate(&compressed).is_err());
    }

    #[test]
    fn rejects_wrong_sizes() {
        let short = inflate(&compress(&[7u8; BLOCK_SIZE - 1])).unwrap_err();
        assert!(format!("{short:#}").contains("ends after"), "{short:#}");
        let long = inflate(&compress(&[7u8; BLOCK_SIZE + 1])).unwrap_err();
        assert!(format!("{long:#}").contains("larger than"), "{long:#}");
        let cut = compress(&sample_block());
        assert!(inflate(&cut[..cut.len() / 2]).is_err());
    }
}
