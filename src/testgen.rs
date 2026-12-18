// SPDX-License-Identifier: GPL-2.0-or-later

//! Builds synthetic PKG files for tests.
//!
//! The layout mirrors what the ShadPs4Plus extractor expects, so the generated files can also be
//! fed to it for comparison.

use std::io::Write;

use flate2::Compression;
use flate2::write::ZlibEncoder;
use rand::{Rng, RngCore};
use rsa::Pkcs1v15Encrypt;

use crate::crypto::{self, Keyset};
use crate::pfs::BLOCK_SIZE;

pub enum Item {
    Dir(&'static str),
    File(&'static str, Vec<u8>),
}

pub struct Spec {
    pub content_id: &'static str,
    pub content_flags: u32,
    pub category: &'static str,
    pub app_ver: &'static str,
    pub items: Vec<Item>,
    /// Plaintext of the NP and other `sce_sys` entries, by entry ID.
    pub sce_sys: Vec<(u32, Vec<u8>)>,
}

pub fn random_bytes(len: usize) -> Vec<u8> {
    let mut data = vec![0u8; len];
    rand::thread_rng().fill_bytes(&mut data);
    data
}

pub fn param_sfo(category: &str, content_id: &str, app_ver: &str) -> Vec<u8> {
    let text = |s: &str| [s.as_bytes(), b"\0"].concat();
    crate::psf::tests::build(&[
        ("CATEGORY", 0x0204, &text(category)),
        ("CONTENT_ID", 0x0204, &text(content_id)),
        ("TITLE", 0x0204, &text("Synthetic Test")),
        ("APP_VER", 0x0204, &text(app_ver)),
    ])
}

struct GenInode {
    is_dir: bool,
    size: u64,
    blocks: u32,
    first_block: u32,
}

/// Builds the inner PFS image as a list of 64 KiB blocks.
fn inner_image(items: &[Item]) -> Vec<Vec<u8>> {
    // Inode numbers: 0 superroot, 1 flat_path_table, 2 uroot, then the items in order.
    let mut names = vec![String::new(), "flat_path_table".into(), String::new()];
    let mut parents = vec![0usize, 0, 0];
    let mut inodes = vec![
        GenInode {
            is_dir: true,
            size: BLOCK_SIZE as u64,
            blocks: 1,
            first_block: 0,
        },
        GenInode {
            is_dir: false,
            size: 0,
            blocks: 0,
            first_block: 0,
        },
        GenInode {
            is_dir: true,
            size: BLOCK_SIZE as u64,
            blocks: 1,
            first_block: 0,
        },
    ];
    let mut dir_inos = vec![2usize];
    for item in items {
        let path = match item {
            Item::Dir(path) | Item::File(path, _) => *path,
        };
        let (parent_path, name) = path.rsplit_once('/').unwrap_or(("", path));
        let parent = if parent_path.is_empty() {
            2
        } else {
            3 + items
                .iter()
                .position(|i| matches!(i, Item::Dir(p) if *p == parent_path))
                .unwrap()
        };
        names.push(name.to_owned());
        parents.push(parent);
        let ino = inodes.len();
        match item {
            Item::Dir(_) => {
                dir_inos.push(ino);
                inodes.push(GenInode {
                    is_dir: true,
                    size: BLOCK_SIZE as u64,
                    blocks: 1,
                    first_block: 0,
                });
            }
            Item::File(_, data) => inodes.push(GenInode {
                is_dir: false,
                size: data.len() as u64,
                blocks: data.len().div_ceil(BLOCK_SIZE) as u32,
                first_block: 0,
            }),
        }
    }

    // Blocks: superblock, inode blocks, superroot, directories (parents first), file data.
    let inode_blocks = inodes.len().div_ceil(BLOCK_SIZE / 0xA8);
    let mut next_block = 1 + inode_blocks as u32;
    inodes[0].first_block = next_block;
    next_block += 1;
    for &ino in &dir_inos {
        inodes[ino].first_block = next_block;
        next_block += 1;
    }
    for inode in inodes
        .iter_mut()
        .filter(|inode| !inode.is_dir && inode.blocks > 0)
    {
        inode.first_block = next_block;
        next_block += inode.blocks;
    }
    let mut blocks = vec![vec![0u8; BLOCK_SIZE]; next_block as usize];

    let superblock = &mut blocks[0];
    superblock[0x00..0x08].copy_from_slice(&1u64.to_le_bytes());
    superblock[0x08..0x10].copy_from_slice(&20130315u64.to_le_bytes());
    superblock[0x1C..0x1E].copy_from_slice(&0x8u16.to_le_bytes());
    superblock[0x20..0x24].copy_from_slice(&(BLOCK_SIZE as u32).to_le_bytes());
    superblock[0x28..0x30].copy_from_slice(&(next_block as u64).to_le_bytes());
    superblock[0x30..0x38].copy_from_slice(&(inodes.len() as u64).to_le_bytes());
    superblock[0x40..0x48].copy_from_slice(&(inode_blocks as u64).to_le_bytes());

    for (ino, inode) in inodes.iter().enumerate() {
        let block = &mut blocks[1 + ino / (BLOCK_SIZE / 0xA8)];
        let raw = &mut block[(ino % (BLOCK_SIZE / 0xA8)) * 0xA8..][..0xA8];
        let mode: u16 = if inode.is_dir {
            0x4000 | 0o555
        } else {
            0x8000 | 0o555
        };
        raw[0x00..0x02].copy_from_slice(&mode.to_le_bytes());
        raw[0x02..0x04].copy_from_slice(&1u16.to_le_bytes());
        raw[0x08..0x10].copy_from_slice(&inode.size.to_le_bytes());
        raw[0x10..0x18].copy_from_slice(&inode.size.to_le_bytes());
        raw[0x60..0x64].copy_from_slice(&inode.blocks.to_le_bytes());
        for i in 0..inode.blocks.min(12) {
            let offset = 0x64 + i as usize * 4;
            raw[offset..offset + 4].copy_from_slice(&(inode.first_block + i).to_le_bytes());
        }
    }

    let write_dirents = |block: &mut [u8], dirents: &[(usize, i32, &str)]| {
        let mut offset = 0;
        for &(ino, kind, name) in dirents {
            let entry_size = (0x10 + name.len() + 1).next_multiple_of(8);
            block[offset..offset + 4].copy_from_slice(&(ino as i32).to_le_bytes());
            block[offset + 4..offset + 8].copy_from_slice(&kind.to_le_bytes());
            block[offset + 8..offset + 12].copy_from_slice(&(name.len() as i32).to_le_bytes());
            block[offset + 12..offset + 16].copy_from_slice(&(entry_size as i32).to_le_bytes());
            block[offset + 16..offset + 16 + name.len()].copy_from_slice(name.as_bytes());
            offset += entry_size;
        }
    };
    let superroot_block = inodes[0].first_block as usize;
    write_dirents(
        &mut blocks[superroot_block],
        &[(1, 2, "flat_path_table"), (2, 3, "uroot")],
    );
    for &dir in &dir_inos {
        // The parent of uroot is uroot itself; the ShadPs4Plus extractor stops at a parent
        // inode of 0.
        let parent = if dir == 2 { 2 } else { parents[dir] };
        let mut dirents = vec![(dir, 4, "."), (parent, 5, "..")];
        for child in (3..inodes.len()).filter(|&child| parents[child] == dir) {
            dirents.push((
                child,
                if inodes[child].is_dir { 3 } else { 2 },
                names[child].as_str(),
            ));
        }
        let block = inodes[dir].first_block as usize;
        write_dirents(&mut blocks[block], &dirents);
    }

    for (index, item) in items.iter().enumerate() {
        if let Item::File(_, data) = item {
            let first = inodes[3 + index].first_block as usize;
            for (i, chunk) in data.chunks(BLOCK_SIZE).enumerate() {
                blocks[first + i][..chunk.len()].copy_from_slice(chunk);
            }
        }
    }
    blocks
}

pub fn zlib(data: &[u8]) -> Vec<u8> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}

/// Wraps inner PFS blocks into a PFSC container, compressing blocks where that helps.
/// `tamper` is called with each block and the bytes stored for it, and may change them.
fn pfsc(blocks: &[Vec<u8>], tamper: &mut dyn FnMut(&[u8], &mut Vec<u8>)) -> Vec<u8> {
    let map_offset = 0x400usize;
    let data_start = (map_offset + (blocks.len() + 1) * 8).next_multiple_of(0x1000);
    let mut out = vec![0u8; data_start];
    let mut map = Vec::new();
    for block in blocks {
        map.push(out.len() as u64);
        let compressed = zlib(block);
        let mut stored = if compressed.len() < BLOCK_SIZE {
            compressed
        } else {
            block.clone()
        };
        tamper(block, &mut stored);
        out.extend(stored);
    }
    map.push(out.len() as u64);

    out[0x00..0x04].copy_from_slice(&0x4353_4650u32.to_le_bytes());
    out[0x0C..0x10].copy_from_slice(&(BLOCK_SIZE as u32).to_le_bytes());
    out[0x10..0x18].copy_from_slice(&(BLOCK_SIZE as u64).to_le_bytes());
    out[0x18..0x20].copy_from_slice(&(map_offset as u64).to_le_bytes());
    out[0x20..0x28].copy_from_slice(&(data_start as u64).to_le_bytes());
    out[0x28..0x30].copy_from_slice(&((blocks.len() * BLOCK_SIZE) as u64).to_le_bytes());
    for (i, offset) in map.iter().enumerate() {
        out[map_offset + i * 8..][..8].copy_from_slice(&offset.to_le_bytes());
    }
    out
}

fn rsa_encrypt(keyset: Keyset, message: &[u8]) -> Vec<u8> {
    let public = crypto::private_key(keyset).unwrap().to_public_key();
    public
        .encrypt(&mut rand::thread_rng(), Pkcs1v15Encrypt, message)
        .unwrap()
}

fn iv_key(raw_entry: &[u8; 32], dk3: &[u8; 32]) -> [u8; 32] {
    let mut input = [0u8; 64];
    input[..24].copy_from_slice(&raw_entry[..24]);
    input[32..].copy_from_slice(dk3);
    crypto::sha256(&input)
}

pub fn build(spec: &Spec) -> Vec<u8> {
    build_with(spec, |_, _| {})
}

/// Like [`build`], but lets `tamper` change what the PFSC container stores for a block, given
/// the block's plaintext: its zlib stream, or the block itself (64 KiB) if that is not
/// smaller. The digests in the PKG are those of the unchanged PKG, as if it had been damaged
/// after it was built.
pub fn build_with(spec: &Spec, mut tamper: impl FnMut(&[u8], &mut Vec<u8>)) -> Vec<u8> {
    let mut rng = rand::thread_rng();
    let dk3: [u8; 32] = rng.r#gen();
    let ekpfs: [u8; 32] = rng.r#gen();
    let seed: [u8; 16] = rng.r#gen();

    // Entry table: the digests of all entries, the keys, then the plain and NP entries.
    let mut entries: Vec<(u32, Vec<u8>)> =
        vec![(0x0010, vec![0u8; 0x800]), (0x0020, vec![0u8; 256])];
    entries.push((
        0x1000,
        param_sfo(spec.category, spec.content_id, spec.app_ver),
    ));
    entries.extend(spec.sce_sys.iter().cloned());
    entries.insert(0, (0x0001, vec![0u8; 32 * (entries.len() + 1)]));
    let is_encrypted = |id: u32| matches!(id, 0x0020 | 0x0400..=0x0403);

    let table_offset = 0x1000usize;
    let mut cursor = (table_offset + entries.len() * 32).next_multiple_of(16);
    let mut raw_entries = Vec::new();
    for (id, data) in &entries {
        let mut raw = [0u8; 32];
        raw[0..4].copy_from_slice(&id.to_be_bytes());
        if is_encrypted(*id) {
            raw[8] = 0x80;
        }
        raw[16..20].copy_from_slice(&(cursor as u32).to_be_bytes());
        raw[20..24].copy_from_slice(&(data.len() as u32).to_be_bytes());
        raw_entries.push(raw);
        cursor += data.len().next_multiple_of(16);
    }
    let pfs_offset = cursor.next_multiple_of(0x10000);

    let mut body = vec![0u8; pfs_offset];
    for (index, (id, data)) in entries.iter().enumerate() {
        let raw = &raw_entries[index];
        let offset = u32::from_be_bytes(raw[16..20].try_into().unwrap()) as usize;
        let mut stored = data.clone();
        stored.resize(data.len().next_multiple_of(16), 0);
        match id {
            0x0010 => {
                stored[1024..1280].copy_from_slice(&rsa_encrypt(Keyset::PkgDerivedKey3, &dk3))
            }
            0x0020 => {
                stored = rsa_encrypt(Keyset::Fake, &ekpfs);
                crypto::aes_cbc_encrypt(&iv_key(raw, &dk3), &mut stored);
            }
            0x0400..=0x0403 => crypto::aes_cbc_encrypt(&iv_key(raw, &dk3), &mut stored),
            _ => {}
        }
        body[offset..offset + stored.len()].copy_from_slice(&stored);
        body[table_offset + index * 32..][..32].copy_from_slice(raw);
    }
    // One SHA-256 per entry, over the bytes as stored: encrypted entries with their padding.
    let entry_range = |raw: &[u8; 32]| {
        let offset = u32::from_be_bytes(raw[16..20].try_into().unwrap()) as usize;
        let size = u32::from_be_bytes(raw[20..24].try_into().unwrap()) as usize;
        let encrypted = is_encrypted(u32::from_be_bytes(raw[0..4].try_into().unwrap()));
        offset
            ..offset
                + if encrypted {
                    size.next_multiple_of(16)
                } else {
                    size
                }
    };
    let digests = entry_range(&raw_entries[0]).start;
    for (index, raw) in raw_entries.iter().enumerate().skip(1) {
        let digest = crypto::sha256(&body[entry_range(raw)]);
        body[digests + index * 32..][..32].copy_from_slice(&digest);
    }
    let body_digest = crypto::sha256(&body[table_offset..cursor]);

    // Outer PFS image: plaintext header with the seed, PFSC at 0x20000, XTS encrypted.
    let pfs_image = |container: Vec<u8>| {
        let mut image = vec![0u8; 0x20000];
        image[0x370..0x380].copy_from_slice(&seed);
        image.extend(container);
        // The ShadPs4Plus extractor always reads 0x11000 bytes per block; keep that inside.
        image.resize((image.len() + 0x11000).next_multiple_of(0x1000), 0);
        crypto::pfs_gen_crypto_key(&ekpfs, &seed).encrypt_sectors(&mut image[0x1000..], 1);
        image
    };
    let blocks = inner_image(&spec.items);
    let intact = pfs_image(pfsc(&blocks, &mut |_, _| {}));
    let image = pfs_image(pfsc(&blocks, &mut tamper));

    let total = pfs_offset + image.len();
    let header = &mut body[..0x1000];
    header[0x00..0x04].copy_from_slice(&0x7F43_4E54u32.to_be_bytes());
    header[0x10..0x14].copy_from_slice(&(entries.len() as u32).to_be_bytes());
    header[0x14..0x16].copy_from_slice(&(entries.len() as u16).to_be_bytes());
    header[0x16..0x18].copy_from_slice(&(entries.len() as u16).to_be_bytes());
    header[0x18..0x1C].copy_from_slice(&(table_offset as u32).to_be_bytes());
    header[0x20..0x28].copy_from_slice(&(table_offset as u64).to_be_bytes());
    header[0x28..0x30].copy_from_slice(&((cursor - table_offset) as u64).to_be_bytes());
    header[0x40..0x64].copy_from_slice(spec.content_id.as_bytes());
    header[0x78..0x7C].copy_from_slice(&spec.content_flags.to_be_bytes());
    header[0x404..0x408].copy_from_slice(&1u32.to_be_bytes());
    header[0x410..0x418].copy_from_slice(&(pfs_offset as u64).to_be_bytes());
    header[0x418..0x420].copy_from_slice(&(image.len() as u64).to_be_bytes());
    header[0x430..0x438].copy_from_slice(&(total as u64).to_be_bytes());
    header[0x43C..0x440].copy_from_slice(&((image.len() / 2) as u32).to_be_bytes());
    // Digests of the body, the PFS image and its first 64 KiB, and finally of the header.
    header[0x160..0x180].copy_from_slice(&body_digest);
    header[0x438..0x43C].copy_from_slice(&0x10000u32.to_be_bytes());
    header[0x440..0x460].copy_from_slice(&crypto::sha256(&intact));
    header[0x460..0x480].copy_from_slice(&crypto::sha256(&intact[..0x10000]));
    let header_digest = crypto::sha256(&header[..0xFE0]);
    header[0xFE0..0x1000].copy_from_slice(&header_digest);

    body.extend(image);
    body
}
