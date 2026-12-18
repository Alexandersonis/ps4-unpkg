// SPDX-FileCopyrightText: Copyright 2024 shadPS4 Emulator Project
// SPDX-License-Identifier: GPL-2.0-or-later

//! The cryptographic primitives needed to unpack a PKG.

use aes::Aes128;
use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use anyhow::{Context, Result, bail};
use hmac::{Hmac, Mac};
use rsa::{BigUint, Pkcs1v15Encrypt, RsaPrivateKey};
use sha2::{Digest, Sha256};

use crate::keys;

/// Size of one XTS data unit in the PFS image.
pub const XTS_SECTOR_SIZE: usize = 0x1000;

/// Which RSA keyset a key blob is wrapped with.
#[derive(Clone, Copy)]
pub enum Keyset {
    PkgDerivedKey3,
    Fake,
}

pub(crate) fn private_key(keyset: Keyset) -> Result<RsaPrivateKey> {
    let (n, e, d, p, q) = match keyset {
        Keyset::PkgDerivedKey3 => {
            use keys::pkg_derived_key3::*;
            (
                &MODULUS,
                &PUBLIC_EXPONENT,
                &PRIVATE_EXPONENT,
                &PRIME1,
                &PRIME2,
            )
        }
        Keyset::Fake => {
            use keys::fake::*;
            (
                &MODULUS,
                &PUBLIC_EXPONENT,
                &PRIVATE_EXPONENT,
                &PRIME1,
                &PRIME2,
            )
        }
    };
    RsaPrivateKey::from_components(
        BigUint::from_bytes_be(n),
        BigUint::from_bytes_be(e),
        BigUint::from_bytes_be(d),
        vec![BigUint::from_bytes_be(p), BigUint::from_bytes_be(q)],
    )
    .context("invalid built-in RSA keyset")
}

/// RSA-2048 PKCS#1 v1.5 decryption of a wrapped 32 byte key.
pub fn rsa_decrypt_key(keyset: Keyset, ciphertext: &[u8; 256]) -> Result<[u8; 32]> {
    let plaintext = private_key(keyset)?
        .decrypt(Pkcs1v15Encrypt, ciphertext)
        .context("RSA decryption of a PKG key failed")?;
    if plaintext.len() < 32 {
        bail!("RSA decrypted key is too short ({} bytes)", plaintext.len());
    }
    Ok(plaintext[..32].try_into().unwrap())
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// AES-128-CBC decryption where `iv_key` holds the IV in its first and the key in its second half.
/// `data` must be a multiple of the AES block size.
pub fn aes_cbc_decrypt(iv_key: &[u8; 32], data: &mut [u8]) {
    debug_assert_eq!(data.len() % 16, 0);
    let cipher = Aes128::new_from_slice(&iv_key[16..]).unwrap();
    let mut previous: [u8; 16] = iv_key[..16].try_into().unwrap();
    for chunk in data.as_chunks_mut::<16>().0 {
        let ciphertext = *chunk;
        let mut block = aes::Block::from(ciphertext);
        cipher.decrypt_block(&mut block);
        for (out, (plain, prev)) in chunk.iter_mut().zip(block.iter().zip(previous)) {
            *out = plain ^ prev;
        }
        previous = ciphertext;
    }
}

/// Derives the XTS data and tweak keys of the PFS image from EKPFS and the PFS seed.
pub fn pfs_gen_crypto_key(ekpfs: &[u8; 32], seed: &[u8; 16]) -> PfsKeys {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(ekpfs).unwrap();
    mac.update(&1u32.to_le_bytes());
    mac.update(seed);
    let digest = mac.finalize().into_bytes();
    PfsKeys {
        tweak: Aes128::new_from_slice(&digest[..16]).unwrap(),
        data: Aes128::new_from_slice(&digest[16..32]).unwrap(),
    }
}

/// XTS-AES-128 keys of the encrypted PFS image.
pub struct PfsKeys {
    data: Aes128,
    tweak: Aes128,
}

impl PfsKeys {
    /// Decrypts whole XTS sectors in place. `first_sector` is the index of the first sector
    /// relative to the start of the PFS image.
    pub fn decrypt_sectors(&self, data: &mut [u8], first_sector: u64) {
        debug_assert_eq!(data.len() % XTS_SECTOR_SIZE, 0);
        for (index, sector) in data
            .as_chunks_mut::<XTS_SECTOR_SIZE>()
            .0
            .iter_mut()
            .enumerate()
        {
            let mut tweak = [0u8; 16];
            tweak[..8].copy_from_slice(&(first_sector + index as u64).to_le_bytes());
            let mut tweak = aes::Block::from(tweak);
            self.tweak.encrypt_block(&mut tweak);

            for chunk in sector.as_chunks_mut::<16>().0 {
                let mut block = aes::Block::default();
                for ((b, c), t) in block.iter_mut().zip(chunk.iter()).zip(tweak.iter()) {
                    *b = c ^ t;
                }
                self.data.decrypt_block(&mut block);
                for ((c, b), t) in chunk.iter_mut().zip(block.iter()).zip(tweak.iter()) {
                    *c = b ^ t;
                }
                xts_mult(&mut tweak);
            }
        }
    }
}

#[cfg(test)]
impl PfsKeys {
    pub(crate) fn new(data: [u8; 16], tweak: [u8; 16]) -> Self {
        Self {
            data: Aes128::new_from_slice(&data).unwrap(),
            tweak: Aes128::new_from_slice(&tweak).unwrap(),
        }
    }

    /// Inverse of `decrypt_sectors`, used to build synthetic PKGs.
    pub(crate) fn encrypt_sectors(&self, data: &mut [u8], first_sector: u64) {
        for (index, sector) in data
            .as_chunks_mut::<XTS_SECTOR_SIZE>()
            .0
            .iter_mut()
            .enumerate()
        {
            let mut tweak = [0u8; 16];
            tweak[..8].copy_from_slice(&(first_sector + index as u64).to_le_bytes());
            let mut tweak = aes::Block::from(tweak);
            self.tweak.encrypt_block(&mut tweak);
            for chunk in sector.as_chunks_mut::<16>().0 {
                let mut block = aes::Block::default();
                for ((b, c), t) in block.iter_mut().zip(chunk.iter()).zip(tweak.iter()) {
                    *b = c ^ t;
                }
                self.data.encrypt_block(&mut block);
                for ((c, b), t) in chunk.iter_mut().zip(block.iter()).zip(tweak.iter()) {
                    *c = b ^ t;
                }
                xts_mult(&mut tweak);
            }
        }
    }
}

/// Inverse of `aes_cbc_decrypt`, used to build synthetic PKGs.
#[cfg(test)]
pub(crate) fn aes_cbc_encrypt(iv_key: &[u8; 32], data: &mut [u8]) {
    let cipher = Aes128::new_from_slice(&iv_key[16..]).unwrap();
    let mut previous: [u8; 16] = iv_key[..16].try_into().unwrap();
    for chunk in data.as_chunks_mut::<16>().0 {
        let mut block = aes::Block::default();
        for ((b, p), prev) in block.iter_mut().zip(chunk.iter()).zip(previous) {
            *b = p ^ prev;
        }
        cipher.encrypt_block(&mut block);
        chunk.copy_from_slice(&block);
        previous = *chunk;
    }
}

/// Multiplies the tweak by x in GF(2^128).
fn xts_mult(tweak: &mut [u8]) {
    let mut carry = 0;
    for byte in tweak.iter_mut() {
        let next = *byte >> 7;
        *byte = (*byte << 1) | carry;
        carry = next;
    }
    if carry != 0 {
        tweak[0] ^= 0x87;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// IEEE 1619 XTS-AES-128 vectors 1 and 2; the first 32 bytes of a sector do not depend on
    /// the data unit size.
    #[test]
    fn xts_ieee1619_vectors() {
        let cases = [
            (
                [0x00; 16],
                [0x00; 16],
                0,
                [0x00; 32],
                "917cf69ebd68b2ec9b9fe9a3eadda692cd43d2f59598ed858c02c2652fbf922e",
            ),
            (
                [0x11; 16],
                [0x22; 16],
                0x3333333333,
                [0x44; 32],
                "c454185e6a16936e39334038acef838bfb186fff7480adc4289382ecd6d394f0",
            ),
        ];
        for (data_key, tweak_key, sector, plaintext, ciphertext) in cases {
            let mut buffer = vec![0u8; XTS_SECTOR_SIZE];
            buffer[..32].copy_from_slice(&hex(ciphertext));
            PfsKeys::new(data_key, tweak_key).decrypt_sectors(&mut buffer, sector);
            assert_eq!(buffer[..32], plaintext);
        }
    }

    /// NIST SP 800-38A F.2.2 CBC-AES128.Decrypt, first two blocks.
    #[test]
    fn aes_cbc_nist_vector() {
        let mut iv_key = [0u8; 32];
        iv_key[..16].copy_from_slice(&hex("000102030405060708090a0b0c0d0e0f"));
        iv_key[16..].copy_from_slice(&hex("2b7e151628aed2a6abf7158809cf4f3c"));
        let mut data = hex("7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b2");
        aes_cbc_decrypt(&iv_key, &mut data);
        assert_eq!(
            data,
            hex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51")
        );
    }

    #[test]
    fn rsa_keysets_are_valid() {
        private_key(Keyset::PkgDerivedKey3).unwrap();
        private_key(Keyset::Fake).unwrap();
    }
}
