// SPDX-FileCopyrightText: Copyright 2024 shadPS4 Emulator Project
// SPDX-License-Identifier: GPL-2.0-or-later

//! Minimal read-only parser for `param.sfo` (PSF) files.

use anyhow::{Context, Result, bail, ensure};

const PSF_MAGIC: u32 = 0x0050_5346; // "\0PSF"
const FMT_TEXT: u16 = 0x0204;
const FMT_INTEGER: u16 = 0x0404;

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Text(String),
    Integer(i32),
    Binary(Vec<u8>),
}

#[derive(Debug, Default)]
pub struct Psf {
    entries: Vec<(String, Value)>,
}

impl Psf {
    pub fn parse(data: &[u8]) -> Result<Self> {
        ensure!(data.len() >= 0x14, "param.sfo is truncated");
        ensure!(
            u32::from_be_bytes(data[0..4].try_into().unwrap()) == PSF_MAGIC,
            "invalid param.sfo magic"
        );
        let version = le_u32(data, 0x04)?;
        if version != 0x0100 && version != 0x0101 {
            bail!("unsupported param.sfo version 0x{version:08x}");
        }
        let key_table = le_u32(data, 0x08)? as usize;
        let data_table = le_u32(data, 0x0C)? as usize;
        let count = le_u32(data, 0x10)? as usize;
        // Layout: header, index (16 bytes per entry), key table, data table. Checking the order
        // also catches damaged offsets, which would otherwise turn every key into garbage.
        ensure!(
            count <= (data.len() - 0x14) / 0x10
                && 0x14 + count * 0x10 <= key_table
                && key_table <= data_table
                && data_table <= data.len(),
            "param.sfo tables are damaged (index ends at 0x{:X}, keys at 0x{key_table:X}, \
             data at 0x{data_table:X}, file size 0x{:X})",
            0x14 + count.saturating_mul(0x10),
            data.len()
        );
        let keys = &data[key_table..data_table];

        let mut entries = Vec::with_capacity(count);
        for i in 0..count {
            let raw = 0x14 + i * 0x10;
            let key_offset = le_u16(data, raw)? as usize;
            let fmt = le_u16(data, raw + 2)?;
            let len = le_u32(data, raw + 4)? as usize;
            let data_offset = le_u32(data, raw + 0x0C)? as usize;

            let key = key_name(keys, key_offset)
                .with_context(|| format!("param.sfo entry {i} has an invalid key name"))?;
            let start = data_table + data_offset;
            let Some(bytes) = data.get(start..start + len) else {
                bail!("param.sfo entry {key} points outside the file");
            };
            let value = match fmt {
                FMT_TEXT => Value::Text(c_string(bytes)),
                FMT_INTEGER if len == 4 => {
                    Value::Integer(i32::from_le_bytes(bytes.try_into().unwrap()))
                }
                _ => Value::Binary(bytes.to_vec()),
            };
            entries.push((key, value));
        }
        Ok(Self { entries })
    }

    pub fn get(&self, key: &str) -> Option<&Value> {
        self.entries.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    pub fn get_str(&self, key: &str) -> Option<&str> {
        match self.get(key) {
            Some(Value::Text(text)) => Some(text),
            _ => None,
        }
    }
}

fn le_u16(data: &[u8], offset: usize) -> Result<u16> {
    match data.get(offset..offset + 2) {
        Some(bytes) => Ok(u16::from_le_bytes(bytes.try_into().unwrap())),
        None => bail!("param.sfo is truncated"),
    }
}

fn le_u32(data: &[u8], offset: usize) -> Result<u32> {
    match data.get(offset..offset + 4) {
        Some(bytes) => Ok(u32::from_le_bytes(bytes.try_into().unwrap())),
        None => bail!("param.sfo is truncated"),
    }
}

/// Reads a key from the key table: NUL terminated, not empty, and made of ASCII letters, digits
/// and `_`, like all keys Sony defines (`CATEGORY`, `APP_VER`, `TITLE_00`, ...).
fn key_name(keys: &[u8], offset: usize) -> Option<String> {
    let rest = keys.get(offset..)?;
    let name = &rest[..rest.iter().position(|&b| b == 0)?];
    let valid = |&b: &u8| b.is_ascii_alphanumeric() || b == b'_';
    (!name.is_empty() && name.iter().all(valid)).then(|| String::from_utf8_lossy(name).into())
}

/// Reads a NUL terminated (or slice terminated) string, replacing invalid UTF-8.
fn c_string(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Builds a PSF file from (key, fmt, payload) triples.
    pub(crate) fn build(entries: &[(&str, u16, &[u8])]) -> Vec<u8> {
        let mut keys: Vec<u8> = Vec::new();
        let mut values: Vec<u8> = Vec::new();
        let mut index: Vec<u8> = Vec::new();
        for (key, fmt, payload) in entries {
            index.extend((keys.len() as u16).to_le_bytes());
            index.extend(fmt.to_le_bytes());
            index.extend((payload.len() as u32).to_le_bytes());
            index.extend((payload.len() as u32).to_le_bytes());
            index.extend((values.len() as u32).to_le_bytes());
            keys.extend(key.as_bytes());
            keys.push(0);
            values.extend(*payload);
        }
        let key_table = 0x14 + index.len();
        let data_table = key_table + keys.len();
        let mut out = PSF_MAGIC.to_be_bytes().to_vec();
        out.extend(0x0101u32.to_le_bytes());
        out.extend((key_table as u32).to_le_bytes());
        out.extend((data_table as u32).to_le_bytes());
        out.extend((entries.len() as u32).to_le_bytes());
        out.extend(index);
        out.extend(keys);
        out.extend(values);
        out
    }

    #[test]
    fn parses_text_and_integer() {
        let data = build(&[
            ("CATEGORY", FMT_TEXT, b"ac\0\0"),
            (
                "CONTENT_ID",
                FMT_TEXT,
                b"EP0001-CUSA00001_00-DLC0000000000001\0",
            ),
            ("APP_TYPE", FMT_INTEGER, &1i32.to_le_bytes()),
        ]);
        let psf = Psf::parse(&data).unwrap();
        assert_eq!(psf.get_str("CATEGORY"), Some("ac"));
        assert_eq!(
            psf.get_str("CONTENT_ID"),
            Some("EP0001-CUSA00001_00-DLC0000000000001")
        );
        assert_eq!(psf.get("APP_TYPE"), Some(&Value::Integer(1)));
        assert_eq!(psf.get("TITLE"), None);
    }

    #[test]
    fn rejects_garbage() {
        assert!(Psf::parse(b"not a psf file at all").is_err());
        let mut data = build(&[("CATEGORY", FMT_TEXT, b"gd\0\0")]);
        data.truncate(data.len() - 2);
        assert!(Psf::parse(&data).is_err());
    }

    #[test]
    fn rejects_damaged_tables_and_keys() {
        let good = build(&[
            ("CATEGORY", FMT_TEXT, b"ac\0\0"),
            ("TITLE", FMT_TEXT, b"DLC\0"),
        ]);
        assert_eq!(Psf::parse(&good).unwrap().get_str("CATEGORY"), Some("ac"));
        let key_table = le_u32(&good, 0x08).unwrap() as usize;
        let damaged = |change: &dyn Fn(&mut Vec<u8>)| {
            let mut data = good.clone();
            change(&mut data);
            Psf::parse(&data)
        };
        let set = |offset: usize, value: u32| {
            move |data: &mut Vec<u8>| data[offset..offset + 4].copy_from_slice(&value.to_le_bytes())
        };

        // Found in a real DLC: both table offsets damaged. Every key used to become an empty
        // string, so CATEGORY was missing and the DLC was taken for a game.
        assert!(
            damaged(&|data| {
                data[0x08] ^= 0xFF;
                data[0x0C] ^= 0xFF;
            })
            .is_err()
        );
        // Key table inside the index, behind the data table, or outside the file.
        assert!(damaged(&set(0x08, 0x14)).is_err());
        assert!(damaged(&set(0x08, 0xFFFF)).is_err());
        assert!(damaged(&set(0x0C, 0xFFFF)).is_err());
        // An entry count far beyond the file.
        assert!(damaged(&set(0x10, 0x0FFF_FFFF)).is_err());
        // Key names that are empty, not terminated or not made of letters, digits and '_'.
        assert!(damaged(&|data| data[key_table] = 0).is_err());
        assert!(damaged(&|data| data[key_table + 1] = 0x80).is_err());
        assert!(damaged(&|data| data[key_table + 2] = b' ').is_err());
        let end = le_u32(&good, 0x0C).unwrap() as usize;
        assert!(damaged(&|data| data[key_table..end].fill(b'A')).is_err());
    }
}
