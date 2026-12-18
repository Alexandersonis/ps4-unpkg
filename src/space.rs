// SPDX-License-Identifier: GPL-2.0-or-later

//! Checks that a PKG fits on the target filesystem before anything is extracted, so that a
//! full disk is reported at once instead of after gigabytes have been written.

use std::ffi::CString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use anyhow::{Result, bail};

use crate::extract::human_size;

#[cfg(test)]
thread_local! {
    /// Lets tests pretend that the filesystem has only this many bytes free.
    pub static FAKE_AVAILABLE: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

/// The filesystem that will hold `path`, which need not exist yet.
pub struct Space {
    /// The nearest existing ancestor of `path`, which was asked.
    pub dir: PathBuf,
    /// Bytes free for unprivileged users.
    pub free: u64,
    pub block_size: u64,
}

/// Asks the filesystem that will hold `path` for its free space. `None` if it does not tell.
pub fn available(path: &Path) -> Option<Space> {
    let existing = path
        .ancestors()
        .find(|dir| !dir.as_os_str().is_empty() && dir.exists())
        .unwrap_or(Path::new("."));
    #[cfg(test)]
    if let Some(free) = FAKE_AVAILABLE.get() {
        let dir = existing.to_owned();
        return Some(Space {
            dir,
            free,
            block_size: 4096,
        });
    }
    let c_path = CString::new(existing.as_os_str().as_bytes()).ok()?;
    // SAFETY: statvfs only writes to `stat`, a plain C struct for which all zeros is valid,
    // and reads the NUL terminated `c_path`.
    let stat = unsafe {
        let mut stat: libc::statvfs = std::mem::zeroed();
        if libc::statvfs(c_path.as_ptr(), &mut stat) != 0 {
            return None;
        }
        stat
    };
    // The field types differ between libc targets (u32 or u64).
    #[allow(clippy::unnecessary_cast)]
    let (free_blocks, block_size) = (stat.f_bavail as u64, stat.f_frsize as u64);
    (block_size > 0).then(|| Space {
        dir: existing.to_owned(),
        free: free_blocks.saturating_mul(block_size),
        block_size,
    })
}

/// Bytes needed to write `files` (path and size) and create `dirs`, counting whole blocks.
/// A file that exists already is overwritten, so its blocks count as free.
pub fn needed(
    files: impl IntoIterator<Item = (PathBuf, u64)>,
    dirs: impl IntoIterator<Item = PathBuf>,
    block_size: u64,
) -> u64 {
    let blocks = |size: u64| size.div_ceil(block_size) * block_size;
    let files: u64 = files
        .into_iter()
        .map(|(path, size)| {
            let existing = fs::metadata(&path)
                .ok()
                .filter(|meta| meta.is_file())
                .map_or(0, |meta| blocks(meta.len()));
            blocks(size).saturating_sub(existing)
        })
        .sum();
    let new_dirs = dirs.into_iter().filter(|dir| !dir.exists()).count() as u64;
    files + new_dirs * block_size
}

/// Fails if `files` and `dirs` (see [`needed`]) do not fit on the filesystem of `dest`.
pub fn check(
    dest: &Path,
    files: impl IntoIterator<Item = (PathBuf, u64)>,
    dirs: impl IntoIterator<Item = PathBuf>,
) -> Result<()> {
    let Some(space) = available(dest) else {
        return Ok(());
    };
    ensure_fits(
        &space.dir,
        needed(files, dirs, space.block_size),
        space.free,
    )
}

/// `dir` is the existing directory whose filesystem was asked: unlike the destination, which
/// may be a temporary `.partial` folder, it is a place the user knows.
fn ensure_fits(dir: &Path, needed: u64, free: u64) -> Result<()> {
    if needed > free {
        bail!(
            "not enough free space in {}: needs {}, only {} free \
             (--no-space-check skips this check)",
            dir.display(),
            human_size(needed),
            human_size(free)
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn asks_the_nearest_existing_directory() {
        let tmp = std::env::temp_dir();
        let space = available(&tmp).unwrap();
        assert!(space.free > 0 && space.block_size > 0);
        assert_eq!(space.dir, tmp);
        assert_eq!(available(&tmp.join("does/not/exist")).unwrap().dir, tmp);
        assert_eq!(
            available(Path::new("not/existing")).unwrap().dir,
            Path::new(".")
        );
    }

    #[test]
    fn counts_whole_blocks_and_existing_files_as_free() {
        let dir = std::env::temp_dir().join(format!("ps4-unpkg-space-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("old.bin"), vec![0u8; 5000]).unwrap();
        let files = [
            (dir.join("new.bin"), 10_000), // 3 blocks
            (dir.join("empty.bin"), 0),    // no blocks
            (dir.join("old.bin"), 10_000), // 3 blocks, 2 of them in use already
        ];
        let dirs = [dir.clone(), dir.join("sub")]; // only "sub" is new
        assert_eq!(needed(files, dirs, 4096), (3 + 1 + 1) * 4096);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn reports_what_is_missing() {
        assert!(ensure_fits(Path::new("/games"), 100, 100).is_ok());
        let err = ensure_fits(Path::new("/games"), 3 << 30, 1 << 30).unwrap_err();
        assert_eq!(
            err.to_string(),
            "not enough free space in /games: needs 3.00 GiB, only 1.00 GiB free \
             (--no-space-check skips this check)"
        );
    }
}
