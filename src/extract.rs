// SPDX-License-Identifier: GPL-2.0-or-later

//! Writes the contents of a PKG to a directory.

use std::fs::{self, File};
use std::io::{BufWriter, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use rayon::prelude::*;

use crate::pfs::Pfs;
use crate::pkg::Pkg;
use crate::space;

/// Extracts `pkg` into `dest`, overwriting files that already exist there. With
/// `check_space`, fails before writing anything if the files do not fit on the filesystem.
pub fn extract_into(pkg: &Pkg, dest: &Path, quiet: bool, check_space: bool) -> Result<()> {
    let pfs = Pfs::open(pkg)?;
    let nodes = pfs.nodes()?;
    if check_space {
        let sce_sys = dest.join("sce_sys");
        let files = nodes
            .iter()
            .filter(|node| !node.is_dir)
            .map(|node| (dest.join(&node.path), node.size))
            .chain(
                pkg.entries
                    .iter()
                    .map(|entry| (sce_sys.join(entry.file_name()), entry.size as u64)),
            );
        let dirs = nodes
            .iter()
            .filter(|node| node.is_dir)
            .map(|node| dest.join(&node.path))
            .chain([dest.to_owned(), sce_sys.clone()]);
        space::check(dest, files, dirs)?;
    }

    fs::create_dir_all(dest).with_context(|| format!("cannot create {}", dest.display()))?;
    pkg.extract_sce_sys(dest)?;
    for dir in nodes.iter().filter(|node| node.is_dir) {
        let path = dest.join(&dir.path);
        fs::create_dir_all(&path).with_context(|| format!("cannot create {}", path.display()))?;
    }

    let files: Vec<_> = nodes.iter().filter(|node| !node.is_dir).collect();
    let total_bytes: u64 = files.iter().map(|node| node.size).sum();
    let done_bytes = AtomicU64::new(0);
    let done_files = AtomicU64::new(0);
    let finished = AtomicBool::new(false);
    let started = Instant::now();
    let show_progress = !quiet && std::io::stderr().is_terminal();

    let print_progress = || {
        let done = done_bytes.load(Ordering::Relaxed);
        let percent = (done * 100).checked_div(total_bytes).unwrap_or(100);
        eprint!(
            "\r  {percent:>3}%  {} / {}  files {} / {}   ",
            human_size(done),
            human_size(total_bytes),
            done_files.load(Ordering::Relaxed),
            files.len()
        );
    };

    let result = std::thread::scope(|scope| {
        if show_progress {
            scope.spawn(|| {
                while !finished.load(Ordering::Relaxed) {
                    print_progress();
                    std::thread::sleep(Duration::from_millis(200));
                }
            });
        }
        let result = files.par_iter().try_for_each(|node| -> Result<()> {
            let path = dest.join(&node.path);
            let file =
                File::create(&path).with_context(|| format!("cannot create {}", path.display()))?;
            let mut out = BufWriter::with_capacity(1 << 20, file);
            pfs.extract_file(node, &mut out, |n| {
                done_bytes.fetch_add(n, Ordering::Relaxed);
            })
            .and_then(|()| Ok(out.flush()?))
            .with_context(|| format!("cannot extract {}", node.path.display()))?;
            done_files.fetch_add(1, Ordering::Relaxed);
            Ok(())
        });
        finished.store(true, Ordering::Relaxed);
        result
    });
    if show_progress {
        print_progress();
        eprintln!();
    }
    result?;

    if !quiet {
        eprintln!(
            "  done: {} files, {} in {:.1?}",
            files.len(),
            human_size(total_bytes),
            started.elapsed()
        );
    }
    Ok(())
}

/// Extracts `pkg` into `dest`, which must not exist yet. The files are written to a
/// `<dest>.partial` directory first and renamed at the end, so an interrupted run never leaves
/// a half extracted `dest` behind that would later count as installed.
pub fn extract_fresh(pkg: &Pkg, dest: &Path, quiet: bool, check_space: bool) -> Result<()> {
    let partial = partial_path(dest);
    if partial.exists() {
        fs::remove_dir_all(&partial)
            .with_context(|| format!("cannot remove stale {}", partial.display()))?;
    }
    if let Err(err) = extract_into(pkg, &partial, quiet, check_space) {
        let _ = fs::remove_dir_all(&partial);
        return Err(err);
    }
    fs::rename(&partial, dest)
        .with_context(|| format!("cannot rename {} to {}", partial.display(), dest.display()))
}

pub fn partial_path(dest: &Path) -> PathBuf {
    let mut name = dest.file_name().unwrap_or_default().to_owned();
    name.push(".partial");
    dest.with_file_name(name)
}

pub fn human_size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.2} {}", UNITS[unit])
    }
}
