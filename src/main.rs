// SPDX-FileCopyrightText: Copyright 2024 shadPS4 Emulator Project
// SPDX-License-Identifier: GPL-2.0-or-later

//! ps4-unpkg: extracts PS4 PKG files (games, patches and DLC) for use with shadPS4.

mod crypto;
mod entry_names;
mod extract;
mod install;
mod keys;
mod pfs;
mod pkg;
mod psf;
mod space;
#[cfg(test)]
mod testgen;
mod verify;

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result};
use clap::{Args, Parser, Subcommand};

use extract::human_size;
use install::{Action, Options, Planner};
use pfs::Pfs;
use pkg::{ContentKind, Pkg};

#[derive(Parser)]
#[command(
    version,
    about = "Extract PS4 PKG files (games, patches and DLC) for shadPS4"
)]
struct Cli {
    /// Only print errors.
    #[arg(short, long, global = true)]
    quiet: bool,

    /// Number of files extracted in parallel [default: number of CPUs].
    #[arg(short, long, global = true, value_name = "N")]
    jobs: Option<usize>,

    #[command(subcommand)]
    command: Command,
}

/// PKG files and directories; directories are searched recursively for `*.pkg`.
#[derive(Args)]
struct Inputs {
    /// PKG files or directories containing PKG files.
    #[arg(required = true, value_name = "PKG|DIR")]
    paths: Vec<PathBuf>,

    /// Only process PKGs of this title ID (can be given several times).
    #[arg(short, long = "title", value_name = "TITLE_ID")]
    titles: Vec<String>,

    /// Only show what would be done.
    #[arg(short = 'n', long)]
    dry_run: bool,

    /// Check the SHA-256 digests stored in each PKG before extracting it. This reads the PKG
    /// twice. Not done with --dry-run; the verify command checks PKGs without extracting.
    #[arg(long)]
    verify: bool,

    /// Do not check for enough free disk space before extracting, e.g. on a filesystem that
    /// compresses (btrfs, ZFS), where more fits than it reports as free.
    #[arg(long)]
    no_space_check: bool,
}

#[derive(Subcommand)]
enum Command {
    /// Show what a PKG contains.
    Info {
        /// PKG files or directories containing PKG files.
        #[arg(required = true, value_name = "PKG|DIR")]
        paths: Vec<PathBuf>,
    },
    /// Check PKGs against the SHA-256 digests they store, without extracting anything.
    ///
    /// Covers the header, the entry table and sce_sys entries, and the whole PFS image with
    /// the game data. Digests a PKG does not store are reported and skipped.
    Verify {
        /// PKG files or directories containing PKG files.
        #[arg(required = true, value_name = "PKG|DIR")]
        paths: Vec<PathBuf>,
    },
    /// List the files stored in a PKG.
    List {
        /// PKG file.
        pkg: PathBuf,
    },
    /// Extract PKGs into a directory.
    ///
    /// Games go to <DIR>/<TITLE_ID>, patches to <DIR>/<TITLE_ID>-patch and DLC to
    /// <DIR>/<TITLE_ID>/<DLC_LABEL>. Existing files are overwritten.
    Extract {
        /// Base output directory.
        #[arg(short, long, value_name = "DIR", default_value = ".")]
        output: PathBuf,
        #[command(flatten)]
        inputs: Inputs,
    },
    /// Install PKGs into the shadPS4 game and addon directories.
    ///
    /// Games go to <GAMES_DIR>/<TITLE_ID>, patches next to their game as <TITLE_ID>-patch and
    /// DLC to <ADDONS_DIR>/<TITLE_ID>/<DLC_LABEL>. Games are installed before patches and DLC.
    /// Content that is already installed is skipped, as are patches that are not newer than
    /// the installed version and patches or DLC whose game is not installed.
    Install {
        /// shadPS4 games directory (Settings > Paths). Installed games are also found in
        /// subdirectories.
        #[arg(long, value_name = "DIR", env = "PS4_UNPKG_GAMES_DIR")]
        games_dir: Option<PathBuf>,
        /// shadPS4 addons (DLC) directory (Settings > Paths).
        #[arg(long, value_name = "DIR", env = "PS4_UNPKG_ADDONS_DIR")]
        addons_dir: Option<PathBuf>,
        /// Install patches into the game folder instead of a separate <TITLE_ID>-patch folder.
        #[arg(long)]
        merge_patch: bool,
        /// Reinstall content that is already installed, and patches that are not newer.
        #[arg(long)]
        overwrite: bool,
        /// Install patches and DLC even if their game is not installed.
        #[arg(long)]
        no_base_check: bool,
        #[command(flatten)]
        inputs: Inputs,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    if let Some(jobs) = cli.jobs {
        rayon::ThreadPoolBuilder::new()
            .num_threads(jobs)
            .build_global()
            .expect("thread pool is configured once");
    }

    let ok = match cli.command {
        Command::Info { paths } => match collect_pkg_paths(&paths) {
            Ok(paths) => for_each_pkg(&paths, print_info),
            Err(err) => report_error(err),
        },
        Command::Verify { paths } => match collect_pkg_paths(&paths) {
            Ok(paths) if paths.is_empty() => report_error(anyhow::anyhow!("no PKG files found")),
            Ok(paths) => for_each_pkg(&paths, |path| verify_pkg(path, cli.quiet)),
            Err(err) => report_error(err),
        },
        Command::List { pkg } => for_each_pkg(&[pkg], list_files),
        Command::Extract { output, inputs } => run(&inputs, Mode::Extract(output), cli.quiet),
        Command::Install {
            games_dir,
            addons_dir,
            merge_patch,
            overwrite,
            no_base_check,
            inputs,
        } => {
            let options = Options {
                games_dir,
                addons_dir,
                merge_patch,
                overwrite,
                no_base_check,
            };
            run(&inputs, Mode::Install(options), cli.quiet)
        }
    };
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn report_error(err: anyhow::Error) -> bool {
    eprintln!("error: {err:#}");
    false
}

/// Runs `action` for every PKG, reporting errors and carrying on with the next one.
/// Returns whether all of them succeeded.
fn for_each_pkg(pkgs: &[PathBuf], action: impl Fn(&Path) -> Result<()>) -> bool {
    let mut ok = true;
    for path in pkgs {
        if let Err(err) = action(path) {
            eprintln!("error: {}: {err:#}", path.display());
            ok = false;
        }
    }
    ok
}

/// Expands directories (recursively, sorted) into the `*.pkg` files they contain.
fn collect_pkg_paths(paths: &[PathBuf]) -> Result<Vec<PathBuf>> {
    fn walk(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
        let mut entries: Vec<_> = fs::read_dir(dir)
            .with_context(|| format!("cannot read directory {}", dir.display()))?
            .collect::<Result<_, _>>()?;
        entries.sort_by_key(|entry| entry.path());
        for entry in entries {
            let path = entry.path();
            if entry.file_type()?.is_dir() {
                walk(&path, out)?;
            } else if path
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("pkg"))
            {
                out.push(path);
            }
        }
        Ok(())
    }

    let mut out = Vec::new();
    for path in paths {
        if path.is_dir() {
            walk(path, &mut out)?;
        } else {
            out.push(path.clone());
        }
    }
    let mut seen = std::collections::HashSet::new();
    out.retain(|path| seen.insert(path.clone()));
    Ok(out)
}

pub enum Mode {
    Extract(PathBuf),
    Install(Options),
}

/// Opens, plans and extracts the PKGs. Returns whether there were no errors.
fn run(inputs: &Inputs, mode: Mode, quiet: bool) -> bool {
    let paths = match collect_pkg_paths(&inputs.paths) {
        Ok(paths) => paths,
        Err(err) => return report_error(err),
    };
    if paths.is_empty() {
        return report_error(anyhow::anyhow!("no PKG files found"));
    }

    let mut ok = true;
    let mut pkgs = Vec::new();
    for path in paths {
        match Pkg::open(&path) {
            Ok(pkg) => pkgs.push(pkg),
            Err(err) => ok = report_error(err.context(path.display().to_string())),
        }
    }
    if !inputs.titles.is_empty() {
        pkgs.retain(|pkg| {
            inputs
                .titles
                .iter()
                .any(|title| title.eq_ignore_ascii_case(&pkg.title_id()))
        });
    }

    let mut planner = match &mode {
        Mode::Install(options) => {
            install::sort_for_install(&mut pkgs);
            Some(Planner::new(options.clone()))
        }
        Mode::Extract(_) => None,
    };
    let verbose = !quiet || inputs.dry_run;
    let (mut installed, mut skipped, mut failed) = (0, 0, 0);

    for pkg in &pkgs {
        let action = match (&mode, &mut planner) {
            (Mode::Install(_), Some(planner)) => planner.plan(pkg),
            (Mode::Extract(base), _) => install::plan_extract(pkg, base),
            _ => unreachable!(),
        };
        let description = install::describe(pkg);
        match action {
            Ok(Action::Skip(reason)) => {
                skipped += 1;
                if verbose {
                    eprintln!("skip     {description}: {reason}");
                }
            }
            Ok(Action::Install { dest, fresh }) => {
                if verbose {
                    eprintln!("install  {description} -> {}", dest.display());
                }
                if inputs.dry_run {
                    installed += 1;
                    continue;
                }
                if inputs.verify {
                    match verify::verify(pkg, quiet) {
                        Ok(report) if verbose => eprintln!("  {}", report.summary()),
                        Ok(_) => {}
                        Err(err) => {
                            failed += 1;
                            ok = report_error(err.context(pkg.path.display().to_string()));
                            continue;
                        }
                    }
                }
                let check_space = !inputs.no_space_check;
                let result = if fresh {
                    extract::extract_fresh(pkg, &dest, quiet, check_space)
                } else {
                    extract::extract_into(pkg, &dest, quiet, check_space)
                };
                match result {
                    Ok(()) => installed += 1,
                    Err(err) => {
                        failed += 1;
                        ok = report_error(err.context(pkg.path.display().to_string()));
                    }
                }
            }
            Err(err) => {
                failed += 1;
                ok = report_error(err.context(format!("{} ({description})", pkg.path.display())));
            }
        }
    }

    if verbose {
        let verb = if inputs.dry_run {
            "to install"
        } else {
            "installed"
        };
        eprintln!("{installed} {verb}, {skipped} skipped, {failed} failed");
    }
    ok
}

fn kind_name(kind: &ContentKind) -> String {
    match kind {
        ContentKind::Game => "game".to_owned(),
        ContentKind::Patch => "patch".to_owned(),
        ContentKind::Dlc { label } => format!("dlc ({label})"),
    }
}

fn print_info(path: &Path) -> Result<()> {
    let pkg = Pkg::open(path)?;
    let sfo = |key| pkg.sfo.get_str(key).unwrap_or("-");
    println!("{}", path.display());
    println!("  Title:       {}", sfo("TITLE"));
    println!("  Title ID:    {}", pkg.title_id());
    println!("  Content ID:  {}", pkg.content_id());
    println!("  Type:        {}", kind_name(&pkg.kind()));
    println!("  Category:    {}", sfo("CATEGORY"));
    println!("  App version: {}", sfo("APP_VER"));
    let flags = pkg.content_flags();
    println!(
        "  Flags:       {}",
        if flags.is_empty() {
            "-".to_owned()
        } else {
            flags.join(", ")
        }
    );
    println!("  Size:        {}", human_size(pkg.pkg_size()));
    Ok(())
}

fn verify_pkg(path: &Path, quiet: bool) -> Result<()> {
    let report = verify::verify(&Pkg::open(path)?, quiet)?;
    if !quiet {
        println!("ok  {}: {}", path.display(), report.summary());
    }
    Ok(())
}

fn list_files(path: &Path) -> Result<()> {
    let pkg = Pkg::open(path)?;
    let mut out = std::io::stdout().lock();
    for node in Pfs::open(&pkg)?.nodes()? {
        let suffix = if node.is_dir { "/" } else { "" };
        writeln!(
            out,
            "{:>12}  {}{suffix}",
            if node.is_dir {
                "-".to_owned()
            } else {
                node.size.to_string()
            },
            node.path.display()
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testgen::{Item, Spec, build, build_with, param_sfo, random_bytes, zlib};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(name: &str) -> Self {
            let path =
                std::env::temp_dir().join(format!("ps4-unpkg-{}-{name}", std::process::id()));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// Writes the PKG to `dir`, and to `PS4_UNPKG_SAMPLE_DIR` if set (for comparing against
    /// other extractors).
    fn write_pkg(dir: &Path, name: &str, data: &[u8]) -> PathBuf {
        if let Some(samples) = std::env::var_os("PS4_UNPKG_SAMPLE_DIR") {
            fs::create_dir_all(&samples).unwrap();
            fs::write(Path::new(&samples).join(name), data).unwrap();
        }
        fs::create_dir_all(dir).unwrap();
        let path = dir.join(name);
        fs::write(&path, data).unwrap();
        path
    }

    fn spec(
        content_id: &'static str,
        flags: u32,
        category: &'static str,
        app_ver: &'static str,
    ) -> Spec {
        Spec {
            content_id,
            content_flags: flags,
            category,
            app_ver,
            items: vec![
                Item::File("eboot.bin", random_bytes(150_000)),
                Item::File("empty.txt", Vec::new()),
                Item::Dir("sce_sys"),
                Item::File("sce_sys/icon0.png", random_bytes(1000)),
                Item::Dir("data"),
                Item::Dir("data/sub"),
                Item::File("data/sub/zeros.bin", vec![0u8; 2 * pfs::BLOCK_SIZE]),
                Item::File("data/text.txt", b"hello world\n".repeat(10_000)),
            ],
            sce_sys: vec![
                (0x0400, random_bytes(0x400)),
                (0x0402, random_bytes(0x55)),
                (0x0002, random_bytes(77)),
            ],
        }
    }

    const GAME_ID: &str = "UP0000-CUSA12345_00-TESTGAME00000000";
    const PATCH_FLAGS: u32 = 0x4000_0000;

    fn game() -> Spec {
        spec(GAME_ID, 0, "gd", "01.00")
    }

    fn patch(app_ver: &'static str) -> Spec {
        spec(GAME_ID, PATCH_FLAGS, "gp", app_ver)
    }

    fn dlc(content_id: &'static str) -> Spec {
        spec(content_id, 0, "ac", "01.00")
    }

    fn assert_extracted(spec: &Spec, dest: &Path) {
        for item in &spec.items {
            match item {
                Item::Dir(path) => assert!(dest.join(path).is_dir(), "{path}"),
                Item::File(path, data) => {
                    assert_eq!(&fs::read(dest.join(path)).unwrap(), data, "{path}")
                }
            }
        }
        assert_eq!(
            fs::read(dest.join("sce_sys/param.sfo")).unwrap(),
            param_sfo(spec.category, spec.content_id, spec.app_ver)
        );
        assert_eq!(
            &fs::read(dest.join("sce_sys/license.dat")).unwrap(),
            &spec.sce_sys[0].1
        );
        assert_eq!(
            &fs::read(dest.join("sce_sys/nptitle.dat")).unwrap(),
            &spec.sce_sys[1].1
        );
        assert_eq!(
            &fs::read(dest.join("sce_sys/2")).unwrap(),
            &spec.sce_sys[2].1
        );
    }

    fn unpack(pkg: &Pkg, base: &Path) -> Result<()> {
        extract::extract_into(pkg, &pkg.destination(base)?, true, true)
    }

    fn inputs(paths: &[&Path]) -> Inputs {
        Inputs {
            paths: paths.iter().map(|p| p.to_path_buf()).collect(),
            titles: Vec::new(),
            dry_run: false,
            verify: false,
            no_space_check: false,
        }
    }

    fn install_options(tmp: &TempDir) -> Options {
        Options {
            games_dir: Some(tmp.0.join("games")),
            addons_dir: Some(tmp.0.join("addons")),
            ..Options::default()
        }
    }

    /// Plans an install run without extracting anything.
    fn plan_all(paths: &[&Path], options: Options) -> Vec<(String, Action)> {
        let mut pkgs: Vec<Pkg> =
            collect_pkg_paths(&paths.iter().map(|p| p.to_path_buf()).collect::<Vec<_>>())
                .unwrap()
                .iter()
                .map(|path| Pkg::open(path).unwrap())
                .collect();
        install::sort_for_install(&mut pkgs);
        let mut planner = Planner::new(options);
        pkgs.iter()
            .map(|pkg| (install::describe(pkg), planner.plan(pkg).unwrap()))
            .collect()
    }

    /// Offset of the data of entry `id` in a PKG.
    fn entry_offset(data: &[u8], id: u32) -> usize {
        let be32 = |offset: usize| u32::from_be_bytes(data[offset..offset + 4].try_into().unwrap());
        let (table, count) = (be32(0x18) as usize, be32(0x10) as usize);
        (0..count)
            .map(|i| table + i * 32)
            .find(|&entry| be32(entry) == id)
            .map(|entry| be32(entry + 16) as usize)
            .unwrap()
    }

    /// Stores the header digest again after a test changed the header on purpose.
    fn rehash_header(data: &mut [u8]) {
        let digest = crypto::sha256(&data[..0xFE0]);
        data[0xFE0..0x1000].copy_from_slice(&digest);
    }

    fn is_install(action: &Action, dest: &Path) -> bool {
        matches!(action, Action::Install { dest: d, .. } if d == dest)
    }

    #[test]
    fn extracts_game() {
        let tmp = TempDir::new("game");
        let spec = game();
        let path = write_pkg(&tmp.0, "game.pkg", &build(&spec));

        let pkg = Pkg::open(&path).unwrap();
        assert_eq!(pkg.title_id(), "CUSA12345");
        assert_eq!(pkg.kind(), ContentKind::Game);
        unpack(&pkg, &tmp.0.join("out")).unwrap();
        assert_extracted(&spec, &tmp.0.join("out/CUSA12345"));
    }

    #[test]
    fn extracts_patch_and_dlc_to_their_layout() {
        let tmp = TempDir::new("layout");
        let cases = [
            (patch("01.01"), "CUSA12345-patch", "patch.pkg"),
            (
                dlc("EP0001-CUSA12345_00-DLCLABEL00000001"),
                "CUSA12345/DLCLABEL00000001",
                "dlc.pkg",
            ),
        ];
        for (spec, dest, name) in cases {
            let pkg = Pkg::open(&write_pkg(&tmp.0, name, &build(&spec))).unwrap();
            unpack(&pkg, &tmp.0.join("out")).unwrap();
            assert_extracted(&spec, &tmp.0.join("out").join(dest));
        }
    }

    #[test]
    fn rejects_damaged_pkgs() {
        let tmp = TempDir::new("damaged");
        let data = build(&game());

        let truncated = write_pkg(&tmp.0, "truncated.pkg", &data[..data.len() - 1]);
        assert!(Pkg::open(&truncated).is_err());

        let mut bad_magic = data.clone();
        bad_magic[0] = 0;
        assert!(Pkg::open(&write_pkg(&tmp.0, "magic.pkg", &bad_magic)).is_err());

        // Corrupt the whole PFSC container: extraction must fail with an error, not panic,
        // and a fresh install must not leave a directory behind.
        let mut corrupt = data;
        let pfs_offset = u64::from_be_bytes(corrupt[0x410..0x418].try_into().unwrap()) as usize;
        corrupt[pfs_offset + 0x20000..]
            .iter_mut()
            .for_each(|b| *b ^= 0x5A);
        let pkg = Pkg::open(&write_pkg(&tmp.0, "corrupt.pkg", &corrupt)).unwrap();
        assert!(unpack(&pkg, &tmp.0.join("out")).is_err());
        let dest = tmp.0.join("games/CUSA12345");
        assert!(extract::extract_fresh(&pkg, &dest, true, true).is_err());
        assert!(!dest.exists() && !extract::partial_path(&dest).exists());
    }

    #[test]
    fn refuses_to_extract_what_does_not_fit() {
        let tmp = TempDir::new("space");
        let spec = game();
        let pkg = Pkg::open(&write_pkg(&tmp.0, "game.pkg", &build(&spec))).unwrap();
        let dest = tmp.0.join("games/CUSA12345");
        // The game holds about 400 KB of files; pretend that only 100 KB are free.
        space::FAKE_AVAILABLE.set(Some(100_000));

        // The message names the nearest existing folder, not the temporary .partial folder.
        let err = extract::extract_fresh(&pkg, &dest, true, true).unwrap_err();
        let expected = format!("not enough free space in {}:", tmp.0.display());
        assert!(format!("{err:#}").contains(&expected), "{err:#}");
        assert!(!dest.exists() && !extract::partial_path(&dest).exists());
        let err = extract::extract_into(&pkg, &dest, true, true).unwrap_err();
        assert!(
            format!("{err:#}").contains("not enough free space"),
            "{err:#}"
        );
        assert!(!dest.exists(), "nothing may be written");

        // --no-space-check extracts anyway, and with enough space the check passes.
        extract::extract_fresh(&pkg, &dest, true, false).unwrap();
        assert_extracted(&spec, &dest);
        fs::remove_dir_all(&dest).unwrap();
        space::FAKE_AVAILABLE.set(Some(10_000_000));
        extract::extract_fresh(&pkg, &dest, true, true).unwrap();
        assert_extracted(&spec, &dest);

        // Overwriting the same files needs no extra space.
        space::FAKE_AVAILABLE.set(Some(0));
        extract::extract_into(&pkg, &dest, true, true).unwrap();
        space::FAKE_AVAILABLE.set(None);
    }

    #[test]
    fn verifies_intact_pkgs() {
        let tmp = TempDir::new("verify");
        let specs = [
            ("game.pkg", game()),
            ("patch.pkg", patch("01.01")),
            ("dlc.pkg", dlc("EP0001-CUSA12345_00-DLCLABEL00000001")),
        ];
        for (name, spec) in specs {
            let pkg = Pkg::open(&write_pkg(&tmp.0, name, &build(&spec))).unwrap();
            let report = verify::verify(&pkg, true).unwrap();
            let all = ["header", "body", "6 entries", "PFS header", "PFS image"];
            assert_eq!(report.verified, all, "{name}");
            assert!(report.not_stored.is_empty(), "{name}");
        }
    }

    #[test]
    fn verify_finds_damage_that_extraction_cannot() {
        let tmp = TempDir::new("verify-damage");
        let spec = game();
        let Item::File(_, eboot) = &spec.items[0] else {
            unreachable!()
        };
        let open = |name: &str, data: &[u8]| Pkg::open(&write_pkg(&tmp.0, name, data)).unwrap();
        let verify_error = |pkg: &Pkg| format!("{:#}", verify::verify(pkg, true).unwrap_err());

        // One bit of an uncompressed block of eboot.bin: such blocks have no checksum, so the
        // file is extracted without an error, but wrong.
        let data = build_with(&spec, |block, stored| {
            if block == &eboot[..pfs::BLOCK_SIZE] {
                assert_eq!(
                    stored.len(),
                    pfs::BLOCK_SIZE,
                    "eboot.bin is stored uncompressed"
                );
                stored[100] ^= 0x01;
            }
        });
        let pkg = open("block.pkg", &data);
        let out = tmp.0.join("block");
        unpack(&pkg, &out).unwrap();
        assert_ne!(&fs::read(out.join("CUSA12345/eboot.bin")).unwrap(), eboot);
        assert_eq!(
            verify_error(&pkg),
            "PKG is damaged: SHA-256 does not match for PFS image"
        );

        // One bit of license.dat: it is decrypted without an error, but wrong.
        let mut data = build(&spec);
        let license = entry_offset(&data, 0x0400);
        data[license + 5] ^= 0x01;
        let pkg = open("license.pkg", &data);
        let out = tmp.0.join("license");
        unpack(&pkg, &out).unwrap();
        assert_ne!(
            fs::read(out.join("CUSA12345/sce_sys/license.dat")).unwrap(),
            spec.sce_sys[0].1
        );
        assert_eq!(
            verify_error(&pkg),
            "PKG is damaged: SHA-256 does not match for body, license.dat"
        );

        // The header, and the first 64 KiB of the PFS image.
        let mut data = build(&spec);
        data[0x100] ^= 0x01;
        assert!(verify_error(&open("header.pkg", &data)).ends_with("for header"));
        let mut data = build(&spec);
        let pfs_offset = u64::from_be_bytes(data[0x410..0x418].try_into().unwrap()) as usize;
        data[pfs_offset + 0x200] ^= 0x01;
        assert!(verify_error(&open("pfs.pkg", &data)).ends_with("for PFS header"));
    }

    #[test]
    fn verify_skips_digests_that_are_not_stored() {
        let tmp = TempDir::new("verify-unset");
        // DLC PKGs leave the PFS image digest empty.
        let mut data = build(&dlc("EP0001-CUSA12345_00-DLCLABEL00000001"));
        data[0x440..0x460].fill(0);
        rehash_header(&mut data);
        let pkg = Pkg::open(&write_pkg(&tmp.0, "dlc.pkg", &data)).unwrap();
        let report = verify::verify(&pkg, true).unwrap();
        assert_eq!(report.not_stored, ["PFS image"]);
        assert_eq!(
            report.summary(),
            "verified header, body, 6 entries, PFS header; not stored: PFS image"
        );

        // A PKG that stores no digest at all cannot be verified.
        let mut data = build(&game());
        let digests = entry_offset(&data, 0x0001);
        data[digests..digests + 7 * 32].fill(0);
        for field in [0x160, 0x440, 0x460, 0xFE0] {
            data[field..field + 32].fill(0);
        }
        let pkg = Pkg::open(&write_pkg(&tmp.0, "none.pkg", &data)).unwrap();
        let err = verify::verify(&pkg, true).unwrap_err();
        assert!(format!("{err:#}").contains("stores no digests"), "{err:#}");
    }

    #[test]
    fn verify_option_stops_damaged_pkgs_before_extraction() {
        let tmp = TempDir::new("verify-option");
        let spec = game();
        let intact = write_pkg(&tmp.0, "intact.pkg", &build(&spec));
        let mut data = build(&spec);
        let license = entry_offset(&data, 0x0400);
        data[license + 5] ^= 0x01;
        let damaged = write_pkg(&tmp.0, "damaged.pkg", &data);

        let run_verified = |pkg: &Path, out: &str| {
            let mut inputs = inputs(&[pkg]);
            inputs.verify = true;
            run(&inputs, Mode::Extract(tmp.0.join(out)), true)
        };
        assert!(run_verified(&intact, "intact"));
        assert_extracted(&spec, &tmp.0.join("intact/CUSA12345"));
        assert!(!run_verified(&damaged, "damaged"));
        assert!(!tmp.0.join("damaged").exists(), "nothing may be written");
    }

    #[test]
    fn rejects_pkgs_without_a_usable_category() {
        let tmp = TempDir::new("category");
        let open = |name: &str, data: &[u8]| Pkg::open(&write_pkg(&tmp.0, name, data));
        let error = |name: &str, data: &[u8]| format!("{:#}", open(name, data).err().unwrap());

        // Found in a real DLC: damaged table offsets in param.sfo. This used to make the DLC
        // a game, which `install --overwrite` then extracted over the installed game.
        let mut data = build(&dlc("EP0001-CUSA12345_00-DLCLABEL00000001"));
        let sfo = entry_offset(&data, 0x1000);
        data[sfo + 0x08] ^= 0xFF;
        data[sfo + 0x0C] ^= 0xFF;
        assert!(error("sfo.pkg", &data).contains("param.sfo"));

        // No category, or one that is not a game, patch or DLC: refuse instead of guessing.
        for (name, category) in [("none.pkg", ""), ("savedata.pkg", "sd")] {
            let data = build(&spec(GAME_ID, 0, category, "01.00"));
            assert!(error(name, &data).contains("CATEGORY"), "{name}");
        }

        // Every application category is a game, and a gp category is a patch even without
        // the patch content flags.
        let big_app = build(&spec(GAME_ID, 0, "gdc", "01.00"));
        assert_eq!(open("gdc.pkg", &big_app).unwrap().kind(), ContentKind::Game);
        let patch = build(&spec(GAME_ID, 0, "gp", "01.01"));
        assert_eq!(open("gp.pkg", &patch).unwrap().kind(), ContentKind::Patch);
    }

    #[test]
    fn rejects_blocks_that_inflate_to_the_wrong_size() {
        // Damaged deflate data often still inflates without error, but not to exactly 64 KiB.
        // A longer stream used to be cut off after 64 KiB and a shorter one padded with zeros,
        // so the PKG extracted "successfully" with a wrong file.
        let tmp = TempDir::new("block-size");
        let spec = game();
        // The first block of data/text.txt, which repeats "hello world\n".
        let is_text = |block: &[u8]| block.starts_with(b"hello world\n");
        // Turns the plaintext of the block into the damaged zlib stream stored for it.
        type Damage = fn(&[u8]) -> Vec<u8>;
        let cases: [(&str, Damage); 3] = [
            ("longer", |block| zlib(&[block, b"!"].concat())),
            ("shorter", |block| zlib(&block[..block.len() - 1])),
            ("checksum", |block| {
                let mut stream = zlib(block);
                *stream.last_mut().unwrap() ^= 0x01;
                stream
            }),
        ];
        for (name, damage) in cases {
            let data = build_with(&spec, |block, stream| {
                if is_text(block) {
                    *stream = damage(block);
                }
            });
            let pkg = Pkg::open(&write_pkg(&tmp.0, &format!("{name}.pkg"), &data)).unwrap();
            let err = unpack(&pkg, &tmp.0.join(name)).unwrap_err();
            assert!(
                format!("{err:#}").contains("data/text.txt"),
                "{name}: {err:#}"
            );
        }
    }

    #[test]
    fn collects_pkgs_from_directories() {
        let tmp = TempDir::new("collect");
        fs::create_dir_all(tmp.0.join("a/b c")).unwrap();
        for name in ["a/one.pkg", "a/b c/two.PKG", "a/notes.txt", "three.pkg"] {
            fs::write(tmp.0.join(name), b"x").unwrap();
        }
        let found = collect_pkg_paths(&[
            tmp.0.join("a"),
            tmp.0.join("three.pkg"),
            tmp.0.join("a/one.pkg"),
        ])
        .unwrap();
        assert_eq!(
            found,
            [
                tmp.0.join("a/b c/two.PKG"),
                tmp.0.join("a/one.pkg"),
                tmp.0.join("three.pkg")
            ]
        );
    }

    #[test]
    fn install_orders_game_patch_and_dlc_and_skips_foreign_dlc() {
        let tmp = TempDir::new("install");
        let input = tmp.0.join("input");
        let (game_spec, patch_spec) = (game(), patch("01.07"));
        let dlc_spec = dlc("EP0001-CUSA12345_00-DLCLABEL00000001");
        // Written in "wrong" order and nested; DLC of a game that is not installed.
        write_pkg(&input.join("dlc"), "a-dlc.pkg", &build(&dlc_spec));
        write_pkg(
            &input.join("dlc"),
            "foreign.pkg",
            &build(&dlc("UP0000-CUSA99999_00-OTHERDLC00000001")),
        );
        write_pkg(&input, "b-patch.pkg", &build(&patch_spec));
        write_pkg(&input, "c-game.pkg", &build(&game_spec));

        let options = install_options(&tmp);
        let plan = plan_all(&[&input], options.clone());
        let games = tmp.0.join("games");
        assert!(plan[0].0.starts_with("game") && is_install(&plan[0].1, &games.join("CUSA12345")));
        assert!(
            plan[1].0.starts_with("patch")
                && is_install(&plan[1].1, &games.join("CUSA12345-patch"))
        );
        assert!(is_install(
            &plan[2].1,
            &tmp.0.join("addons/CUSA12345/DLCLABEL00000001")
        ));
        assert!(
            matches!(&plan[3].1, Action::Skip(reason) if reason.contains("CUSA99999 is not installed"))
        );

        assert!(run(
            &inputs(&[&input]),
            Mode::Install(options.clone()),
            true
        ));
        assert_extracted(&game_spec, &games.join("CUSA12345"));
        assert_extracted(&patch_spec, &games.join("CUSA12345-patch"));
        assert_extracted(&dlc_spec, &tmp.0.join("addons/CUSA12345/DLCLABEL00000001"));
        assert!(!tmp.0.join("addons/CUSA99999").exists());

        // A second run finds everything installed.
        let plan = plan_all(&[&input], options.clone());
        assert!(
            plan.iter()
                .all(|(_, action)| matches!(action, Action::Skip(_))),
            "{plan:?}"
        );

        // --overwrite reinstalls everything except the foreign DLC.
        let overwrite = Options {
            overwrite: true,
            ..options
        };
        let plan = plan_all(&[&input], overwrite);
        assert_eq!(
            plan.iter()
                .filter(|(_, a)| matches!(a, Action::Install { fresh: false, .. }))
                .count(),
            3
        );
    }

    #[test]
    fn install_names_the_pkg_that_is_used_for_duplicates() {
        // Two PKGs of the same game, patch or DLC print the same description, so the reason
        // for skipping must say which file is skipped and which one is used.
        let tmp = TempDir::new("duplicates");
        let input = tmp.0.join("input");
        let dlc_spec = || dlc("EP0001-CUSA12345_00-DLCLABEL00000001");
        for (name, spec) in [
            ("game-a.pkg", game()),
            ("game-b.pkg", game()),
            ("patch-a.pkg", patch("01.01")),
            ("patch-b.pkg", patch("01.01")),
            ("dlc-a.pkg", dlc_spec()),
            ("dlc-b.pkg", dlc_spec()),
        ] {
            write_pkg(&input, name, &build(&spec));
        }
        let plan = plan_all(&[&input], install_options(&tmp));
        let reasons: Vec<_> = plan
            .iter()
            .filter_map(|(_, action)| match action {
                Action::Skip(reason) => Some(reason.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(
            reasons,
            [
                "game-b.pkg is not used, game-a.pkg comes first for this game",
                "patch-b.pkg is not used, patch-a.pkg is the newest patch for this game",
                "dlc-b.pkg is not used, dlc-a.pkg contains the same DLC",
            ]
        );
    }

    #[test]
    fn install_patch_rules() {
        let tmp = TempDir::new("patches");
        let input = tmp.0.join("input");
        let old = write_pkg(&input, "old.pkg", &build(&patch("01.02")));
        let new = write_pkg(&input, "new.pkg", &build(&patch("01.07")));
        let options = install_options(&tmp);

        // Without the game the patches are skipped, unless the base check is off.
        let plan = plan_all(&[&old], options.clone());
        assert!(matches!(&plan[0].1, Action::Skip(reason) if reason.contains("not installed")));
        let no_check = Options {
            no_base_check: true,
            ..options.clone()
        };
        assert!(is_install(
            &plan_all(&[&old], no_check)[0].1,
            &tmp.0.join("games/CUSA12345-patch")
        ));

        // The game installed in a subdirectory is found, the patch goes next to it.
        let nested = tmp.0.join("games/ps4/CUSA12345");
        unpack(
            &Pkg::open(&write_pkg(&tmp.0, "game.pkg", &build(&game()))).unwrap(),
            &tmp.0.join("games/ps4"),
        )
        .unwrap();
        let plan = plan_all(&[&input], options.clone());
        assert_eq!(plan[0].0, "patch CUSA12345 01.07");
        assert!(is_install(
            &plan[0].1,
            &nested.with_file_name("CUSA12345-patch")
        ));
        assert!(matches!(&plan[1].1, Action::Skip(reason)
            if reason.ends_with("is the newest patch for this game")));

        // Once 01.07 is installed, 01.02 and 01.07 are not newer.
        unpack(&Pkg::open(&new).unwrap(), &tmp.0.join("games/ps4")).unwrap();
        for pkg in [&old, &new] {
            let plan = plan_all(&[pkg], options.clone());
            assert!(
                matches!(&plan[0].1, Action::Skip(reason) if reason.contains("01.07 is already installed")),
                "{plan:?}"
            );
        }

        // --merge-patch targets the game folder.
        let merge = Options {
            merge_patch: true,
            overwrite: true,
            ..options
        };
        assert!(is_install(&plan_all(&[&new], merge)[0].1, &nested));
    }

    #[test]
    fn dry_run_and_title_filter_extract_nothing() {
        let tmp = TempDir::new("dryrun");
        let path = write_pkg(&tmp.0, "game.pkg", &build(&game()));
        let out = tmp.0.join("out");
        let mut dry = inputs(&[&path]);
        dry.dry_run = true;
        assert!(run(&dry, Mode::Extract(out.clone()), true));
        let mut other_title = inputs(&[&path]);
        other_title.titles = vec!["CUSA00001".into()];
        assert!(run(&other_title, Mode::Extract(out.clone()), true));
        assert!(!out.exists());
    }
}
