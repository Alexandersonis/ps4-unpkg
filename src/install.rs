// SPDX-License-Identifier: GPL-2.0-or-later

//! Decides where each PKG goes and whether it should be installed at all.

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Result, bail};

use crate::pkg::{ContentKind, Pkg};
use crate::psf::Psf;

/// How deep below the games directory an installed game is searched for.
const GAME_SEARCH_DEPTH: usize = 3;

#[derive(Debug, Default, Clone)]
pub struct Options {
    pub games_dir: Option<PathBuf>,
    pub addons_dir: Option<PathBuf>,
    /// Install patches into the game folder instead of `<TITLE_ID>-patch`.
    pub merge_patch: bool,
    /// Reinstall content that is already installed, and patches that are not newer.
    pub overwrite: bool,
    /// Install patches and DLC even if their game is not installed.
    pub no_base_check: bool,
}

#[derive(Debug, PartialEq)]
pub enum Action {
    /// Extract to `dest`. `fresh` means `dest` does not exist yet.
    Install {
        dest: PathBuf,
        fresh: bool,
    },
    Skip(String),
}

/// An application version like `01.07`, compared numerically part by part.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version(Vec<u32>);

impl Version {
    pub fn parse(text: &str) -> Option<Self> {
        let parts: Option<Vec<u32>> = text.trim().split('.').map(|p| p.parse().ok()).collect();
        parts.filter(|parts| !parts.is_empty()).map(Self)
    }

    fn of_pkg(pkg: &Pkg) -> Option<Self> {
        pkg.sfo.get_str("APP_VER").and_then(Self::parse)
    }

    /// Version of the content installed in `dir`, from its `sce_sys/param.sfo`.
    fn of_dir(dir: &Path) -> Option<Self> {
        let data = fs::read(dir.join("sce_sys/param.sfo")).ok()?;
        Psf::parse(&data)
            .ok()?
            .get_str("APP_VER")
            .and_then(Self::parse)
    }
}

impl std::fmt::Display for Version {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let parts: Vec<String> = self.0.iter().map(|p| format!("{p:02}")).collect();
        f.write_str(&parts.join("."))
    }
}

/// Short human readable description, e.g. `patch CUSA00004 01.07`.
pub fn describe(pkg: &Pkg) -> String {
    let version = Version::of_pkg(pkg)
        .map(|v| format!(" {v}"))
        .unwrap_or_default();
    match pkg.kind() {
        ContentKind::Game => format!("game  {}{version}", pkg.title_id()),
        ContentKind::Patch => format!("patch {}{version}", pkg.title_id()),
        ContentKind::Dlc { label } => format!("dlc   {}/{label}", pkg.title_id()),
    }
}

fn kind_rank(kind: &ContentKind) -> u8 {
    match kind {
        ContentKind::Game => 0,
        ContentKind::Patch => 1,
        ContentKind::Dlc { .. } => 2,
    }
}

/// Orders PKGs so that games come before their patches and DLC, and the newest patch of a
/// title comes first.
pub fn sort_for_install(pkgs: &mut [Pkg]) {
    pkgs.sort_by(|a, b| {
        kind_rank(&a.kind())
            .cmp(&kind_rank(&b.kind()))
            .then_with(|| a.title_id().cmp(&b.title_id()))
            .then_with(|| match a.kind() {
                ContentKind::Patch => Version::of_pkg(b).cmp(&Version::of_pkg(a)),
                _ => Ordering::Equal,
            })
            .then_with(|| a.path.cmp(&b.path))
    });
}

fn is_game_dir(dir: &Path) -> bool {
    dir.join("sce_sys/param.sfo").is_file() && dir.join("eboot.bin").is_file()
}

/// Finds an installed game: `<games_dir>/<TITLE_ID>` or a `<TITLE_ID>` folder a few levels
/// below the games directory.
pub fn find_game(games_dir: &Path, title_id: &str) -> Option<PathBuf> {
    fn search(dir: &Path, title_id: &str, depth: usize) -> Option<PathBuf> {
        let mut subdirs: Vec<PathBuf> = fs::read_dir(dir)
            .ok()?
            .filter_map(|entry| entry.ok())
            .filter(|entry| entry.file_type().is_ok_and(|t| t.is_dir()))
            .map(|entry| entry.path())
            .collect();
        subdirs.sort();
        if let Some(found) = subdirs
            .iter()
            .find(|dir| dir.file_name().is_some_and(|n| n == title_id) && is_game_dir(dir))
        {
            return Some(found.clone());
        }
        if depth == 0 {
            return None;
        }
        subdirs
            .iter()
            .filter(|dir| !dir.extension().is_some_and(|ext| ext == "partial"))
            .find_map(|dir| search(dir, title_id, depth - 1))
    }
    search(games_dir, title_id, GAME_SEARCH_DEPTH)
}

/// Where `extract` puts a PKG: the plain layout below `base`, overwriting what is there.
pub fn plan_extract(pkg: &Pkg, base: &Path) -> Result<Action> {
    let dest = pkg.destination(base)?;
    Ok(Action::Install {
        fresh: !dest.exists(),
        dest,
    })
}

/// Plans `install` for PKGs sorted with [`sort_for_install`].
pub struct Planner {
    options: Options,
    /// Games installed during this run: title ID to folder and version.
    planned_games: HashMap<String, (PathBuf, Option<Version>)>,
    /// Patch titles and DLC content IDs already handled during this run.
    seen: HashSet<String>,
}

impl Planner {
    pub fn new(options: Options) -> Self {
        Self {
            options,
            planned_games: HashMap::new(),
            seen: HashSet::new(),
        }
    }

    fn games_dir(&self) -> Result<&Path> {
        match &self.options.games_dir {
            Some(dir) => Ok(dir),
            None => bail!("needs --games-dir or PS4_UNPKG_GAMES_DIR"),
        }
    }

    /// The installed (or about to be installed) game folder of a title.
    fn game_folder(&self, title_id: &str) -> Result<Option<(PathBuf, Option<Version>)>> {
        if let Some(planned) = self.planned_games.get(title_id) {
            return Ok(Some(planned.clone()));
        }
        Ok(find_game(self.games_dir()?, title_id).map(|dir| {
            let version = Version::of_dir(&dir);
            (dir, version)
        }))
    }

    pub fn plan(&mut self, pkg: &Pkg) -> Result<Action> {
        let title_id = pkg.title_id();
        let version = Version::of_pkg(pkg);
        let overwrite = self.options.overwrite;

        match pkg.kind() {
            ContentKind::Game => {
                if !self.seen.insert(format!("game {title_id}")) {
                    return Ok(Action::Skip(format!(
                        "another PKG of game {title_id} comes first"
                    )));
                }
                let existing = find_game(self.games_dir()?, &title_id);
                let dest = existing
                    .clone()
                    .unwrap_or_else(|| self.options.games_dir.as_ref().unwrap().join(&title_id));
                self.planned_games
                    .insert(title_id.clone(), (dest.clone(), version));
                match existing {
                    Some(dir) if !overwrite => Ok(Action::Skip(format!(
                        "already installed at {} (use --overwrite to reinstall)",
                        dir.display()
                    ))),
                    _ => Ok(Action::Install {
                        fresh: !dest.exists(),
                        dest,
                    }),
                }
            }

            ContentKind::Patch => {
                if !self.seen.insert(format!("patch {title_id}")) {
                    return Ok(Action::Skip(format!(
                        "a newer patch for {title_id} is installed in this run"
                    )));
                }
                let (game_dir, game_version) = match self.game_folder(&title_id)? {
                    Some(found) => found,
                    None if self.options.no_base_check => (self.games_dir()?.join(&title_id), None),
                    None => {
                        return Ok(Action::Skip(format!(
                            "game {title_id} is not installed (install it first or use --no-base-check)"
                        )));
                    }
                };
                let dest = if self.options.merge_patch {
                    game_dir.clone()
                } else {
                    game_dir.with_file_name(format!("{title_id}-patch"))
                };
                let installed = [game_version, Version::of_dir(&dest)]
                    .into_iter()
                    .flatten()
                    .max();
                if let (Some(installed), Some(version)) = (&installed, &version)
                    && version <= installed
                    && !overwrite
                {
                    return Ok(Action::Skip(format!(
                        "version {installed} is already installed, this patch is {version} (use --overwrite to install anyway)"
                    )));
                }
                Ok(Action::Install {
                    fresh: !dest.exists(),
                    dest,
                })
            }

            ContentKind::Dlc { label } => {
                if !self.seen.insert(format!("dlc {}", pkg.content_id())) {
                    return Ok(Action::Skip(
                        "another PKG of this DLC comes first".to_owned(),
                    ));
                }
                let Some(addons_dir) = &self.options.addons_dir else {
                    bail!("DLC needs --addons-dir or PS4_UNPKG_ADDONS_DIR");
                };
                let dest = pkg.destination(addons_dir)?;
                if !self.options.no_base_check && self.game_folder(&title_id)?.is_none() {
                    return Ok(Action::Skip(format!(
                        "game {title_id} is not installed (use --no-base-check to install the DLC anyway)"
                    )));
                }
                if dest.exists() && !overwrite {
                    return Ok(Action::Skip(format!(
                        "DLC {label} is already installed (use --overwrite to reinstall)"
                    )));
                }
                Ok(Action::Install {
                    fresh: !dest.exists(),
                    dest,
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_compare_numerically() {
        let v = |s| Version::parse(s).unwrap();
        assert!(v("01.07") > v("01.00"));
        assert!(v("1.10") > v("1.9"));
        assert_eq!(v("01.07"), v("1.7"));
        assert_eq!(v("1.7").to_string(), "01.07");
        assert_eq!(Version::parse("abc"), None);
        assert_eq!(Version::parse(""), None);
    }
}
