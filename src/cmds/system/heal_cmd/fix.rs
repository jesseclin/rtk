//! Bounds the one argument a repair may change.
//!
//! The replacement comes from a model that reads untrusted error text, so it is
//! taken to be hostile: a flag must be a near-identical spelling of the one the
//! user wrote, and a path must be one that is already inside the directory.

// Not called until the repair flow uses these checks.
#![cfg_attr(not(test), allow(dead_code))]

use super::safety::is_forbidden;
use crate::core::arg_tokenizer::{TokenKind, tokenize};
use ignore::WalkBuilder;
use std::path::{Component, Path};

/// Long flags a repair may not produce, in full or abbreviated: git and the GNU
/// tools accept `--forc` for `--force`. They write, delete or run a program.
const REJECTED_LONG: &[&str] = &[
    "--copy",
    "--delete",
    "--ext-diff",
    "--force",
    "--hard",
    "--hostname-bin",
    "--move",
    "--output",
    "--pre",
];

/// The only flags a repair may give `git branch`. Many of its others write:
/// `--edit` is read as `--edit-description`, which runs the editor.
const BRANCH_FLAGS: &[&str] = &[
    "--abbrev",
    "--all",
    "--color",
    "--column",
    "--contains",
    "--format",
    "--ignore-case",
    "--list",
    "--merged",
    "--no-abbrev",
    "--no-color",
    "--no-column",
    "--no-contains",
    "--no-merged",
    "--points-at",
    "--remotes",
    "--show-current",
    "--sort",
    "--verbose",
];

/// Those of [`BRANCH_FLAGS`] that read a name given to `git branch`. Beside any
/// other, the name is that of a branch to create.
const BRANCH_FLAGS_TAKING_A_NAME: &[&str] = &[
    "--contains",
    "--list",
    "--merged",
    "--no-contains",
    "--no-merged",
    "--points-at",
];

/// The single-dash words a repair may produce: `find` predicates that only
/// select or print. Any other single-dash argument is a cluster of short flags
/// (`-av` to `-aD` would delete branches), which never changes.
const FIND_PREDICATES: &[&str] = &[
    "-amin",
    "-and",
    "-anewer",
    "-atime",
    "-cmin",
    "-cnewer",
    "-ctime",
    "-daystart",
    "-depth",
    "-empty",
    "-executable",
    "-false",
    "-follow",
    "-group",
    "-ilname",
    "-iname",
    "-inum",
    "-ipath",
    "-iregex",
    "-links",
    "-lname",
    "-ls",
    "-maxdepth",
    "-mindepth",
    "-mmin",
    "-mount",
    "-mtime",
    "-name",
    "-newer",
    "-nogroup",
    "-not",
    "-nouser",
    "-nowarn",
    "-or",
    "-path",
    "-perm",
    "-print",
    "-print0",
    "-printf",
    "-prune",
    "-readable",
    "-regex",
    "-regextype",
    "-samefile",
    "-size",
    "-true",
    "-type",
    "-warn",
    "-writable",
    "-xdev",
    "-xtype",
];

const MAX_DEPTH: usize = 8;
const MAX_ENTRIES: usize = 20_000;
const MAX_CANDIDATES: usize = 10;
const MAX_DISTANCE: usize = 2;
/// Shorter file names are too alike for a distance to mean anything.
const MIN_FUZZY_NAME: usize = 3;

/// Whether `new` is an acceptable respelling of the flag `old` in the command
/// `argv`.
pub fn valid_flag(argv: &[String], old: &str, new: &str) -> bool {
    let (Some((dashes, name, value)), Some((new_dashes, new_name, new_value))) =
        (split_flag(old), split_flag(new))
    else {
        return false;
    };
    if dashes != new_dashes || value != new_value || is_forbidden(new) {
        return false;
    }
    let flag = &new[..dashes + new_name.len()];
    let program = argv
        .first()
        .and_then(|arg| Path::new(arg).file_name()?.to_str());
    let safe = if dashes == 1 {
        program == Some("find") && FIND_PREDICATES.contains(&flag)
    } else {
        !REJECTED_LONG.iter().any(|long| long.starts_with(flag))
    };
    let allowed = match (program, argv.get(1).map(String::as_str)) {
        (Some("git"), Some("branch")) => valid_branch_flag(&argv[2..], flag),
        _ => true,
    };
    safe && allowed && (1..=MAX_DISTANCE).contains(&distance(name, new_name))
}

/// Whether `git branch` with the arguments `args` may gain `flag`.
fn valid_branch_flag(args: &[String], flag: &str) -> bool {
    let named = tokenize(args)
        .iter()
        .any(|token| token.kind == TokenKind::Positional);
    let flags = if named {
        BRANCH_FLAGS_TAKING_A_NAME
    } else {
        BRANCH_FLAGS
    };
    flags.contains(&flag)
}

/// Dash count, name and `=value` of a flag with a name of two or more
/// characters.
fn split_flag(flag: &str) -> Option<(usize, &str, Option<&str>)> {
    let (head, value) = match flag.split_once('=') {
        Some((head, value)) => (head, Some(value)),
        None => (flag, None),
    };
    let name = head.trim_start_matches('-');
    let dashes = head.len() - name.len();
    let plain = name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    ((1..=2).contains(&dashes) && name.len() >= 2 && plain).then_some((dashes, name, value))
}

/// Paths under `cwd` that `missing` may have been meant to name, closest first,
/// relative to `cwd`.
///
/// Hidden and ignored files and symlinks are never offered, nor is a path that
/// `denied` rejects once joined to `cwd`.
pub fn path_candidates(cwd: &Path, missing: &str, denied: &dyn Fn(&Path) -> bool) -> Vec<String> {
    let missing = Path::new(missing);
    let stays_inside = missing
        .components()
        .all(|c| matches!(c, Component::Normal(_) | Component::CurDir));
    let Some(wanted) = missing.file_name().and_then(|n| n.to_str()) else {
        return Vec::new();
    };
    if !stays_inside {
        return Vec::new();
    }

    // Symlinks are not followed, so everything walked is really inside `cwd`.
    let walk = WalkBuilder::new(cwd)
        .require_git(false)
        .max_depth(Some(MAX_DEPTH))
        .sort_by_file_name(Ord::cmp)
        .build();

    let mut found: Vec<(usize, String)> = walk
        .take(MAX_ENTRIES)
        .filter_map(Result::ok)
        .filter(|entry| {
            // A symlink is neither: it may open anything, anywhere.
            entry.depth() > 0 && entry.file_type().is_some_and(|t| t.is_file() || t.is_dir())
        })
        .filter_map(|entry| {
            let distance = name_distance(wanted, entry.file_name().to_str()?)?;
            let relative = entry.path().strip_prefix(cwd).ok()?;
            let parts: Option<Vec<&str>> = relative.iter().map(|part| part.to_str()).collect();
            let candidate = parts?.join("/");
            let usable = !candidate.starts_with('-')
                && !candidate.chars().any(char::is_control)
                && !denied(&cwd.join(relative));
            usable.then_some((distance, candidate))
        })
        .collect();

    found.sort();
    found.truncate(MAX_CANDIDATES);
    found.into_iter().map(|(_, candidate)| candidate).collect()
}

/// How far a file name is from the wanted one; `None` when too far to offer.
fn name_distance(wanted: &str, name: &str) -> Option<usize> {
    if name == wanted {
        return Some(0);
    }
    let long_enough = |s: &str| s.chars().count() >= MIN_FUZZY_NAME;
    if !long_enough(wanted) || !long_enough(name) {
        return None;
    }
    Some(distance(wanted, name)).filter(|d| *d <= MAX_DISTANCE)
}

/// Levenshtein distance, in characters.
fn distance(a: &str, b: &str) -> usize {
    let b: Vec<char> = b.chars().collect();
    let mut row: Vec<usize> = (0..=b.len()).collect();
    for (i, a_char) in a.chars().enumerate() {
        let mut diagonal = row[0];
        row[0] = i + 1;
        for (j, b_char) in b.iter().enumerate() {
            let substituted = diagonal + usize::from(a_char != *b_char);
            diagonal = row[j + 1];
            row[j + 1] = substituted.min(row[j] + 1).min(diagonal + 1);
        }
    }
    row[b.len()]
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use tempfile::TempDir;

    fn tree() -> TempDir {
        let dir = tempfile::tempdir().expect("temp dir");
        let root = dir.path();
        // Marks a repository root, so no .gitignore above the temp dir applies.
        for sub in [".git", "src", "docs"] {
            fs::create_dir(root.join(sub)).expect("mkdir");
        }
        fs::write(root.join(".gitignore"), ".env\nzq_secret.key\n").expect("write");
        for file in [".env", "zq_secret.key", "docs/config.toml"] {
            fs::write(root.join(file), "x").expect("write");
        }
        dir
    }

    fn argv(cmd: &str) -> Vec<String> {
        cmd.split_whitespace().map(String::from).collect()
    }

    /// `valid_flag` for a repair of `old` in the command `cmd`.
    fn flag_in(cmd: &str, old: &str, new: &str) -> bool {
        valid_flag(&argv(cmd), old, new)
    }

    fn find(cwd: &Path, missing: &str) -> Vec<String> {
        path_candidates(cwd, missing, &|_| false)
    }

    #[test]
    fn accepts_a_near_identical_flag() {
        assert!(flag_in("git log --onelin", "--onelin", "--oneline"));
        assert!(flag_in("git diff --stta", "--stta", "--stat"));
        assert!(flag_in("ls --colr=never", "--colr=never", "--color=never"));
        assert!(flag_in("find . -nmae x", "-nmae", "-name"));
    }

    #[test]
    fn rejects_any_other_flag_change() {
        for (old, new) in [
            ("--colr=never", "--color=always"),
            ("--colr", "--color=always"),
            ("--colr=never", "--color"),
            ("--onelin", "--all"),
            ("--onelin", "--oneline -p"),
            ("--ab", "--ab c"),
            ("--stat", "--stat;x"),
            ("--stat", "--stat\n"),
            ("--stat", "--stat"),
            ("--pr", "--pre"),
            ("-x", "-d"),
            ("--x", "--ad"),
            ("--onelin", "oneline"),
            ("--onelin", "-oneline"),
            ("---stat", "---stats"),
            ("--", "--ab"),
            ("", ""),
        ] {
            for cmd in ["git log", "find .", "rg x"] {
                assert!(!flag_in(cmd, old, new), "{cmd}: {old:?} -> {new:?}");
            }
        }
    }

    #[test]
    fn rejects_flags_that_write_delete_or_run() {
        for (old, new) in [
            ("--delet", "--delete"),
            ("--hrad", "--hard"),
            ("--outptu=x", "--output=x"),
            ("--per=sh", "--pre=sh"),
            ("-delet", "-delete"),
            ("-exce", "-exec"),
            // git and the GNU tools accept an abbreviated long flag.
            ("--forze", "--forc"),
            ("--dellte", "--delet"),
            ("--outptu=x", "--outpu=x"),
            ("--mvoe", "--mov"),
            ("--cpy", "--cop"),
            // These run external programs.
            ("--ext-dif", "--ext-diff"),
            ("--ext-dif=x", "--ext-diff=x"),
            ("--exr-di", "--ext-di"),
            ("--hostnme-bin", "--hostname-bin"),
            ("--hostnme-bin=x", "--hostname-bin=x"),
            ("--hostnme", "--hostname"),
        ] {
            for cmd in ["git log", "find .", "rg x"] {
                assert!(!flag_in(cmd, old, new), "{cmd}: {old:?} -> {new:?}");
            }
        }
    }

    #[test]
    fn never_changes_a_cluster_of_short_flags() {
        for (old, new) in [
            ("-av", "-aD"),
            ("-av", "-dv"),
            ("-vv", "-Mv"),
            ("-rn", "-rf"),
        ] {
            for cmd in ["git log", "find .", "rg x"] {
                assert!(!flag_in(cmd, old, new), "{cmd}: {old:?} -> {new:?}");
            }
        }
    }

    #[test]
    fn git_branch_only_gains_a_flag_that_lists() {
        for (old, new) in [
            ("--lsit", "--edit"),
            ("--lsit", "--list-"),
            ("--trak", "--track"),
            ("--set-upstream-t=x", "--set-upstream-to=x"),
            ("--unset-upstrea", "--unset-upstream"),
            ("--create-reflo", "--create-reflog"),
            ("--quie", "--quiet"),
        ] {
            let cmd = format!("git branch {old}");
            assert!(!flag_in(&cmd, old, new), "{old:?} -> {new:?}");
        }
        for (old, new) in [
            ("--lsit", "--list"),
            ("--verbos", "--verbose"),
            ("--srot=refname", "--sort=refname"),
        ] {
            let cmd = format!("git branch -a {old}");
            assert!(flag_in(&cmd, old, new), "{old:?} -> {new:?}");
        }
    }

    #[test]
    fn git_branch_with_a_name_only_gains_a_flag_that_reads_it() {
        for cmd in [
            "git branch --verbos newname",
            "git branch newname --verbos",
            "git branch --verbos -- newname",
        ] {
            assert!(!flag_in(cmd, "--verbos", "--verbose"), "{cmd}");
        }
        for (old, new) in [
            ("--lsit", "--list"),
            ("--contans", "--contains"),
            ("--no-contans", "--no-contains"),
            ("--mreged", "--merged"),
            ("--no-mreged", "--no-merged"),
            ("--points-a", "--points-at"),
        ] {
            let cmd = format!("git branch {old} abc");
            assert!(flag_in(&cmd, old, new), "{old:?} -> {new:?}");
        }
    }

    #[test]
    fn only_find_gains_a_single_dash_predicate() {
        assert!(flag_in("/usr/bin/find . -nmae x", "-nmae", "-name"));
        for cmd in ["git log -nmae", "git branch -nmae", "grep -nmae x"] {
            assert!(!flag_in(cmd, "-nmae", "-name"), "{cmd}");
        }
        assert!(!valid_flag(&[], "-nmae", "-name"));
    }

    #[test]
    fn offers_a_near_or_same_name() {
        let dir = tree();
        assert_eq!(find(dir.path(), "srcc"), ["src"]);
        assert_eq!(find(dir.path(), "config.toml"), ["docs/config.toml"]);
        assert_eq!(find(dir.path(), "docs/confg.toml"), ["docs/config.toml"]);
    }

    #[test]
    fn never_offers_hidden_or_ignored_files() {
        let dir = tree();
        assert!(find(dir.path(), ".envv").is_empty());
        assert!(find(dir.path(), "zq_secret.ke").is_empty());
        assert!(find(dir.path(), "zq_secret.key").is_empty());
    }

    #[test]
    fn honours_ignore_rules_above_the_cwd() {
        let dir = tree();
        let sub = dir.path().join("docs");
        fs::write(sub.join("zq_secret.key"), "x").expect("write");
        fs::write(sub.join("zq_public.key"), "x").expect("write");
        assert!(find(&sub, "zq_secret.key").is_empty());
        assert_eq!(find(&sub, "zq_public.ke"), ["zq_public.key"]);
    }

    #[test]
    fn refuses_a_path_leading_out_of_the_cwd() {
        let dir = tree();
        let sub = dir.path().join("src");
        for missing in [
            "/etc/passwdx",
            "../x",
            "../config.toml",
            "a/../src",
            "",
            ".",
        ] {
            assert!(find(&sub, missing).is_empty(), "{missing:?}");
        }
    }

    #[test]
    fn asks_about_the_path_as_it_will_be_opened() {
        let dir = tree();
        let denied = dir.path().join("docs/config.toml");
        let asked = |path: &Path| path == denied;
        assert!(path_candidates(dir.path(), "config.toml", &asked).is_empty());
        assert!(path_candidates(dir.path(), "srcc", &|_| true).is_empty());
    }

    #[test]
    fn never_offers_what_reads_as_a_flag_or_holds_control_characters() {
        let dir = tree();
        fs::write(dir.path().join("-zqf"), "x").expect("write");
        assert!(find(dir.path(), "zqf").is_empty());
        #[cfg(unix)]
        {
            fs::write(dir.path().join("zq\nf"), "x").expect("write");
            assert!(find(dir.path(), "zqf").is_empty());
        }
    }

    #[cfg(unix)]
    #[test]
    fn never_offers_or_follows_a_symlink() {
        use std::os::unix::fs::symlink;
        let outside = tempfile::tempdir().expect("temp dir");
        fs::write(outside.path().join("zq_outside.txt"), "x").expect("write");
        let dir = tree();
        let root = dir.path();
        symlink(outside.path(), root.join("zq_dir")).expect("symlink");
        symlink(outside.path().join("zq_outside.txt"), root.join("zq_file")).expect("symlink");
        // Inside the cwd, but it opens an ignored file.
        symlink(root.join("zq_secret.key"), root.join("zq_link")).expect("symlink");
        for missing in ["zq_dir", "zq_file", "zq_link", "zq_outside.txt"] {
            assert!(find(root, missing).is_empty(), "{missing}");
        }
    }

    #[test]
    fn offers_at_most_ten_closest_first() {
        let dir = tree();
        let names: Vec<PathBuf> = (0..12)
            .map(|i| dir.path().join(format!("d{i:02}")))
            .collect();
        for sub in &names {
            fs::create_dir(sub).expect("mkdir");
            fs::write(sub.join("zqname"), "x").expect("write");
        }
        fs::write(dir.path().join("zqnam"), "x").expect("write");
        let found = find(dir.path(), "zqname");
        assert_eq!(found.len(), 10);
        assert_eq!(found[0], "d00/zqname");
        assert!(!found.contains(&"zqnam".to_string()));
    }
}
