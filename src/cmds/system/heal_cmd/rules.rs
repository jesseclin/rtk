//! Recognises commands that were written wrongly, from their tool's own error.
//!
//! Only such invocation errors are repairable: a command that ran correctly and
//! then failed (a test failure, no matches) must not be rewritten.

use crate::core::arg_tokenizer::{dashdash_index, tokenize};
use regex::Regex;
use std::path::Path;
use std::sync::LazyLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    UnknownFlag,
    MissingPath,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvocationError {
    pub rule: &'static str,
    pub tool: &'static str,
    pub kind: ErrorKind,
    /// Index of the faulty argument in argv.
    pub arg_index: usize,
    /// The tool's own "similar argument", when it offers one.
    pub suggestion: Option<String>,
}

struct Rule {
    name: &'static str,
    tool: &'static str,
    /// Subcommands the rule covers; empty for a tool that has none.
    subcommands: &'static [&'static str],
    exit_codes: &'static [i32],
    kind: ErrorKind,
    /// Anchored at the start of stderr. Captures the faulty argument as `arg`,
    /// or as `bare` when the tool prints a long flag without its `--`.
    pattern: Regex,
}

const READ_MISSING: &str = r"\Acat: (?<arg>[^\r\n]+): No such file or directory \(os error 2\)";

static RULES: LazyLock<Vec<Rule>> = LazyLock::new(|| {
    use ErrorKind::{MissingPath, UnknownFlag};

    let rule = |name, tool, exit_codes, kind, pattern: &str| Rule {
        name,
        tool,
        subcommands: &[],
        exit_codes,
        kind,
        pattern: Regex::new(pattern).unwrap(),
    };

    vec![
        Rule {
            subcommands: &["status", "diff", "log", "show", "branch"],
            ..rule(
                "git-flag",
                "git",
                &[128, 129],
                UnknownFlag,
                r"\A(?:(?:fatal: unrecognized argument|error: invalid option): (?<arg>[^\r\n]+)|error: unknown option `(?<bare>[^'\r\n]+)')",
            )
        },
        rule(
            "grep-flag",
            "grep",
            &[2],
            UnknownFlag,
            r"\A(?:\S*/)?grep: unrecognized option '(?<arg>[^'\r\n]+)'",
        ),
        rule(
            "grep-path",
            "grep",
            &[2],
            MissingPath,
            r"\A(?:\S*/)?grep: (?<arg>[^\r\n]+): No such file or directory",
        ),
        rule(
            "ls-path",
            "ls",
            &[2],
            MissingPath,
            r"\A(?:\S*/)?ls: cannot access '(?<arg>[^\r\n]+)': No such file or directory",
        ),
        rule(
            "cat-path",
            "cat",
            &[1],
            MissingPath,
            r"\A(?:\S*/)?cat: (?<arg>[^\r\n]+): No such file or directory",
        ),
        rule(
            "head-path",
            "head",
            &[1],
            MissingPath,
            r"\A(?:\S*/)?head: cannot open '(?<arg>[^\r\n]+)' for reading: No such file or directory",
        ),
        rule(
            "head-path",
            "tail",
            &[1],
            MissingPath,
            r"\A(?:\S*/)?tail: cannot open '(?<arg>[^\r\n]+)' for reading: No such file or directory",
        ),
        // `head` and `tail` run as `rtk read`, which reports a missing file this
        // way; the forms above are what their unrewritten options print.
        rule("head-path", "head", &[1], MissingPath, READ_MISSING),
        rule("head-path", "tail", &[1], MissingPath, READ_MISSING),
        rule(
            "find-flag",
            "find",
            &[1],
            UnknownFlag,
            r"\A(?:\S*/)?find: unknown predicate `(?<arg>[^'\r\n]+)'",
        ),
        Rule {
            subcommands: &["check", "test"],
            ..rule(
                "cargo-flag",
                "cargo",
                &[1],
                UnknownFlag,
                // `rtk cargo test` puts its summary line first.
                r"\A(?:cargo test: [^\n]*\n)?error: unexpected argument '(?<arg>[^'\r\n]+)' found",
            )
        },
    ]
});

static CARGO_TIP_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)^\s*tip: a similar argument exists: '([^'\r\n]+)'").unwrap());

/// Name the invocation error behind a failed run of `argv`, if there is one.
///
/// A run that wrote anything to stdout returned real data, so it is never one,
/// even when the tool also complained about an argument.
pub fn detect(
    argv: &[String],
    exit_code: i32,
    stdout: &[u8],
    stderr: &str,
) -> Option<InvocationError> {
    if !stdout.iter().all(u8::is_ascii_whitespace) {
        return None;
    }
    let program = Path::new(argv.first()?).file_name()?.to_str()?;

    RULES
        .iter()
        .filter(|rule| rule.tool == program && rule.exit_codes.contains(&exit_code))
        .find_map(|rule| {
            // Where the tool's own arguments start.
            let first = if rule.subcommands.is_empty() {
                1
            } else if rule.subcommands.contains(&argv.get(1)?.as_str()) {
                2
            } else {
                return None;
            };

            let captures = rule.pattern.captures(stderr)?;
            let target = match captures.name("bare") {
                Some(bare) => format!("--{}", bare.as_str()),
                None => captures.name("arg")?.as_str().to_string(),
            };
            let arg_index = only_argument(argv, first, &target, rule.kind)
                .or_else(|| only_argument(argv, first, unquoted(&target)?, rule.kind))?;
            let suggestion = (rule.tool == "cargo")
                .then(|| CARGO_TIP_RE.captures(stderr))
                .flatten()
                .map(|tip| tip[1].to_string());

            Some(InvocationError {
                rule: rule.name,
                tool: rule.tool,
                kind: rule.kind,
                arg_index,
                suggestion,
            })
        })
}

/// `name` without the single quotes GNU tools put around a name holding a space
/// or another character a shell would read; `None` when it has none.
fn unquoted(name: &str) -> Option<&str> {
    let inner = name.strip_prefix('\'')?.strip_suffix('\'')?;
    (!inner.contains('\'')).then_some(inner)
}

/// Index of the one argument from `first` on that the tool named; `None` when no
/// argument or several do. A flag is also named without its `=value`, and is
/// looked for only before `--`.
fn only_argument(argv: &[String], first: usize, target: &str, kind: ErrorKind) -> Option<usize> {
    let end = match kind {
        ErrorKind::UnknownFlag => {
            let tokens = tokenize(argv);
            dashdash_index(&tokens).map_or(argv.len(), |i| tokens[i].source_index)
        }
        ErrorKind::MissingPath => argv.len(),
    };
    let mut named = argv
        .iter()
        .enumerate()
        .take(end)
        .skip(first)
        .filter(|(_, arg)| {
            arg.as_str() == target
                || (kind == ErrorKind::UnknownFlag
                    && arg.split_once('=').is_some_and(|(flag, _)| flag == target))
        });
    let (index, _) = named.next()?;
    named.next().is_none().then_some(index)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cmds::system::heal_cmd::safety::is_eligible_command;

    const GIT_LOG: &str = include_str!("../../../../tests/fixtures/heal/git_log_flag.txt");
    const GIT_STATUS: &str = include_str!("../../../../tests/fixtures/heal/git_status_flag.txt");
    const GIT_DIFF: &str = include_str!("../../../../tests/fixtures/heal/git_diff_flag.txt");
    const GREP_FLAG: &str = include_str!("../../../../tests/fixtures/heal/grep_flag.txt");
    const GREP_PATH: &str = include_str!("../../../../tests/fixtures/heal/grep_path.txt");
    const LS: &str = include_str!("../../../../tests/fixtures/heal/ls_path.txt");
    const CAT: &str = include_str!("../../../../tests/fixtures/heal/cat_path.txt");
    const CAT_QUOTED: &str = include_str!("../../../../tests/fixtures/heal/cat_path_quoted.txt");
    const HEAD: &str = include_str!("../../../../tests/fixtures/heal/head_path.txt");
    const TAIL: &str = include_str!("../../../../tests/fixtures/heal/tail_path.txt");
    const FIND: &str = include_str!("../../../../tests/fixtures/heal/find_flag.txt");
    // What `rtk rewrite` makes of cat, head and tail: `rtk read`.
    const CAT_READ: &str = include_str!("../../../../tests/fixtures/heal/cat_path_read.txt");
    const HEAD_READ: &str = include_str!("../../../../tests/fixtures/heal/head_path_read.txt");
    const TAIL_READ: &str = include_str!("../../../../tests/fixtures/heal/tail_path_read.txt");
    const CARGO_TEST: &str = include_str!("../../../../tests/fixtures/heal/cargo_test_flag.txt");
    const CARGO: &str = include_str!("../../../../tests/fixtures/heal/cargo_check_flag.txt");

    fn argv(cmd: &str) -> Vec<String> {
        cmd.split_whitespace().map(String::from).collect()
    }

    fn assert_matches(
        cmd: &str,
        exit_code: i32,
        stderr: &str,
        rule: &str,
        kind: ErrorKind,
        arg_index: usize,
    ) -> InvocationError {
        let found = detect(&argv(cmd), exit_code, b"", stderr).expect("rule matches");
        assert_eq!(
            (found.rule, found.kind, found.arg_index),
            (rule, kind, arg_index),
            "{cmd}"
        );
        assert_eq!(Some(found.tool), cmd.split_whitespace().next());
        found
    }

    #[test]
    fn matches_git_flag() {
        use ErrorKind::UnknownFlag;
        assert_matches(
            "git log --onelin -3",
            128,
            GIT_LOG,
            "git-flag",
            UnknownFlag,
            2,
        );
        assert_matches(
            "git status --porcelin",
            129,
            GIT_STATUS,
            "git-flag",
            UnknownFlag,
            2,
        );
        assert_matches("git diff --stts", 129, GIT_DIFF, "git-flag", UnknownFlag, 2);
    }

    #[test]
    fn matches_grep_flag() {
        let cmd = "grep --recursivx foo src";
        assert_matches(cmd, 2, GREP_FLAG, "grep-flag", ErrorKind::UnknownFlag, 1);
    }

    #[test]
    fn matches_grep_path() {
        let cmd = "grep -rn foo srcc";
        assert_matches(cmd, 2, GREP_PATH, "grep-path", ErrorKind::MissingPath, 3);
    }

    #[test]
    fn matches_ls_path() {
        assert_matches("ls srcc", 2, LS, "ls-path", ErrorKind::MissingPath, 1);
    }

    #[test]
    fn matches_cat_path() {
        use ErrorKind::MissingPath;
        assert_matches("cat srcc", 1, CAT, "cat-path", MissingPath, 1);
        assert_matches("cat srcc", 1, CAT_READ, "cat-path", MissingPath, 1);
    }

    #[test]
    fn matches_head_path() {
        use ErrorKind::MissingPath;
        assert_matches("head srcc", 1, HEAD, "head-path", MissingPath, 1);
        assert_matches("tail srcc", 1, TAIL, "head-path", MissingPath, 1);
        assert_matches("head srcc", 1, HEAD_READ, "head-path", MissingPath, 1);
        assert_matches("head -n 5 srcc", 1, HEAD_READ, "head-path", MissingPath, 3);
        assert_matches("tail -5 srcc", 1, TAIL_READ, "head-path", MissingPath, 2);
    }

    #[test]
    fn matches_find_flag() {
        let cmd = "find . -nmae x";
        assert_matches(cmd, 1, FIND, "find-flag", ErrorKind::UnknownFlag, 2);
    }

    #[test]
    fn matches_cargo_flag() {
        use ErrorKind::UnknownFlag;
        for (cmd, stderr) in [
            ("cargo test --al-targets", CARGO_TEST),
            ("cargo check --al-targets", CARGO),
        ] {
            let found = assert_matches(cmd, 1, stderr, "cargo-flag", UnknownFlag, 2);
            assert_eq!(found.suggestion.as_deref(), Some("--all-targets"), "{cmd}");
        }
    }

    #[test]
    fn matches_a_name_the_tool_quoted() {
        // GNU cat quotes a name holding a space.
        let argv = vec!["cat".to_string(), "my fil.txt".to_string()];
        let found = detect(&argv, 1, b"", CAT_QUOTED).expect("rule matches");
        assert_eq!((found.rule, found.arg_index), ("cat-path", 1));
        // The quotes are not part of the name, unless the name has them.
        let quoted = vec!["cat".to_string(), "'my fil.txt'".to_string()];
        assert!(detect(&quoted, 1, b"", CAT_QUOTED).is_some());
        let other = vec!["cat".to_string(), "my file.txt".to_string()];
        assert!(detect(&other, 1, b"", CAT_QUOTED).is_none());
    }

    #[test]
    fn allows_a_path_before_the_tool_name_in_argv() {
        let found = detect(&argv("/usr/bin/ls srcc"), 2, b"", LS).expect("rule matches");
        assert_eq!(found.tool, "ls");
    }

    #[test]
    fn unknown_flag_matches_the_part_before_equals() {
        let stderr = "grep: unrecognized option '--colr'\n";
        let found = detect(&argv("grep --colr=auto foo"), 2, b"", stderr).expect("rule matches");
        assert_eq!(found.arg_index, 1);
    }

    #[test]
    fn rejects_what_is_not_an_invocation_error() {
        let panic = "thread 'x' panicked: No such file or directory";
        assert!(detect(&argv("cargo test"), 101, b"", panic).is_none());
        // Two arguments name the missing file: which one is wrong is unknown.
        let ambiguous = "grep: srcc: No such file or directory\n";
        assert!(detect(&argv("grep srcc srcc"), 2, b"", ambiguous).is_none());
        let other = "ls: cannot access 'other': No such file or directory\n";
        assert!(detect(&argv("ls src"), 2, b"", other).is_none());
        let wrong_exit = "cat: a: No such file or directory\n";
        assert!(detect(&argv("cat a"), 2, b"", wrong_exit).is_none());
        // The error must open stderr, and come from the tool that was run.
        let later = format!("warning: x\n{CAT}");
        assert!(detect(&argv("cat srcc"), 1, b"", &later).is_none());
        assert!(detect(&argv("head srcc"), 1, b"", TAIL).is_none());
        assert!(detect(&argv("git push --onelin"), 128, b"", GIT_LOG).is_none());
        assert!(detect(&argv("cargo build --al-targets"), 1, b"", CARGO).is_none());
        assert!(detect(&[], 1, b"", CAT).is_none());
    }

    #[test]
    fn a_command_that_wrote_to_stdout_is_never_an_invocation_error() {
        let cases: [(&str, i32, &[u8], &str); 3] = [
            ("grep -rn foo src srcc", 2, b"src/a.txt:1:foo\n", GREP_PATH),
            ("ls src srcc", 2, b"src:\na.txt\n", LS),
            ("cat src/a.txt srcc", 1, b"foo\n", CAT_READ),
        ];
        for (cmd, exit_code, stdout, stderr) in cases {
            let argv = argv(cmd);
            assert!(detect(&argv, exit_code, b" \n", stderr).is_some(), "{cmd}");
            assert!(detect(&argv, exit_code, stdout, stderr).is_none(), "{cmd}");
        }
    }

    #[test]
    fn unknown_flag_search_stops_at_double_dash() {
        let beyond = argv("cargo check -- --al-targets");
        assert!(detect(&beyond, 1, b"", CARGO).is_none());
        let both = argv("cargo check --al-targets -- --al-targets");
        let found = detect(&both, 1, b"", CARGO).expect("rule matches");
        assert_eq!(found.arg_index, 2);
        // A path after `--` is still a path.
        let path = argv("cat -- srcc");
        let found = detect(&path, 1, b"", CAT).expect("rule matches");
        assert_eq!(found.arg_index, 2);
    }

    #[test]
    fn only_listed_commands_are_eligible() {
        for cmd in ["pytest tests/", "make test", "npm test", "go test ./..."] {
            assert!(!is_eligible_command(cmd), "{cmd}");
        }
        for cmd in ["file a", "stat a"] {
            assert!(!is_eligible_command(cmd), "{cmd}");
        }
    }
}
