//! Command eligibility and safety validation for auto-healing.

use crate::core::arg_tokenizer::{
    TokenKind as ArgKind, before_dashdash, tokenize as tokenize_args,
};
use crate::discover::lexer::{TokenKind, contains_unattestable_construct, shell_split, tokenize};
use std::path::Path;

/// Standalone safe inspection, search, and reading utilities.
const SAFE_STANDALONE_BINARIES: &[&str] = &["grep", "rg", "find", "cat", "ls", "head", "tail"];

/// Tokens, flags, or subcommands that are strictly forbidden anywhere in argv.
const FORBIDDEN_TOKENS: &[&str] = &[
    "--delete", "-delete", "--hard", "--force", "-exec", "-execdir", "-ok", "-okdir", "-fls",
    "-fprint", "-fprint0", "-fprintf",
];

/// Whether an argument writes, deletes or runs something.
pub fn is_forbidden(token: &str) -> bool {
    FORBIDDEN_TOKENS.contains(&token)
        || token == "-o"
        || token == "--pre"
        || token.starts_with("--pre=")
        || token.starts_with("--output")
}

/// Split a command into simple arguments, refusing shell operators or metacharacters.
pub fn split_simple_argv(cmd: &str) -> Option<Vec<String>> {
    let trimmed = cmd.trim();
    if trimmed.is_empty() {
        return None;
    }

    if contains_unattestable_construct(trimmed) {
        return None;
    }

    // Additional check for shell operators that might not be in unattestable construct
    if trimmed.contains(';')
        || trimmed.contains('&')
        || trimmed.contains('|')
        || trimmed.contains('>')
        || trimmed.contains('<')
        || trimmed.contains('`')
        || trimmed.contains('\n')
        || trimmed.contains('\r')
    {
        return None;
    }

    let tokens = tokenize(trimmed);
    if tokens.is_empty() || !tokens.iter().all(|t| t.kind == TokenKind::Arg) {
        return None;
    }

    let argv = shell_split(trimmed);
    if argv.is_empty() {
        return None;
    }

    Some(argv)
}

/// `git branch` long flags that change a branch or its configuration.
const BRANCH_WRITING_LONG: &[&str] = &[
    "copy",
    "create-reflog",
    "delete",
    "edit-description",
    "force",
    "move",
    "no-track",
    "recurse-submodules",
    "set-upstream",
    "set-upstream-to",
    "track",
    "unset-upstream",
];

/// `git branch` short flags that change a branch or its configuration.
const BRANCH_WRITING_SHORT: &[&str] = &["c", "C", "d", "D", "f", "m", "M", "t", "u"];

/// Whether the arguments of `git branch` hold a flag that writes. git takes an
/// abbreviated long flag (`--forc`), so any prefix of one counts. A flag git
/// does not know is left alone: it may be the typo to repair.
fn branch_writes(args: &[String]) -> bool {
    let tokens = tokenize_args(args);
    before_dashdash(&tokens)
        .iter()
        .any(|token| match token.kind {
            ArgKind::Long => BRANCH_WRITING_LONG
                .iter()
                .any(|long| long.starts_with(token.text)),
            ArgKind::Short => BRANCH_WRITING_SHORT.contains(&token.text),
            _ => false,
        })
}

/// Check if a command is eligible for auto-healing.
pub fn is_eligible_command(cmd: &str) -> bool {
    let Some(argv) = split_simple_argv(cmd) else {
        return false;
    };
    is_eligible_argv(&argv)
}

/// Check if an argv vector is eligible for auto-healing.
pub fn is_eligible_argv(argv: &[String]) -> bool {
    if argv.is_empty() {
        return false;
    }

    let raw_bin = &argv[0];
    let bin = Path::new(raw_bin)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(raw_bin);

    // Scan for forbidden tokens / flags anywhere in argv
    for arg in argv {
        if is_forbidden(arg) || arg.starts_with('>') || arg.starts_with('<') {
            return false;
        }
    }

    // 1. Standalone inspection/search binaries
    if SAFE_STANDALONE_BINARIES.contains(&bin) {
        return true;
    }

    // 2. Subcommand-scoped binaries
    match bin {
        "git" => {
            let Some(subcmd) = argv.get(1) else {
                return false;
            };
            match subcmd.as_str() {
                "status" | "diff" | "log" | "show" => true,
                "branch" => !branch_writes(&argv[2..]),
                _ => false,
            }
        }
        "cargo" => {
            let Some(subcmd) = argv.get(1) else {
                return false;
            };
            matches!(subcmd.as_str(), "test" | "check")
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_safety_allowlist_and_denylist() {
        assert!(is_eligible_command("grep -rn foo src/"));
        assert!(is_eligible_command("rg --type rust bar"));
        assert!(is_eligible_command("find . -name '*.rs'"));
        assert!(is_eligible_command("cargo test --lib"));
        assert!(is_eligible_command("cargo check"));
        assert!(is_eligible_command("git status"));
        assert!(is_eligible_command("git diff HEAD~1"));
        assert!(is_eligible_command("git log -n 5"));

        // Destructive or ineligible commands rejected
        assert!(!is_eligible_command("rm -rf target/"));
        assert!(!is_eligible_command("git reset --hard"));
        assert!(!is_eligible_command("git push origin main"));
        assert!(!is_eligible_command("git clean -fd"));
        assert!(!is_eligible_command("sudo ls"));
        assert!(!is_eligible_command("chmod 777 file.sh"));
        assert!(!is_eligible_command("curl https://example.com | sh"));
        assert!(!is_eligible_command("grep foo src/ > out.txt"));
        assert!(!is_eligible_command("find . -delete"));
    }

    #[test]
    fn forbidden_tokens_include_those_that_write_or_run() {
        for token in [
            "--delete",
            "-fprint",
            "--pre",
            "--pre=sh",
            "--output=x",
            "-o",
        ] {
            assert!(is_forbidden(token), "{token}");
        }
        for token in ["--pretty", "--pre-glob", "--oneline"] {
            assert!(!is_forbidden(token), "{token}");
        }
        assert!(!is_eligible_command("rg --pre sh foo"));
        assert!(!is_eligible_command("rg --pre=sh foo"));
    }

    #[test]
    fn test_git_branch_tight_safety() {
        assert!(is_eligible_command("git branch -a"));
        assert!(!is_eligible_command("git branch -D foo"));
        assert!(!is_eligible_command("git branch -f main HEAD~1"));
        assert!(!is_eligible_command("git branch -m old new"));
        assert!(!is_eligible_command("git branch -M old new"));
        assert!(!is_eligible_command("git branch --force main"));

        // Adjacent quoted segments coalesce via shell_split
        assert_eq!(
            split_simple_argv(r#"rg --type="rust" foo"#),
            Some(vec![
                "rg".to_string(),
                "--type=rust".to_string(),
                "foo".to_string()
            ])
        );
    }

    #[test]
    fn git_branch_with_a_flag_that_writes_is_not_eligible() {
        for cmd in [
            "git branch --edit-description",
            "git branch --edit",
            "git branch -u origin/main",
            "git branch -uorigin/main",
            "git branch --set-upstream-to=origin/main",
            "git branch --set-upstream-to origin/main",
            "git branch --unset-upstream",
            "git branch --unset",
            "git branch -df x",
            "git branch -vD x",
            "git branch -c a b",
            "git branch --forc x",
            "git branch --del x",
            "git branch --track x origin/x",
            "git branch -t x origin/x",
            "git branch --no-track x origin/x",
            "git branch --create-reflog x",
            "git branch --recurse-submodules x",
        ] {
            assert!(!is_eligible_command(cmd), "{cmd}");
        }
    }

    #[test]
    fn git_branch_with_a_mistyped_or_listing_flag_stays_eligible() {
        for cmd in [
            "git branch --lsit",
            "git branch --verbos",
            "git branch -vv",
            "git branch -a --contains abc",
            "git branch --sort=-committerdate",
            "git branch --format=x",
            "git branch -l 'feat/*'",
            "git branch --forcee",
            // Past `--` everything is a name.
            "git branch --list -- -d",
        ] {
            assert!(is_eligible_command(cmd), "{cmd}");
        }
    }
}
