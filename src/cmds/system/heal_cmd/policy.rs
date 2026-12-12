//! The host agent's own permission rules, as they apply to a repaired command.
//!
//! rtk runs the repaired command itself, so the host never gets to judge it.
//! This is a security gate: whatever cannot be read or understood blocks.

use crate::core::shell::display_command;
use crate::core::stream::RAW_CAP;
use crate::core::user_dirs;
use crate::core::utils::{decode_process_output, from_json_str, resolved_command};
use crate::hooks::permissions::{
    Host, PermissionVerdict, check_command_for, claude_has_bare_bash, glob_anchor,
    load_claude_read_denies,
};
use ignore::gitignore::GitignoreBuilder;
use regex::Regex;
use serde_json::Value;
use std::ffi::OsString;
use std::io::{ErrorKind, Read};
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

const ANTIGRAVITY_SETTINGS: &str = ".gemini/antigravity-cli/settings.json";

/// Whether `host`'s command rules would deny `argv` or ask about it.
pub fn blocked(argv: &[String], host: Host) -> bool {
    if argv.is_empty() {
        return true;
    }
    match host {
        Host::Claude => claude_blocks(argv),
        Host::Codex => codex_denies(argv),
        Host::Antigravity => match antigravity_settings() {
            Ok(Some(settings)) => antigravity_blocks(&settings, argv),
            Ok(None) => false,
            Err(()) => true,
        },
        _ => true,
    }
}

/// Whether `host`'s rules would deny reading `path` or ask about it.
///
/// Covers only `path` and its parents, not what is inside it. A caller offering
/// a directory to a command that reads what is under it (`grep -r`, `rg`, `ls`,
/// `find`) must also treat it as denied when [`has_read_rules`] is true.
pub fn read_denied(path: &Path, host: Host) -> bool {
    let Ok(cwd) = user_dirs::current_dir() else {
        return true;
    };
    let home = user_dirs::home();
    match host {
        Host::Claude => load_claude_read_denies()
            .is_none_or(|patterns| claude_read_matches(&patterns, path, &cwd, home.as_deref())),
        // Codex has no read rules: its sandbox applies to what rtk runs.
        Host::Codex => false,
        Host::Antigravity => match antigravity_settings() {
            Ok(Some(settings)) => antigravity_denies_read(&settings, path, &cwd, home.as_deref()),
            Ok(None) => false,
            Err(()) => true,
        },
        _ => true,
    }
}

/// Whether `host` has any rule against reading, or settings that cannot be read.
pub fn has_read_rules(host: Host) -> bool {
    match host {
        Host::Claude => load_claude_read_denies().is_none_or(|patterns| !patterns.is_empty()),
        Host::Codex => false,
        Host::Antigravity => match antigravity_settings() {
            Ok(Some(settings)) => antigravity_entries(&settings)
                .is_none_or(|entries| entries.iter().any(|e| e.starts_with("read_file"))),
            Ok(None) => false,
            Err(()) => true,
        },
        _ => true,
    }
}

fn claude_blocks(argv: &[String]) -> bool {
    if claude_has_bare_bash() {
        return true;
    }
    // Also unquoted: a rule written without quotes must not be dodged by an
    // argument that needs them.
    [display_command(argv), argv.join(" ")].iter().any(|cmd| {
        matches!(
            check_command_for(cmd, Host::Claude),
            PermissionVerdict::Deny | PermissionVerdict::Ask | PermissionVerdict::Defer
        )
    })
}

fn codex_denies(argv: &[String]) -> bool {
    let Ok(cwd) = user_dirs::current_dir() else {
        return true;
    };
    let Some(codex_home) = codex_home(user_dirs::env_path("CODEX_HOME"), user_dirs::home()) else {
        return true;
    };
    let Ok(files) = codex_rule_files(&codex_home, &codex_system_rules(), &cwd) else {
        return true;
    };
    if files.is_empty() {
        return false;
    }
    codex_check_blocks(&mut codex_check_command(&files, argv), CODEX_TIMEOUT)
}

/// How long `codex` may take: the check runs inside the PreToolUse hook.
const CODEX_TIMEOUT: Duration = Duration::from_secs(2);

/// Whether the rule check `cmd` says no, or gives no answer within `timeout`.
fn codex_check_blocks(cmd: &mut Command, timeout: Duration) -> bool {
    answer_within(cmd, timeout).is_none_or(|(success, stdout)| codex_blocks(success, &stdout))
}

/// Whether `cmd` succeeded, and its stdout. `None` when it cannot be run or has
/// not finished within `timeout`, in which case it is killed.
fn answer_within(cmd: &mut Command, timeout: Duration) -> Option<(bool, String)> {
    let deadline = Instant::now() + timeout;
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let pipe = child.stdout.take();
    let (send, receive) = mpsc::channel();
    // Drained while the child runs, so a long answer cannot stall it. Never
    // joined: a process the child started may hold the pipe open.
    thread::spawn(move || {
        let mut bytes = Vec::new();
        if pipe.is_some_and(|p| p.take(RAW_CAP as u64).read_to_end(&mut bytes).is_ok()) {
            let _ = send.send(bytes);
        }
    });
    let answer = receive.recv_timeout(timeout).ok().and_then(|stdout| {
        let success = success_by(&mut child, deadline)?;
        Some((success, decode_process_output(&stdout)))
    });
    if answer.is_none() {
        // Either fails only if the child is already gone.
        let _ = child.kill();
        let _ = child.wait();
    }
    answer
}

/// Whether `child` succeeded, or `None` if it is still running at `deadline`.
fn success_by(child: &mut Child, deadline: Instant) -> Option<bool> {
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Some(status.success()),
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(2)),
            _ => return None,
        }
    }
}

/// `$CODEX_HOME`, or `~/.codex`. `None` when neither can be told.
fn codex_home(env: Option<OsString>, home: Option<PathBuf>) -> Option<PathBuf> {
    env.filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .or_else(|| home.map(|home| home.join(".codex")))
}

/// The rules every user of the machine gets.
fn codex_system_rules() -> PathBuf {
    #[cfg(not(test))]
    {
        PathBuf::from("/etc/codex/rules")
    }
    // A test must not take its result from the developer's machine.
    #[cfg(test)]
    {
        crate::core::test_isolation::root().join("etc/codex/rules")
    }
}

/// `*.rules` in `system`, the Codex home and `.codex` of `cwd` and above.
/// An error when a directory that may hold rules cannot be listed.
fn codex_rule_files(codex_home: &Path, system: &Path, cwd: &Path) -> Result<Vec<PathBuf>, ()> {
    let dirs = [system.to_path_buf(), codex_home.join("rules")]
        .into_iter()
        .chain(user_dirs::ancestors(cwd).map(|dir| dir.join(".codex").join("rules")));
    let mut files = Vec::new();
    for dir in dirs {
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
                continue;
            }
            Err(_) => return Err(()),
        };
        let mut found = Vec::new();
        for entry in entries {
            let path = entry.map_err(|_| ())?.path();
            if path.extension().is_some_and(|ext| ext == "rules") && !files.contains(&path) {
                found.push(path);
            }
        }
        found.sort();
        files.extend(found);
    }
    Ok(files)
}

fn codex_check_command(files: &[PathBuf], argv: &[String]) -> Command {
    let mut cmd = resolved_command("codex");
    // Without it a rule for `git` says nothing about `/usr/bin/git`.
    cmd.args(["execpolicy", "check", "--resolve-host-executables"]);
    for file in files {
        cmd.arg("-r").arg(file);
    }
    cmd.arg("--").args(argv);
    cmd
}

/// Read `codex execpolicy check`'s answer. With no matching rule it prints no
/// `decision`.
fn codex_blocks(success: bool, stdout: &str) -> bool {
    if !success {
        return true;
    }
    let Ok(answer) = from_json_str::<Value>(stdout.trim()) else {
        return true;
    };
    if !answer.get("matchedRules").is_some_and(Value::is_array) {
        return true;
    }
    answer
        .get("decision")
        .is_some_and(|decision| decision.as_str() != Some("allow"))
}

/// The settings text, `None` when there is no file.
fn antigravity_settings() -> Result<Option<String>, ()> {
    let Some(home) = user_dirs::home() else {
        return Err(());
    };
    match std::fs::read_to_string(home.join(ANTIGRAVITY_SETTINGS)) {
        Ok(settings) => Ok(Some(settings)),
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => Ok(None),
        Err(_) => Err(()),
    }
}

/// The `permissions.deny` and `.ask` entries, `None` when the file cannot be
/// understood.
fn antigravity_entries(settings_json: &str) -> Option<Vec<String>> {
    let json = from_json_str::<Value>(settings_json).ok()?;
    let json = json.as_object()?;
    let mut entries = Vec::new();
    let Some(permissions) = json.get("permissions") else {
        return Some(entries);
    };
    let permissions = permissions.as_object()?;
    for list in ["deny", "ask"].iter().filter_map(|k| permissions.get(*k)) {
        for entry in list.as_array()? {
            entries.push(entry.as_str()?.trim().to_string());
        }
    }
    Some(entries)
}

/// The text inside `action(...)`.
fn action_target<'a>(entry: &'a str, action: &str) -> Option<&'a str> {
    entry
        .strip_prefix(action)?
        .strip_prefix('(')?
        .strip_suffix(')')
}

fn antigravity_blocks(settings_json: &str, argv: &[String]) -> bool {
    let Some(entries) = antigravity_entries(settings_json) else {
        return true;
    };
    // A rule naming `cat` covers `/bin/cat` too.
    let mut by_name = argv.to_vec();
    if let Some(program) = by_name.first_mut()
        && let Some(name) = Path::new(program.as_str()).file_name()
    {
        *program = name.to_string_lossy().into_owned();
    }
    entries
        .iter()
        .filter(|entry| entry.starts_with("command"))
        .any(|entry| match action_target(entry, "command") {
            Some(rule) => command_rule_matches(rule, argv) || command_rule_matches(rule, &by_name),
            None => true,
        })
}

fn command_rule_matches(rule: &str, argv: &[String]) -> bool {
    if rule == "*" {
        return true;
    }
    let Some(pattern) = rule.strip_prefix("regex:") else {
        let words: Vec<&str> = rule.split_whitespace().collect();
        return words.len() <= argv.len() && words.iter().zip(argv).all(|(w, a)| w == a);
    };
    // A pattern that does not compile blocks.
    let anchored = |p: &str, end: &str| Regex::new(&format!("^(?:{p}){end}"));
    let tokens: Result<Vec<Regex>, _> = pattern
        .split_whitespace()
        .map(|token| anchored(token, "$"))
        .collect();
    // The whole line too, for a pattern such as `rm\s+-rf` that spans words.
    let (Ok(tokens), Ok(line)) = (tokens, anchored(pattern, r"(?:\s|$)")) else {
        return true;
    };
    line.is_match(&argv.join(" "))
        || (tokens.len() <= argv.len() && tokens.iter().zip(argv).all(|(t, a)| t.is_match(a)))
}

fn antigravity_denies_read(
    settings_json: &str,
    path: &Path,
    cwd: &Path,
    home: Option<&Path>,
) -> bool {
    let Some(entries) = antigravity_entries(settings_json) else {
        return true;
    };
    let targets = spellings(&cwd.join(path));
    entries
        .iter()
        .filter(|entry| entry.starts_with("read_file"))
        .any(|entry| {
            let Some(rule) = action_target(entry, "read_file") else {
                return true;
            };
            if rule == "*" || rule.starts_with("regex:") {
                return true;
            }
            let literal = match (rule.strip_prefix("~/"), home) {
                (Some(rest), Some(home)) => home.join(rest),
                _ => cwd.join(rule),
            };
            // The path as written, which may hold `[` or `*`, then as a glob.
            let under = spellings(&literal)
                .iter()
                .any(|dir| targets.iter().any(|target| target.starts_with(dir)));
            let glob = if rule.starts_with('/') {
                format!("/{rule}")
            } else {
                rule.to_string()
            };
            under || claude_read_matches(&[glob], path, cwd, home)
        })
}

/// `path` with `.` and `..` resolved by name alone.
fn lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    out
}

/// `path` with links resolved as far as it exists.
fn resolve(path: &Path) -> PathBuf {
    if let Ok(real) = path.canonicalize() {
        return real;
    }
    match (path.parent(), path.file_name()) {
        (Some(parent), Some(name)) => resolve(parent).join(name),
        _ => path.to_path_buf(),
    }
}

/// Both names a file goes by: the one written and the one links lead to.
fn spellings(path: &Path) -> [PathBuf; 2] {
    [lexical(path), resolve(path)]
}

/// Gitignore lines, rooted at `/`, for `rest` below `base`.
fn anchored_lines(base: &Path, rest: &str) -> [String; 2] {
    let segments: Vec<&str> = rest.split('/').filter(|s| !s.is_empty()).collect();
    let literal = segments
        .iter()
        .take_while(|s| !s.contains(['*', '?', '[', '{', '\\']))
        .count();
    let (fixed, globbed) = segments.split_at(literal);
    let dir = fixed.iter().fold(base.to_path_buf(), |dir, s| dir.join(s));
    spellings(&dir).map(|dir| {
        let mut line = format!("/{}", glob_anchor(&dir));
        for segment in globbed {
            if !line.ends_with('/') {
                line.push('/');
            }
            line.push_str(segment);
        }
        if line == "/" {
            line.push_str("**");
        }
        line
    })
}

/// The lines a `Read(pattern)` stands for. `None` when its anchor is unknown.
fn read_lines(pattern: &str, cwd: &Path, home: Option<&Path>) -> Option<Vec<String>> {
    let root = Path::new("/");
    if let Some(rest) = pattern.strip_prefix("//") {
        let mut rest = rest.trim_start_matches('/');
        // `//c/Users` names a drive, which the compared paths do not carry.
        if cfg!(windows)
            && let Some((drive, tail)) = rest.split_once('/')
            && drive.trim_end_matches(':').len() == 1
        {
            rest = tail;
        }
        return Some(anchored_lines(root, rest).into());
    }
    if pattern == "~" || pattern.starts_with("~/") {
        return Some(anchored_lines(home?, &pattern[1..]).into());
    }
    if let Some(rest) = pattern.strip_prefix('/') {
        return Some(anchored_lines(cwd, rest).into());
    }
    // Relative: below the working directory, or at any depth.
    let rest = pattern.strip_prefix("./").unwrap_or(pattern);
    let mut lines = vec![format!("/**/{rest}")];
    lines.extend(anchored_lines(cwd, rest));
    Some(lines)
}

fn claude_read_matches(patterns: &[String], path: &Path, cwd: &Path, home: Option<&Path>) -> bool {
    let targets = spellings(&cwd.join(path));
    patterns.iter().any(|pattern| {
        let Some(lines) = read_lines(pattern, cwd, home) else {
            return true;
        };
        lines.iter().any(|line| {
            // One matcher a line: no line can take back what another denies.
            let mut builder = GitignoreBuilder::new(".");
            // These filesystems ignore case.
            if builder
                .case_insensitive(cfg!(any(windows, target_os = "macos")))
                .and_then(|b| b.add_line(None, line))
                .is_err()
            {
                return true;
            }
            let Ok(matcher) = builder.build() else {
                return true;
            };
            targets.iter().any(|target| {
                // Relative to `/`, which the matcher requires.
                let relative: PathBuf = target
                    .components()
                    .filter(|c| matches!(c, Component::Normal(_)))
                    .collect();
                matcher
                    .matched_path_or_any_parents(&relative, target.is_dir())
                    .is_ignore()
            })
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::{test_isolation, user_env};

    fn argv(cmd: &str) -> Vec<String> {
        cmd.split_whitespace().map(String::from).collect()
    }

    fn patterns(list: &[&str]) -> Vec<String> {
        list.iter().map(|p| p.to_string()).collect()
    }

    fn write(path: &Path, content: &str) {
        std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
        std::fs::write(path, content).expect("write");
    }

    #[test]
    fn test_codex_blocks_forbidden_prompt_and_unreadable_answers() {
        assert!(codex_blocks(
            true,
            r#"{"matchedRules":[],"decision":"forbidden"}"#
        ));
        assert!(codex_blocks(
            true,
            r#"{"matchedRules":[],"decision":"prompt"}"#
        ));
        assert!(!codex_blocks(true, r#"{"matchedRules":[]}"#));
        assert!(!codex_blocks(
            true,
            r#"{"matchedRules":[],"decision":"allow"}"#
        ));
        assert!(codex_blocks(false, "") && codex_blocks(true, "not json"));
        assert!(codex_blocks(true, "{}"));
        assert!(codex_blocks(false, r#"{"matchedRules":[]}"#));
        assert!(codex_blocks(true, r#"{"matchedRules":[],"decision":7}"#));
    }

    /// Stands in for `codex`: a shell running `script`.
    #[cfg(unix)]
    fn fake_codex(script: &str) -> Command {
        let mut cmd = Command::new("sh");
        cmd.args(["-c", script]);
        cmd
    }

    #[cfg(unix)]
    #[test]
    fn test_codex_check_that_answers_in_time_is_read() {
        let within = Duration::from_secs(20);
        let silent = r#"echo '{"matchedRules":[]}'"#;
        assert!(!codex_check_blocks(&mut fake_codex(silent), within));
        let failing = r#"echo '{"matchedRules":[]}'; exit 1"#;
        assert!(codex_check_blocks(&mut fake_codex(failing), within));
        let mut missing = Command::new("/nonexistent/rtk-fake-codex");
        assert!(codex_check_blocks(&mut missing, within));
    }

    /// More than a pipe holds, on both streams.
    #[cfg(unix)]
    #[test]
    fn test_codex_check_with_a_long_answer_does_not_stall() {
        let long = r#"echo '{"matchedRules":[]}'; head -c 300000 /dev/zero | tr '\0' ' '
            head -c 300000 /dev/zero >&2"#;
        assert!(!codex_check_blocks(
            &mut fake_codex(long),
            Duration::from_secs(20)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn test_codex_check_that_is_too_slow_is_killed_and_blocks() {
        let tmp = test_isolation::tempdir();
        let pid_file = tmp.path().join("pid");
        // It has answered "allowed" already: the answer must not count.
        let slow = r#"echo $$ > "$0"; echo '{"matchedRules":[]}'; exec sleep 6"#;
        let mut cmd = fake_codex(slow);
        cmd.arg(&pid_file);
        let started = Instant::now();
        assert!(codex_check_blocks(&mut cmd, Duration::from_millis(1500)));
        assert!(started.elapsed() < Duration::from_secs(4));
        // Killed and reaped. A loaded machine may start `sh` late: wait for
        // the pid file rather than assume it is there.
        #[cfg(target_os = "linux")]
        {
            let deadline = Instant::now() + Duration::from_secs(5);
            let pid = loop {
                let written = std::fs::read_to_string(&pid_file).unwrap_or_default();
                if written.ends_with('\n') || Instant::now() >= deadline {
                    break written;
                }
                std::thread::sleep(Duration::from_millis(20));
            };
            assert!(pid.ends_with('\n'), "sh never wrote its pid: {pid:?}");
            assert!(!Path::new("/proc").join(pid.trim()).exists());
        }
    }

    /// A process `codex` started may keep its output open, or `codex` may close
    /// its output and stay.
    #[cfg(unix)]
    #[test]
    fn test_codex_check_is_bounded_however_it_hangs() {
        for script in [
            r#"echo '{"matchedRules":[]}'; sleep 3 & exit 0"#,
            r#"echo '{"matchedRules":[]}'; exec >&-; exec sleep 6"#,
        ] {
            let started = Instant::now();
            assert!(
                codex_check_blocks(&mut fake_codex(script), Duration::from_millis(500)),
                "{script}"
            );
            assert!(started.elapsed() < Duration::from_millis(2500), "{script}");
        }
    }

    #[test]
    fn test_codex_rule_files_come_from_home_and_ancestors() {
        let tmp = test_isolation::tempdir();
        let home = tmp.path().join("codex");
        let project = tmp.path().join("project");
        let cwd = project.join("sub");
        write(&home.join("rules/a.rules"), "");
        write(&home.join("rules/note.txt"), "");
        write(&project.join(".codex/rules/b.rules"), "");
        std::fs::create_dir_all(&cwd).expect("mkdir");

        let system = tmp.path().join("etc");
        write(&system.join("s.rules"), "");

        let files = codex_rule_files(&home, &system, &cwd).expect("readable");

        assert_eq!(
            files,
            vec![
                system.join("s.rules"),
                home.join("rules/a.rules"),
                project.join(".codex/rules/b.rules")
            ]
        );
    }

    #[test]
    fn test_codex_unreadable_rules_dir_is_an_error() {
        let tmp = test_isolation::tempdir();
        let home = tmp.path().join("codex");
        write(&home.join("rules"), "not a directory entry");
        let none = tmp.path().join("none");
        assert!(codex_rule_files(&home, &none, tmp.path()).is_ok());

        // A dangling link in place of a rule file cannot be skipped over.
        #[cfg(unix)]
        {
            let home = tmp.path().join("loop");
            std::fs::create_dir_all(&home).expect("mkdir");
            std::os::unix::fs::symlink(home.join("rules"), home.join("rules")).expect("link");
            assert!(codex_rule_files(&home, &none, tmp.path()).is_err());
            // The system directory is held to the same.
            assert!(codex_rule_files(&none, &home.join("rules"), tmp.path()).is_err());
        }
    }

    #[test]
    fn test_codex_check_passes_argv_after_the_separator() {
        let files = [PathBuf::from("/r/a.rules"), PathBuf::from("/r/b.rules")];
        let cmd = codex_check_command(&files, &argv("ls --help"));
        let args: Vec<_> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            args,
            argv(
                "execpolicy check --resolve-host-executables -r /r/a.rules -r /r/b.rules -- ls --help"
            )
        );
    }

    #[test]
    fn test_codex_without_rule_files_blocks_nothing() {
        let tmp = test_isolation::tempdir();
        let _cwd = test_isolation::enter(tmp.path());
        user_env::with_path("CODEX_HOME", Some(tmp.path()), || {
            assert!(!blocked(&argv("ls"), Host::Codex));
        });
    }

    #[test]
    fn test_bare_bash_deny_or_ask_blocks_every_command() {
        let tmp = test_isolation::tempdir();
        let settings = tmp.path().join(".claude/settings.json");
        let _cwd = test_isolation::enter(tmp.path());
        user_env::with_path("CLAUDE_CONFIG_DIR", Some(tmp.path().join("cfg")), || {
            for rules in [
                r#"{"ask":["Bash"]}"#,
                r#"{"deny":["Bash"]}"#,
                r#"{"ask":["Bash()"]}"#,
            ] {
                write(&settings, &format!(r#"{{"permissions":{rules}}}"#));
                assert!(blocked(&argv("ls"), Host::Claude), "{rules}");
            }
            write(
                &settings,
                r#"{"permissions":{"allow":["Bash"],"deny":["Read"]}}"#,
            );
            assert!(!blocked(&argv("ls"), Host::Claude));
        });
    }

    #[test]
    fn test_has_read_rules() {
        let tmp = test_isolation::tempdir();
        let claude = tmp.path().join(".claude/settings.json");
        let antigravity = tmp.path().join(".gemini/antigravity-cli/settings.json");
        let _cwd = test_isolation::enter(tmp.path());
        test_isolation::with_root(tmp.path(), || {
            user_env::with_path("CLAUDE_CONFIG_DIR", Some(tmp.path().join("cfg")), || {
                assert!(!has_read_rules(Host::Claude));
                assert!(!has_read_rules(Host::Antigravity));
                assert!(!has_read_rules(Host::Codex));
                assert!(has_read_rules(Host::Cursor));

                write(&claude, r#"{"permissions":{"deny":["Bash(ls)"]}}"#);
                write(&antigravity, r#"{"permissions":{"deny":["command(ls)"]}}"#);
                assert!(!has_read_rules(Host::Claude));
                assert!(!has_read_rules(Host::Antigravity));

                write(&claude, r#"{"permissions":{"ask":["Read(.env)"]}}"#);
                write(&antigravity, r#"{"permissions":{"ask":["read_file(a)"]}}"#);
                assert!(has_read_rules(Host::Claude));
                assert!(has_read_rules(Host::Antigravity));

                write(&claude, "{");
                write(&antigravity, "{");
                assert!(has_read_rules(Host::Claude));
                assert!(has_read_rules(Host::Antigravity));
            });
        });
    }

    #[test]
    fn test_codex_home_is_unknown_without_variable_or_home() {
        assert_eq!(codex_home(None, None), None);
        assert_eq!(codex_home(Some("".into()), None), None);
        assert_eq!(
            codex_home(Some("/c".into()), None),
            Some(PathBuf::from("/c"))
        );
        assert_eq!(
            codex_home(None, Some("/h".into())),
            Some(PathBuf::from("/h/.codex"))
        );
    }

    #[test]
    fn test_antigravity_rules() {
        let s =
            r#"{"permissions":{"deny":["command(git log)"],"ask":["command(regex:ca(t|rgo))"]}}"#;
        assert!(antigravity_blocks(s, &argv("git log -3")));
        assert!(antigravity_blocks(s, &argv("cat x")));
        assert!(antigravity_blocks(s, &argv("/bin/cat x")));
        assert!(!antigravity_blocks(s, &argv("git logs")));
        assert!(!antigravity_blocks(s, &argv("catalog x")));
        assert!(antigravity_blocks("{", &argv("ls")));
        assert!(antigravity_blocks("", &argv("ls")));
        assert!(!antigravity_blocks("{}", &argv("ls")));
        let all = r#"{"permissions":{"ask":["command(*)"]}}"#;
        assert!(antigravity_blocks(all, &argv("ls")));
        for bad in [
            r#"{"permissions":{"deny":"command(ls)"}}"#,
            r#"{"permissions":{"deny":[1]}}"#,
            r#"{"permissions":[]}"#,
            r#"{"permissions":{"deny":["command(regex:()"]}}"#,
            r#"{"permissions":{"deny":["command(ls"]}}"#,
        ] {
            assert!(antigravity_blocks(bad, &argv("ls")), "{bad}");
        }
    }

    #[test]
    fn test_antigravity_read_file_rules() {
        let s = r#"{"permissions":{"deny":["read_file(/s/dir)","read_file(~/k)"],"ask":["read_file(.env)"]}}"#;
        let cwd = Path::new("/w");
        let home = Path::new("/h");
        let denied = |p: &str| antigravity_denies_read(s, Path::new(p), cwd, Some(home));
        assert!(denied("/s/dir"));
        assert!(denied("/s/dir/a/b"));
        assert!(denied("/h/k"));
        assert!(denied(".env"));
        assert!(!denied("/s/directory"));
        assert!(!denied("src/main.rs"));
        assert!(antigravity_denies_read(
            "{",
            Path::new("a"),
            cwd,
            Some(home)
        ));
        let glob = r#"{"permissions":{"deny":["read_file(/s/*.pem)"]}}"#;
        assert!(antigravity_denies_read(
            glob,
            Path::new("/s/a.pem"),
            cwd,
            Some(home)
        ));
    }

    #[test]
    fn test_claude_read_pattern_anchors() {
        let cwd = Path::new("/w/p");
        let home = Path::new("/h");
        let denied = |pattern: &str, path: &str| {
            claude_read_matches(&patterns(&[pattern]), Path::new(path), cwd, Some(home))
        };
        assert!(denied("//etc/passwd", "/etc/passwd"));
        assert!(denied("//etc/**", "/etc/a/b"));
        assert!(!denied("//etc/passwd", "/w/p/etc/passwd"));
        assert!(denied("~/.ssh/**", "/h/.ssh/id"));
        assert!(!denied("~/.ssh/**", "/w/p/.ssh/id"));
        assert!(denied(".env", ".env"));
        assert!(denied(".env", "a/b/.env"));
        assert!(denied("./.env", "/w/p/./.env"));
        assert!(denied("*.pem", "/other/k.pem"));
        assert!(denied("secrets/**", "x/secrets/a"));
        assert!(denied("secrets", "secrets/a"));
        assert!(denied("../up/**", "/w/up/a"));
        assert!(denied(".env", "sub/../.env"));
        assert!(denied("//**", "anything"));
        assert!(!denied("!.env", ".env"));
        assert!(!denied(".env", "src/main.rs"));
        assert!(claude_read_matches(
            &patterns(&["~/x"]),
            Path::new("a"),
            cwd,
            None
        ));
    }

    #[cfg(unix)]
    #[test]
    fn test_read_rules_follow_symlinks_both_ways() {
        let tmp = test_isolation::tempdir();
        let real = tmp.path().join("real");
        write(&real.join("key"), "k");
        std::os::unix::fs::symlink(&real, tmp.path().join("link")).expect("link");
        std::os::unix::fs::symlink(real.join("key"), tmp.path().join("alias")).expect("link");
        let cwd = tmp.path();
        let denied = |pattern: String, path: &str| {
            claude_read_matches(&[pattern], Path::new(path), cwd, None)
        };
        let abs = |name: &str| format!("/{}", tmp.path().join(name).display());

        // The rule names the target, the command a link to it.
        assert!(denied(abs("real/key"), "link/key"));
        assert!(denied(abs("real/key"), "alias"));
        // The rule names a link, the command the target.
        assert!(denied(abs("link/key"), "real/key"));
        assert!(denied(abs("link/**"), "real/key"));
        assert!(denied("alias".to_string(), "real/key"));
        // The rule names the link the command uses.
        assert!(denied(abs("alias"), "alias"));
    }

    #[test]
    fn test_claude_rules_block_deny_and_ask_only() {
        let tmp = test_isolation::tempdir();
        write(
            &tmp.path().join(".claude/settings.json"),
            r#"{"permissions":{"deny":["Bash(git log:*)","Read(/secret/**)"],"ask":["Bash(cat private/a b)","Read(.env)"],"allow":["Bash(ls:*)"]}}"#,
        );
        let _cwd = test_isolation::enter(tmp.path());
        user_env::with_path("CLAUDE_CONFIG_DIR", Some(tmp.path().join("cfg")), || {
            assert!(blocked(&argv("git log -3"), Host::Claude));
            // Quoting the argument does not dodge the rule.
            assert!(blocked(
                &["cat".to_string(), "private/a b".to_string()],
                Host::Claude
            ));
            assert!(!blocked(&argv("ls -la"), Host::Claude));
            assert!(!blocked(&argv("git status"), Host::Claude));
            assert!(read_denied(Path::new("secret/a"), Host::Claude));
            assert!(read_denied(&tmp.path().join("secret/a"), Host::Claude));
            assert!(read_denied(Path::new(".env"), Host::Claude));
            assert!(!read_denied(Path::new("src/a"), Host::Claude));
        });
    }

    #[test]
    fn test_unparsable_claude_settings_deny_everything() {
        let tmp = test_isolation::tempdir();
        write(&tmp.path().join(".claude/settings.json"), "{");
        let _cwd = test_isolation::enter(tmp.path());
        user_env::with_path("CLAUDE_CONFIG_DIR", Some(tmp.path().join("cfg")), || {
            assert!(read_denied(Path::new("a"), Host::Claude));
            assert!(blocked(&argv("ls"), Host::Claude));
        });
    }

    #[test]
    fn test_antigravity_settings_are_read_from_home() {
        let tmp = test_isolation::tempdir();
        let _cwd = test_isolation::enter(tmp.path());
        test_isolation::with_root(tmp.path(), || {
            assert!(!blocked(&argv("ls"), Host::Antigravity));
            assert!(!read_denied(Path::new("a"), Host::Antigravity));
            write(
                &tmp.path().join(".gemini/antigravity-cli/settings.json"),
                r#"{"permissions":{"deny":["command(ls)","read_file(a)"]}}"#,
            );
            assert!(blocked(&argv("ls"), Host::Antigravity));
            assert!(read_denied(Path::new("a"), Host::Antigravity));
        });
    }

    #[test]
    fn test_other_hosts_are_blocked() {
        for host in [
            Host::Cursor,
            Host::Trae,
            Host::Gemini,
            Host::Droid,
            Host::Vibe,
            Host::OpenCode,
        ] {
            assert!(blocked(&argv("ls"), host), "{host:?}");
            assert!(read_denied(Path::new("a"), host), "{host:?}");
        }
        assert!(blocked(&[], Host::Claude));
    }
}
