//! `rtk heal`: runs a command, and repairs it only when it was written wrongly.
//!
//! A rule names the one argument a tool rejected; the tool's own suggestion or
//! a local model proposes a replacement; RTK validates it and checks it against
//! the host's permission rules before running it once. Anything else, including
//! every genuine failure, is returned exactly as it ran.

pub mod client;
pub mod debug_log;
pub mod fix;
pub mod policy;
pub mod rules;
pub mod safety;

use crate::cmds::system::search;
use crate::core::config::{self, Config, ResolvedHealConfig};
use crate::core::shell::{
    Launch, command_from_args, display_command, program_name, quote_word, spawn_failure,
};
use crate::core::tracking::{HealRecord, Tracker};
use crate::core::{user_dirs, user_env};
use crate::discover::registry::rewrite_command;
use crate::hooks::permissions::Host;
use anyhow::{Context, Result};
use client::ModelReply;
use debug_log::Trace;
use rules::{ErrorKind, InvocationError};
use std::borrow::Cow;
use std::cell::Cell;
use std::io::{self, Write};
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::time::Instant;

/// The agent hosts `rtk heal` checks permission rules for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum HealHost {
    Claude,
    Codex,
    Antigravity,
}

impl From<HealHost> for Host {
    fn from(host: HealHost) -> Self {
        match host {
            HealHost::Claude => Host::Claude,
            HealHost::Codex => Host::Codex,
            HealHost::Antigravity => Host::Antigravity,
        }
    }
}

/// One run of a command, its output as bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ran {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub exit_code: i32,
    pub signalled: bool,
}

/// What `rtk heal` prints and exits with, and what it records.
#[derive(Debug)]
pub struct HealOutcome {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub exit_code: i32,
    /// `None` when there was nothing to repair.
    pub record: Option<HealRecord>,
}

/// Run `command` through `run`, and repair it once if a rule says it was
/// written wrongly. Every other result is returned as it ran.
#[cfg(test)]
pub fn execute(
    command: &[String],
    cfg: &ResolvedHealConfig,
    host: Host,
    run: &dyn Fn(&[String]) -> Result<Ran>,
) -> Result<HealOutcome> {
    execute_traced(command, cfg, host, run, &mut Trace::default())
}

/// [`execute`], also filling `trace` with what it decided, for the debug log.
/// `trace` is plain data: filling it does no I/O and changes nothing `execute`
/// returns.
pub fn execute_traced(
    command: &[String],
    cfg: &ResolvedHealConfig,
    host: Host,
    run: &dyn Fn(&[String]) -> Result<Ran>,
    trace: &mut Trace,
) -> Result<HealOutcome> {
    *trace = Trace::new(display_command(command));
    // Only a command heal handles is ever logged.
    trace.loggable = safety::is_eligible_argv(command);
    let first = match run(command) {
        Ok(first) => first,
        Err(error) => {
            trace.outcome = "spawn-failed";
            return Err(error);
        }
    };
    let stderr = String::from_utf8_lossy(&first.stderr).into_owned();
    trace.first_exit = Some(first.exit_code);
    if first.exit_code != 0 {
        trace.stderr_excerpt = Trace::excerpt(&stderr);
    }
    if first.signalled {
        trace.outcome = "skipped-signalled";
    }
    let error = (!first.signalled && safety::is_eligible_argv(command))
        .then(|| rules::detect(command, first.exit_code, &first.stdout, &stderr))
        .flatten();
    let Some(error) = error else {
        return Ok(original(first, None));
    };
    trace.detected = Some((
        error.rule.to_string(),
        match error.kind {
            ErrorKind::UnknownFlag => "unknown-flag",
            ErrorKind::MissingPath => "missing-path",
        },
        command[error.arg_index].clone(),
    ));
    trace.outcome = "rejected";

    let bad = command[error.arg_index].as_str();
    let mut record = HealRecord {
        command: display_command(command),
        rule: error.rule,
        fix: None,
        source: None,
        outcome: "rejected",
        model_ms: None,
    };
    let Some(replacement) = propose(command, &error, &stderr, cfg, host, &mut record, trace) else {
        return Ok(original(first, Some(record)));
    };

    let mut fixed = command.to_vec();
    fixed[error.arg_index] = replacement;
    let shown = display_command(&fixed);
    record.fix = Some(shown.clone());
    trace.replacement = Some(shown.clone());
    if !safety::is_eligible_argv(&fixed) {
        trace.verdict = Some("not-eligible".to_string());
        return Ok(original(first, Some(record)));
    }
    // A repair must not read more than the command asked for, where the
    // rules limit what may be read.
    let widens = widens_read(command, &fixed) && policy::has_read_rules(host);
    if widens || policy::blocked(&fixed, host) {
        record.outcome = "refused";
        trace.outcome = "refused";
        trace.verdict = Some(
            if widens {
                "refused: widens-read"
            } else {
                "refused: rules"
            }
            .to_string(),
        );
        let mut outcome = original(first, Some(record));
        if !outcome.stderr.is_empty() && !outcome.stderr.ends_with(b"\n") {
            outcome.stderr.push(b'\n');
        }
        let refusal = format!("rtk: not run, your rules cover it: {shown}\n");
        outcome.stderr.extend_from_slice(refusal.as_bytes());
        return Ok(outcome);
    }

    // A rerun that cannot start, or fails the same way, leaves the original.
    let second = match run(&fixed) {
        Ok(second) => second,
        Err(_) => {
            record.outcome = "still_broken";
            trace.outcome = "still-broken";
            trace.verdict = Some("rejected: rerun-failed".to_string());
            return Ok(original(first, Some(record)));
        }
    };
    trace.rerun_exit = Some(second.exit_code);
    let second_stderr = String::from_utf8_lossy(&second.stderr);
    if rules::detect(&fixed, second.exit_code, &second.stdout, &second_stderr).is_some() {
        record.outcome = "still_broken";
        trace.outcome = "still-broken";
        trace.verdict = Some("rejected: still-broken".to_string());
        return Ok(original(first, Some(record)));
    }

    record.outcome = "fixed";
    trace.outcome = "fixed";
    trace.verdict = Some("accepted".to_string());
    let banner = match error.kind {
        ErrorKind::UnknownFlag => format!(
            "[rtk: `{bad}` is not a {} option; ran `{shown}`]\n",
            error.tool
        ),
        ErrorKind::MissingPath => format!("[rtk: `{bad}` does not exist; ran `{shown}`]\n"),
    };
    let mut stdout = banner.into_bytes();
    stdout.extend_from_slice(&second.stdout);
    Ok(HealOutcome {
        stdout,
        stderr: second.stderr,
        exit_code: second.exit_code,
        record: Some(record),
    })
}

/// What `ran` printed and exited with, unchanged.
fn original(ran: Ran, record: Option<HealRecord>) -> HealOutcome {
    HealOutcome {
        stdout: ran.stdout,
        stderr: ran.stderr,
        exit_code: ran.exit_code,
        record,
    }
}

/// The argument to put in place of the one `error` names, once validated: the
/// tool's own suggestion, or the model's. `None` when there is none; `record`
/// says why and where an answer came from.
fn propose(
    command: &[String],
    error: &InvocationError,
    stderr: &str,
    cfg: &ResolvedHealConfig,
    host: Host,
    record: &mut HealRecord,
    trace: &mut Trace,
) -> Option<String> {
    let bad = command[error.arg_index].as_str();
    let Ok(cwd) = user_dirs::current_dir() else {
        trace.verdict = Some("rejected: no-cwd".to_string());
        return None;
    };
    let candidates = match error.kind {
        ErrorKind::UnknownFlag => {
            if let Some(suggestion) = error.suggestion.as_deref() {
                // The tool names the flag alone; the value stays as written.
                let suggestion = match bad.split_once('=') {
                    Some((_, value)) if !suggestion.contains('=') => {
                        format!("{suggestion}={value}")
                    }
                    _ => suggestion.to_string(),
                };
                if fix::valid_flag(command, bad, &suggestion) {
                    record.source = Some("tool");
                    trace.source = "tool-suggestion";
                    return Some(suggestion);
                }
            }
            Vec::new()
        }
        ErrorKind::MissingPath => {
            // `read_denied` sees a path and its parents, not what a search or
            // a listing reads below a directory.
            let offer_directories =
                reads_directories(error.tool, &command[1..]) && !policy::has_read_rules(host);
            let denied = |path: &Path| {
                policy::read_denied(path, host) || (!offer_directories && path.is_dir())
            };
            let candidates = fix::path_candidates(&cwd, bad, &denied);
            // Nothing the model may pick: no request, and the record stays
            // `rejected` with no source, since no fix was ever proposed.
            if candidates.is_empty() {
                trace.verdict = Some("rejected: no-candidates".to_string());
                return None;
            }
            candidates
        }
    };

    let command_line = display_command(command);
    let cwd = cwd.display().to_string();
    let request = client::RepairRequest {
        cwd: &cwd,
        command: &command_line,
        bad_arg: bad,
        stderr,
        candidates: &candidates,
    };
    let started = Instant::now();
    let (reply, model_outcome) = client::request_replacement_traced(cfg, &request);
    let model_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    record.model_ms = Some(model_ms);
    record.source = Some("model");
    trace.source = "model";
    trace.model_ms = Some(model_ms);
    trace.model_outcome = Some(model_outcome);
    let replacement = match reply {
        ModelReply::Replacement(replacement) => replacement,
        ModelReply::Invalid => {
            trace.verdict = Some("rejected: no-usable-answer".to_string());
            return None;
        }
        ModelReply::Unavailable => {
            record.outcome = "model_unavailable";
            trace.outcome = "model-unavailable";
            trace.verdict = Some("rejected: model-unavailable".to_string());
            return None;
        }
    };
    let valid = match error.kind {
        ErrorKind::UnknownFlag => fix::valid_flag(command, bad, &replacement),
        ErrorKind::MissingPath => candidates.contains(&replacement),
    };
    if !valid {
        trace.verdict = Some(
            match error.kind {
                ErrorKind::UnknownFlag => "rejected: not-a-valid-flag",
                ErrorKind::MissingPath => "rejected: not-a-candidate",
            }
            .to_string(),
        );
    }
    valid.then_some(replacement)
}

/// Whether `tool`, given `args`, reads a directory named as an operand.
fn reads_directories(tool: &str, args: &[String]) -> bool {
    match tool {
        "grep" => search::grep_reads_directories(args),
        "rg" | "ls" | "find" => true,
        _ => false,
    }
}

/// Run `argv` the way RTK runs it with heal off: through its filter when
/// `rtk rewrite` has one, else as it is. With `inherit_stdin`, the command reads
/// rtk's own stdin, as it would unwrapped.
fn run_filtered(argv: &[String], inherit_stdin: bool) -> Result<Ran> {
    let stdin = || {
        if inherit_stdin {
            Stdio::inherit()
        } else {
            Stdio::null()
        }
    };
    let Some(args) = filtered_argv(argv) else {
        return run_raw(argv, stdin());
    };
    let exe = std::env::current_exe().context("Failed to locate the rtk executable")?;
    let mut cmd = Command::new(exe);
    cmd.args(&args).stdin(stdin());
    english_messages(&mut cmd);
    let output = cmd.output().context("Failed to run the filtered command")?;
    Ok(ran_from(output))
}

/// Stands in for one argument while the command passes through the rewrite as
/// a string.
const PLACEHOLDER: &str = "RTKHEALARG";

/// The arguments for `rtk` that run `argv` through its filter, or `None` to
/// run it raw: when there is no filter, or when the arguments could not be
/// carried through the rewrite unchanged.
///
/// The rewrite works on a command string, and the argv must not be rebuilt by
/// splitting one. Each argument that needs quoting is replaced by a plain
/// placeholder, the placeholder command is rewritten and split, and the
/// placeholders are mapped back to the original arguments. That is accepted
/// only if each placeholder comes back exactly once, and rewriting the real
/// command gives the same string with every placeholder quoted back in: a
/// rewrite that reads an argument's content (`head -n 5 'a b'`) runs raw.
fn filtered_argv(argv: &[String]) -> Option<Vec<String>> {
    let plain = |word: &str| matches!(quote_word(word), Cow::Borrowed(_));
    let (program, _) = argv.split_first()?;
    if !plain(program) {
        return None;
    }
    // A stem no argument contains, so no placeholder can be taken for one.
    let mut stem = PLACEHOLDER.to_string();
    while argv.iter().any(|arg| arg.contains(&stem)) {
        stem.push('X');
    }
    // `Z` ends each placeholder, so none is a prefix of another.
    let standins: Vec<Option<String>> = argv
        .iter()
        .enumerate()
        .map(|(i, arg)| (!plain(arg)).then(|| format!("{stem}{i}Z")))
        .collect();
    let placeheld: Vec<&str> = argv
        .iter()
        .zip(&standins)
        .map(|(arg, standin)| standin.as_deref().unwrap_or(arg))
        .collect();

    let (excluded, prefixes) = config::hook_rewrite_params();
    let rewritten = rewrite_command(&display_command(&placeheld), &excluded, &prefixes)?;
    let words: Vec<&str> = rewritten.split(' ').collect();
    let ["rtk", subcommand, ..] = words.as_slice() else {
        return None;
    };
    if *subcommand == "heal" || !words.iter().all(|w| plain(w)) {
        return None;
    }
    let original_of = |word: &str| {
        standins
            .iter()
            .position(|standin| standin.as_deref() == Some(word))
            .map(|i| &argv[i])
    };
    for standin in standins.iter().flatten() {
        if words.iter().filter(|w| **w == standin).count() != 1 {
            return None;
        }
    }
    if words
        .iter()
        .any(|w| w.contains(&stem) && original_of(w).is_none())
    {
        return None;
    }

    let expected = words
        .iter()
        .map(|w| original_of(w).map_or(Cow::Borrowed(*w), |arg| quote_word(arg)))
        .collect::<Vec<_>>()
        .join(" ");
    if rewrite_command(&display_command(argv), &excluded, &prefixes)? != expected {
        return None;
    }
    Some(
        words[1..]
            .iter()
            .map(|w| original_of(w).map_or_else(|| w.to_string(), String::clone))
            .collect(),
    )
}

/// Makes `cmd` print the English messages the rules match, wherever it runs.
///
/// `LC_MESSAGES` picks the language of messages. GNU gettext reads `LANGUAGE`
/// before it, so that is set too. `LC_ALL` overrides both, so it is dropped; its
/// value moves to the other categories (`LC_CTYPE` and the rest), which keeps
/// the user's encoding, sort order and number formats. Only heal's own children
/// get this.
fn english_messages(cmd: &mut Command) {
    if let Some(all) = user_env::var_os("LC_ALL") {
        for category in [
            "LC_CTYPE",
            "LC_COLLATE",
            "LC_TIME",
            "LC_NUMERIC",
            "LC_MONETARY",
        ] {
            cmd.env(category, &all);
        }
    }
    cmd.env("LC_MESSAGES", "C")
        .env("LANGUAGE", "C")
        .env_remove("LC_ALL");
}

/// Flags that make a search or a find reach hidden, ignored, symlinked or binary
/// files it would not have read.
const WIDENING_LONG: &[&str] = &[
    "--hidden",
    "--no-ignore",
    "--unrestricted",
    "--follow",
    "--text",
    "--binary",
];

/// Whether `fixed`, the command `old` with one flag replaced, reads more than
/// `old` would have: it turns on recursion, or adds a flag that reaches hidden,
/// ignored, symlinked or binary files.
fn widens_read(old: &[String], fixed: &[String]) -> bool {
    let program = fixed
        .first()
        .and_then(|arg| Path::new(arg).file_name()?.to_str());
    let changed = || old.iter().zip(fixed).filter(|(was, now)| was != now);
    let widening_flag = match program {
        Some("rg" | "grep") => changed().any(|(_, now)| {
            now.split('=')
                .next()
                .is_some_and(|flag| WIDENING_LONG.iter().any(|w| flag.starts_with(w)))
        }),
        Some("find") => changed().any(|(_, now)| now == "-follow"),
        _ => false,
    };
    widening_flag
        || match program {
            Some("grep") => {
                search::grep_reads_directories(&fixed[1..])
                    && !search::grep_reads_directories(&old[1..])
            }
            // `-R` is a single-dash flag, which a repair never adds.
            Some("ls") => changed().any(|(_, now)| {
                now.strip_prefix("--")
                    .is_some_and(|name| name.len() >= 3 && "recursive".starts_with(name))
            }),
            _ => false,
        }
}

fn ran_from(output: Output) -> Ran {
    Ran {
        exit_code: crate::core::utils::exit_code_from_output(&output, "heal"),
        signalled: output.status.code().is_none(),
        stdout: output.stdout,
        stderr: output.stderr,
    }
}

fn english_run(cmd: &mut Command, stdin: Stdio) -> Result<Output> {
    english_messages(cmd);
    cmd.stdin(stdin)
        .output()
        .context("Failed to execute command")
}

fn run_raw(command: &[String], stdin: Stdio) -> Result<Ran> {
    let unrunnable = |message: String, code| Ran {
        stdout: Vec::new(),
        stderr: message.into_bytes(),
        exit_code: code,
        signalled: false,
    };
    match command_from_args(command, None).context("Failed to prepare command")? {
        Launch::Ready(mut cmd) => match english_run(&mut cmd, stdin) {
            Ok(output) => Ok(ran_from(output)),
            Err(error) => match spawn_failure(program_name(command, None), &error) {
                Some(outcome) => Ok(unrunnable(outcome.message, outcome.code)),
                None => Err(error),
            },
        },
        Launch::Unrunnable(outcome) => Ok(unrunnable(outcome.message, outcome.code)),
    }
}

pub fn run(
    command: &[String],
    host: Host,
    timeout_ms: Option<u64>,
    model: Option<&str>,
    verbose: u8,
) -> Result<i32> {
    let heal_config = Config::load().map(|c| c.heal).unwrap_or_default();
    let base_cfg = heal_config.resolve();

    let cfg = ResolvedHealConfig {
        enabled: true,
        endpoint: base_cfg.endpoint,
        model: model.map(|m| m.to_string()).unwrap_or(base_cfg.model),
        api_key: base_cfg.api_key,
        timeout_ms: timeout_ms.unwrap_or(base_cfg.timeout_ms),
    };

    // Only the command as written reads stdin; a repair runs without it.
    let first = Cell::new(true);
    let run_once = |argv: &[String]| run_filtered(argv, first.replace(false));
    let mut trace = Trace::default();
    let outcome = match execute_traced(command, &cfg, host, &run_once, &mut trace) {
        Ok(outcome) => outcome,
        Err(error) => {
            trace.log(heal_config.debug_log);
            return Err(error);
        }
    };
    let _ = io::stdout().write_all(&outcome.stdout);
    let _ = io::stderr().write_all(&outcome.stderr);

    // After the command's output is out; the log is opened only now.
    trace.log(heal_config.debug_log);

    if let Some(record) = &outcome.record {
        if verbose > 0 {
            eprintln!("rtk heal: {} ({})", record.outcome, record.rule);
        }
        // A heal that cannot be recorded still ran.
        let _ = Tracker::new().and_then(|tracker| tracker.record_heal(record));
    }

    Ok(outcome.exit_code)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::http::test_server::serve_once;
    use crate::core::shell::display_args;
    use crate::core::test_isolation;
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::fs;
    use std::path::Path;

    const GIT_LOG: &str = include_str!("../../../../tests/fixtures/heal/git_log_flag.txt");
    const CARGO_TEST: &str = include_str!("../../../../tests/fixtures/heal/cargo_test_flag.txt");
    const LS: &str = include_str!("../../../../tests/fixtures/heal/ls_path.txt");
    const GREP_FLAG: &str = include_str!("../../../../tests/fixtures/heal/grep_flag.txt");
    const GREP_PATH: &str = include_str!("../../../../tests/fixtures/heal/grep_path.txt");
    const CAT_READ: &str = include_str!("../../../../tests/fixtures/heal/cat_path_read.txt");
    const HEAD_READ: &str = include_str!("../../../../tests/fixtures/heal/head_path_read.txt");
    const TAIL: &str = include_str!("../../../../tests/fixtures/heal/tail_path.txt");
    const CAT_QUOTED: &str = include_str!("../../../../tests/fixtures/heal/cat_path_quoted.txt");

    fn argv(cmd: &str) -> Vec<String> {
        cmd.split_whitespace().map(String::from).collect()
    }

    fn ran(stdout: &[u8], stderr: &str, exit_code: i32) -> Ran {
        Ran {
            stdout: stdout.to_vec(),
            stderr: stderr.as_bytes().to_vec(),
            exit_code,
            signalled: false,
        }
    }

    fn unreachable() -> ResolvedHealConfig {
        model_at("http://127.0.0.1:1/v1".to_string())
    }

    fn model_at(endpoint: String) -> ResolvedHealConfig {
        ResolvedHealConfig {
            enabled: true,
            endpoint,
            model: "test".to_string(),
            api_key: None,
            timeout_ms: 2000,
        }
    }

    /// A model that answers `content` once, and what `execute` made of `command`
    /// whose runs return `runs` in turn. Also the argv of every run.
    fn heal_with(
        cfg: &ResolvedHealConfig,
        command: &[String],
        runs: Vec<Ran>,
    ) -> (HealOutcome, Vec<Vec<String>>) {
        let calls = RefCell::new(Vec::new());
        let runs = RefCell::new(VecDeque::from(runs));
        let run = |argv: &[String]| {
            calls.borrow_mut().push(argv.to_vec());
            Ok(runs
                .borrow_mut()
                .pop_front()
                .expect("no more runs expected"))
        };
        let outcome = execute(command, cfg, Host::Claude, &run).expect("execute");
        (outcome, calls.into_inner())
    }

    /// [`heal_with`] against a model that answers `content`.
    fn heal_by_model(
        content: &str,
        command: &[String],
        runs: Vec<Ran>,
    ) -> (HealOutcome, Vec<Vec<String>>) {
        let body = serde_json::json!({"choices": [{"message": {"content": content}}]});
        let (port, _server) = serve_once(body.to_string());
        heal_with(
            &model_at(format!("http://127.0.0.1:{port}/v1")),
            command,
            runs,
        )
    }

    /// Runs `f` in a project directory of its own, with a home of its own.
    fn in_project<R>(f: impl FnOnce(&Path) -> R) -> R {
        let tmp = test_isolation::tempdir();
        let home = tmp.path().join("home");
        let project = tmp.path().join("project");
        fs::create_dir_all(&home).expect("mkdir");
        fs::create_dir_all(project.join(".git")).expect("mkdir");
        let _cwd = test_isolation::enter(&project);
        test_isolation::with_root(&home, || f(&project))
    }

    fn claude_rules(project: &Path, permissions: &str) {
        let dir = project.join(".claude");
        fs::create_dir_all(&dir).expect("mkdir");
        fs::write(
            dir.join("settings.json"),
            format!(r#"{{"permissions":{permissions}}}"#),
        )
        .expect("write");
    }

    fn outcome_of(outcome: &HealOutcome) -> &'static str {
        outcome.record.as_ref().expect("a record").outcome
    }

    fn text(bytes: &[u8]) -> &str {
        std::str::from_utf8(bytes).expect("utf-8")
    }

    #[test]
    fn success_is_byte_identical() {
        in_project(|_| {
            let stdout = b"\xff\xfe not utf-8\n".as_slice();
            let (outcome, calls) = heal_with(
                &unreachable(),
                &argv("git log -3"),
                vec![ran(stdout, "", 0)],
            );
            assert_eq!(outcome.stdout, stdout);
            assert_eq!(outcome.exit_code, 0);
            assert!(outcome.record.is_none());
            assert_eq!(calls.len(), 1);
        });
    }

    #[test]
    fn real_failure_makes_no_request() {
        in_project(|_| {
            let stderr = "thread 'x' panicked: No such file or directory (os error 2)\n";
            let stdout = b"test result: FAILED. 1 failed\n".as_slice();
            let (outcome, calls) = heal_with(
                &unreachable(),
                &argv("cargo test"),
                vec![ran(stdout, stderr, 101)],
            );
            assert!(outcome.record.is_none());
            assert_eq!(
                (outcome.stdout.as_slice(), text(&outcome.stderr)),
                (stdout, stderr)
            );
            assert_eq!(outcome.exit_code, 101);
            assert_eq!(calls.len(), 1);
        });
    }

    #[test]
    fn tool_suggestion_skips_the_model() {
        in_project(|_| {
            let (outcome, calls) = heal_with(
                &unreachable(),
                &argv("cargo test --al-targets"),
                vec![ran(b"", CARGO_TEST, 1), ran(b"ok\n", "", 0)],
            );
            let record = outcome.record.as_ref().expect("a record");
            assert_eq!(record.source, Some("tool"));
            assert_eq!(record.outcome, "fixed");
            assert_eq!(record.model_ms, None);
            assert_eq!(calls[1], argv("cargo test --all-targets"));
        });
    }

    #[test]
    fn fixed_command_that_fails_keeps_its_exit_code() {
        in_project(|_| {
            let failures = b"test a ... FAILED\ntest result: FAILED. 0 passed; 1 failed\n";
            let (outcome, _) = heal_with(
                &unreachable(),
                &argv("cargo test --al-targets"),
                vec![ran(b"", CARGO_TEST, 1), ran(failures, "", 101)],
            );
            assert_eq!(outcome.exit_code, 101);
            let banner =
                "[rtk: `--al-targets` is not a cargo option; ran `cargo test --all-targets`]\n";
            assert_eq!(text(&outcome.stdout), format!("{banner}{}", text(failures)));
            assert_eq!(outcome_of(&outcome), "fixed");
        });
    }

    #[test]
    fn model_fixes_a_flag_with_the_flag_banner() {
        in_project(|_| {
            let log = "abc1234 fix: a\n";
            let (outcome, calls) = heal_by_model(
                "<replacement>--oneline</replacement>",
                &argv("git log --onelin -3"),
                vec![ran(b"", GIT_LOG, 128), ran(log.as_bytes(), "", 0)],
            );
            assert_eq!(
                text(&outcome.stdout),
                format!("[rtk: `--onelin` is not a git option; ran `git log --oneline -3`]\n{log}")
            );
            assert_eq!(outcome.exit_code, 0);
            assert_eq!(calls[1], argv("git log --oneline -3"));
            let record = outcome.record.as_ref().expect("a record");
            assert_eq!(
                (record.outcome, record.source, record.rule),
                ("fixed", Some("model"), "git-flag")
            );
            assert_eq!(record.command, "git log --onelin -3");
            assert_eq!(record.fix.as_deref(), Some("git log --oneline -3"));
            assert!(record.model_ms.is_some());
        });
    }

    #[test]
    fn model_fixes_a_path_with_the_path_banner() {
        in_project(|project| {
            fs::create_dir(project.join("src")).expect("mkdir");
            let (outcome, calls) = heal_by_model(
                "<replacement>src</replacement>",
                &argv("ls srcc"),
                vec![ran(b"", LS, 2), ran(b"main.rs\n", "", 0)],
            );
            assert_eq!(
                text(&outcome.stdout),
                "[rtk: `srcc` does not exist; ran `ls src`]\nmain.rs\n"
            );
            assert_eq!(calls[1], argv("ls src"));
        });
    }

    #[test]
    fn still_broken_returns_the_original() {
        in_project(|_| {
            let (outcome, calls) = heal_by_model(
                "<replacement>--oneline</replacement>",
                &argv("git log --onelin -3"),
                vec![
                    ran(b"", GIT_LOG, 128),
                    ran(b"", "fatal: unrecognized argument: --oneline\n", 128),
                ],
            );
            assert_eq!(outcome.stdout, b"");
            assert_eq!(text(&outcome.stderr), GIT_LOG);
            assert_eq!(outcome.exit_code, 128);
            assert_eq!(outcome_of(&outcome), "still_broken");
            assert_eq!(calls.len(), 2);
        });
    }

    #[test]
    fn prose_reply_is_rejected() {
        in_project(|_| {
            let (outcome, calls) = heal_by_model(
                "Use --oneline instead.",
                &argv("git log --onelin -3"),
                vec![ran(b"", GIT_LOG, 128)],
            );
            assert_eq!(outcome_of(&outcome), "rejected");
            assert_eq!(text(&outcome.stderr), GIT_LOG);
            assert_eq!(outcome.exit_code, 128);
            assert_eq!(calls.len(), 1);
        });
    }

    #[test]
    fn two_arguments_are_rejected() {
        in_project(|_| {
            let (outcome, calls) = heal_by_model(
                "<replacement>--oneline -p</replacement>",
                &argv("git log --onelin -3"),
                vec![ran(b"", GIT_LOG, 128)],
            );
            assert_eq!(outcome_of(&outcome), "rejected");
            assert_eq!(calls.len(), 1);
        });
    }

    #[test]
    fn unreachable_model_is_recorded() {
        in_project(|_| {
            let (outcome, calls) = heal_with(
                &unreachable(),
                &argv("git log --onelin -3"),
                vec![ran(b"", GIT_LOG, 128)],
            );
            assert_eq!(outcome_of(&outcome), "model_unavailable");
            assert_eq!(text(&outcome.stderr), GIT_LOG);
            assert_eq!(calls.len(), 1);
        });
    }

    #[test]
    fn refused_command_is_not_run() {
        in_project(|project| {
            claude_rules(project, r#"{"deny":["Bash(git log --oneline:*)"]}"#);
            let (outcome, calls) = heal_by_model(
                "<replacement>--oneline</replacement>",
                &argv("git log --onelin -3"),
                vec![ran(b"", GIT_LOG, 128)],
            );
            assert_eq!(calls.len(), 1);
            assert_eq!(outcome_of(&outcome), "refused");
            assert_eq!(outcome.exit_code, 128);
            let stderr = text(&outcome.stderr);
            assert!(stderr.starts_with(GIT_LOG));
            assert!(
                stderr.ends_with("rtk: not run, your rules cover it: git log --oneline -3\n"),
                "{stderr}"
            );
        });
    }

    #[test]
    fn spaced_file_name_stays_one_argument() {
        in_project(|project| {
            fs::write(project.join("my file.txt"), "hello\n").expect("write");
            let command = vec!["cat".to_string(), "my fil.txt".to_string()];
            let (outcome, calls) = heal_by_model(
                "<replacement>my file.txt</replacement>",
                &command,
                vec![ran(b"", CAT_QUOTED, 1), ran(b"hello\n", "", 0)],
            );
            assert_eq!(calls[1], ["cat", "my file.txt"]);
            assert_eq!(
                text(&outcome.stdout),
                "[rtk: `my fil.txt` does not exist; ran `cat 'my file.txt'`]\nhello\n"
            );
        });
    }

    #[test]
    fn path_error_without_candidates_makes_no_request() {
        in_project(|_| {
            // An unreachable model would be recorded as unavailable.
            let (outcome, calls) =
                heal_with(&unreachable(), &argv("ls srcc"), vec![ran(b"", LS, 2)]);
            let record = outcome.record.as_ref().expect("a record");
            assert_eq!((record.outcome, record.source), ("rejected", None));
            assert_eq!(record.model_ms, None);
            assert_eq!(calls.len(), 1);
        });
    }

    #[test]
    fn model_path_answer_must_be_a_candidate() {
        in_project(|project| {
            for dir in ["src", "docs"] {
                fs::create_dir(project.join(dir)).expect("mkdir");
            }
            let (outcome, calls) = heal_by_model(
                "<replacement>docs</replacement>",
                &argv("ls srcc"),
                vec![ran(b"", LS, 2)],
            );
            assert_eq!(outcome_of(&outcome), "rejected");
            assert_eq!(calls.len(), 1);
        });
    }

    #[test]
    fn search_is_not_pointed_at_a_directory_when_reads_are_restricted() {
        in_project(|project| {
            fs::create_dir(project.join("src")).expect("mkdir");
            claude_rules(project, r#"{"deny":["Read(.env)"]}"#);
            let (outcome, calls) = heal_with(
                &unreachable(),
                &argv("grep -rn foo srcc"),
                vec![ran(b"", GREP_PATH, 2)],
            );
            let record = outcome.record.as_ref().expect("a record");
            assert_eq!((record.outcome, record.source), ("rejected", None));
            assert_eq!(calls.len(), 1);
        });
        // Without read rules the directory is offered.
        in_project(|project| {
            fs::create_dir(project.join("src")).expect("mkdir");
            let (outcome, calls) = heal_by_model(
                "<replacement>src</replacement>",
                &argv("grep -rn foo srcc"),
                vec![ran(b"", GREP_PATH, 2), ran(b"src/a:1:foo\n", "", 0)],
            );
            assert_eq!(outcome_of(&outcome), "fixed");
            assert_eq!(calls[1], argv("grep -rn foo src"));
        });
    }

    #[test]
    fn flag_repair_that_turns_on_recursion_is_refused_when_reads_are_restricted() {
        let flag_error = || ran(b"", GREP_FLAG, 2);
        in_project(|project| {
            claude_rules(project, r#"{"deny":["Read(.env)"]}"#);
            let (outcome, calls) = heal_by_model(
                "<replacement>--recursive</replacement>",
                &argv("grep --recursivx foo ."),
                vec![flag_error()],
            );
            assert_eq!(outcome_of(&outcome), "refused");
            assert_eq!(calls.len(), 1);
            assert!(text(&outcome.stderr).contains("rtk: not run"));
        });
        // Without read rules the flag is fixed.
        in_project(|_| {
            let (outcome, calls) = heal_by_model(
                "<replacement>--recursive</replacement>",
                &argv("grep --recursivx foo ."),
                vec![flag_error(), ran(b"./a:foo\n", "", 0)],
            );
            assert_eq!(outcome_of(&outcome), "fixed");
            assert_eq!(calls[1], argv("grep --recursive foo ."));
        });
        // A repair that leaves recursion as it was is not widened.
        in_project(|project| {
            claude_rules(project, r#"{"deny":["Read(.env)"]}"#);
            let (outcome, _) = heal_by_model(
                "<replacement>--line-number</replacement>",
                &argv("grep -r --line-numbr foo ."),
                vec![
                    ran(b"", "grep: unrecognized option '--line-numbr'\n", 2),
                    ran(b"", "", 1),
                ],
            );
            assert_eq!(outcome_of(&outcome), "fixed");
        });
    }

    #[test]
    fn which_repairs_turn_on_recursion() {
        let on = |old: &str, new: &str| {
            let old = argv(old);
            let mut fixed = old.clone();
            fixed[1] = new.to_string();
            widens_read(&old, &fixed)
        };
        assert!(on("ls --recursiv", "--recursive"));
        assert!(on("ls --recur", "--recursive"));
        assert!(on("grep --recursivx foo .", "--recursive"));
        assert!(on(
            "grep --dereference-recursivx foo .",
            "--dereference-recursive"
        ));
        assert!(on(
            "grep --directoriez=recurse foo .",
            "--directories=recurse"
        ));
        assert!(!on("ls --reverss", "--reverse"));
        assert!(!on("grep --colr foo .", "--color"));
        assert!(!on("find --maxdepth", "--maxdepth"));
    }

    #[test]
    fn which_repairs_reach_more_files() {
        let on = |old: &str, new: &str| {
            let old = argv(old);
            let mut fixed = old.clone();
            fixed[1] = new.to_string();
            widens_read(&old, &fixed)
        };
        for (old, new) in [
            ("rg --hiden foo", "--hidden"),
            ("rg --no-ignor foo", "--no-ignore"),
            ("rg --no-ignore-vc foo", "--no-ignore-vcs"),
            ("rg --unrestrictd foo", "--unrestricted"),
            ("rg --folow foo", "--follow"),
            ("rg --tex foo", "--text"),
            ("grep --tex foo f", "--text"),
            ("find . -folow", "-follow"),
        ] {
            let mut fixed = argv(old);
            fixed[if old.starts_with("find") { 2 } else { 1 }] = new.to_string();
            assert!(widens_read(&argv(old), &fixed), "{old} -> {new}");
        }
        assert!(!on("rg --colr foo", "--color"));
        assert!(!on("rg --line-numbr foo", "--line-number"));
    }

    #[test]
    fn flag_repair_that_reaches_more_files_is_refused_when_reads_are_restricted() {
        let error = || ran(b"", "grep: unrecognized option '--tex'\n", 2);
        in_project(|project| {
            claude_rules(project, r#"{"deny":["Read(.env)"]}"#);
            let (outcome, calls) = heal_by_model(
                "<replacement>--text</replacement>",
                &argv("grep --tex foo f"),
                vec![error()],
            );
            assert_eq!(outcome_of(&outcome), "refused");
            assert_eq!(calls.len(), 1);
        });
        in_project(|_| {
            let (outcome, calls) = heal_by_model(
                "<replacement>--text</replacement>",
                &argv("grep --tex foo f"),
                vec![error(), ran(b"foo\n", "", 0)],
            );
            assert_eq!(outcome_of(&outcome), "fixed");
            assert_eq!(calls[1], argv("grep --text foo f"));
        });
    }

    #[test]
    fn english_messages_keep_the_users_locale() {
        let env_of = |all: Option<&str>| {
            user_env::with_vars(
                &[("LC_ALL", all), ("LC_CTYPE", Some("fr_FR.UTF-8"))],
                || {
                    let mut cmd = Command::new("tool");
                    english_messages(&mut cmd);
                    cmd.get_envs()
                        .map(|(k, v)| {
                            (
                                k.to_string_lossy().into_owned(),
                                v.map(|v| v.to_string_lossy().into_owned()),
                            )
                        })
                        .collect::<std::collections::HashMap<_, _>>()
                },
            )
        };
        let env = env_of(Some("de_DE.UTF-8"));
        for key in [
            "LC_CTYPE",
            "LC_COLLATE",
            "LC_TIME",
            "LC_NUMERIC",
            "LC_MONETARY",
        ] {
            assert_eq!(env[key].as_deref(), Some("de_DE.UTF-8"), "{key}");
        }
        assert_eq!(env["LC_ALL"], None);
        assert_eq!(env["LC_MESSAGES"].as_deref(), Some("C"));
        // Without LC_ALL the user's own categories are left alone.
        let env = env_of(None);
        assert!(!env.contains_key("LC_COLLATE"));
        assert!(!env.contains_key("LC_CTYPE"));
    }

    #[test]
    fn heal_runs_commands_with_english_messages() {
        let mut cmd = Command::new("tool");
        user_env::with_vars(&[("LC_ALL", None)], || english_messages(&mut cmd));
        let env: Vec<_> = cmd.get_envs().collect();
        let set = |key: &str| env.iter().find(|(k, _)| *k == key).map(|(_, v)| *v);
        assert_eq!(set("LC_MESSAGES"), Some(Some(std::ffi::OsStr::new("C"))));
        assert_eq!(set("LANGUAGE"), Some(Some(std::ffi::OsStr::new("C"))));
        assert_eq!(set("LC_ALL"), Some(None));
    }

    #[cfg(unix)]
    #[test]
    fn run_raw_gives_the_child_english_messages() {
        let script = r#"printf '%s-%s-%s' "$LC_MESSAGES" "$LANGUAGE" "${LC_ALL-unset}""#;
        let command = vec!["sh".to_string(), "-c".to_string(), script.to_string()];
        let ran = run_raw(&command, Stdio::null()).expect("run");
        assert_eq!(text(&ran.stdout), "C-C-unset");
    }

    fn grep_missing(command: &str) -> (Vec<String>, Ran) {
        (argv(command), ran(b"", GREP_PATH, 2))
    }

    fn assert_nothing_offered(outcome: &HealOutcome, calls: &[Vec<String>], context: &str) {
        let record = outcome.record.as_ref().expect("a record");
        assert_eq!(
            (record.outcome, record.source),
            ("rejected", None),
            "{context}"
        );
        assert_eq!(calls.len(), 1, "{context}");
    }

    const LS_SECRTE: &str = "ls: cannot access 'secrte': No such file or directory\n";

    #[test]
    fn ls_is_not_pointed_at_a_directory_whose_contents_are_denied() {
        for rule in ["secret/**", "./secret/**", "secret/*", "**/secret/**"] {
            for host in [Host::Claude, Host::Antigravity] {
                in_project(|project| {
                    fs::create_dir(project.join("secret")).expect("mkdir");
                    fs::write(project.join("secret/key"), "k").expect("write");
                    if host == Host::Claude {
                        claude_rules(project, &format!(r#"{{"deny":["Read({rule})"]}}"#));
                    } else {
                        let dir = project
                            .with_file_name("home")
                            .join(".gemini/antigravity-cli");
                        fs::create_dir_all(&dir).expect("mkdir");
                        fs::write(
                            dir.join("settings.json"),
                            format!(r#"{{"permissions":{{"deny":["read_file({rule})"]}}}}"#),
                        )
                        .expect("write");
                    }
                    let calls = RefCell::new(Vec::new());
                    let run = |argv: &[String]| {
                        calls.borrow_mut().push(argv.to_vec());
                        Ok(ran(b"", LS_SECRTE, 2))
                    };
                    let outcome =
                        execute(&argv("ls secrte"), &unreachable(), host, &run).expect("execute");
                    assert_nothing_offered(&outcome, &calls.borrow(), &format!("{host:?} {rule}"));
                });
            }
        }
    }

    #[test]
    fn a_command_that_cannot_read_a_directory_is_not_offered_one() {
        for (command, run) in [
            (argv("cat srcc"), ran(b"", CAT_READ, 1)),
            (argv("head srcc"), ran(b"", HEAD_READ, 1)),
            (argv("tail srcc"), ran(b"", TAIL, 1)),
            grep_missing("grep -c main srcc"),
            grep_missing("grep -n main srcc"),
            grep_missing("grep -e -r srcc"),
            grep_missing("grep -r -d skip main srcc"),
            grep_missing("grep main -- srcc -r"),
        ] {
            in_project(|project| {
                fs::create_dir(project.join("src")).expect("mkdir");
                let (outcome, calls) = heal_with(&unreachable(), &command, vec![run.clone()]);
                assert_nothing_offered(&outcome, &calls, &display_command(&command));
            });
        }
    }

    #[test]
    fn a_command_that_cannot_read_a_directory_is_still_offered_a_file() {
        in_project(|project| {
            fs::create_dir(project.join("src")).expect("mkdir");
            fs::write(project.join("src.c"), "main\n").expect("write");
            let (command, first) = grep_missing("grep -c main srcc");
            let (outcome, calls) = heal_by_model(
                "<replacement>src.c</replacement>",
                &command,
                vec![first, ran(b"1\n", "", 0)],
            );
            assert_eq!(outcome_of(&outcome), "fixed");
            assert_eq!(calls[1], argv("grep -c main src.c"));
        });
    }

    #[test]
    fn recursive_grep_is_offered_a_directory() {
        for flags in [
            "-r",
            "-R",
            "--recursive",
            "--dereference-recursive",
            "-rn",
            "-nR",
            "-d recurse",
        ] {
            in_project(|project| {
                fs::create_dir(project.join("src")).expect("mkdir");
                let (command, first) = grep_missing(&format!("grep {flags} main srcc"));
                let (outcome, calls) = heal_by_model(
                    "<replacement>src</replacement>",
                    &command,
                    vec![first, ran(b"src/a:main\n", "", 0)],
                );
                assert_eq!(outcome_of(&outcome), "fixed", "{flags}");
                assert_eq!(calls[1], argv(&format!("grep {flags} main src")));
            });
        }
    }

    #[test]
    fn which_commands_read_a_directory() {
        for tool in ["rg", "ls", "find"] {
            assert!(reads_directories(tool, &[]), "{tool}");
        }
        for tool in ["cat", "head", "tail", "grep"] {
            assert!(!reads_directories(tool, &argv("-n x")), "{tool}");
        }
    }

    #[test]
    fn a_denied_path_is_never_offered() {
        in_project(|project| {
            fs::create_dir(project.join("secret")).expect("mkdir");
            claude_rules(project, r#"{"deny":["Read(secret)"]}"#);
            let (outcome, calls) = heal_with(
                &unreachable(),
                &argv("ls secrte"),
                vec![ran(
                    b"",
                    "ls: cannot access 'secrte': No such file or directory\n",
                    2,
                )],
            );
            assert_eq!(outcome_of(&outcome), "rejected");
            assert_eq!(calls.len(), 1);
        });
    }

    #[test]
    fn signalled_run_is_returned_as_is() {
        in_project(|_| {
            let mut killed = ran(b"", GIT_LOG, 128);
            killed.signalled = true;
            let (outcome, calls) =
                heal_with(&unreachable(), &argv("git log --onelin"), vec![killed]);
            assert!(outcome.record.is_none());
            assert_eq!(calls.len(), 1);
        });
    }

    fn words(list: &[&str]) -> Vec<String> {
        list.iter().map(|w| w.to_string()).collect()
    }

    /// What `rtk rewrite` makes of `command` with heal off.
    fn heal_off(command: &[String]) -> Option<String> {
        let (excluded, prefixes) = config::hook_rewrite_params();
        rewrite_command(&display_command(command), &excluded, &prefixes)
    }

    #[test]
    fn filtered_argv_keeps_every_argument() {
        for command in [
            argv("git log --oneline -3"),
            words(&["grep", "-rn", "fn main", "src"]),
            words(&["find", ".", "-name", "*.rs"]),
            words(&["git", "log", "--format=%h %s"]),
            words(&["cat", "my file.txt"]),
            words(&["grep", "it's", "src"]),
            words(&["grep", "$HOME", "src"]),
            // An argument that looks like a placeholder is not taken for one.
            words(&["grep", "RTKHEALARG2Z", "a b"]),
        ] {
            let args = filtered_argv(&command).unwrap_or_else(|| panic!("{command:?}"));
            // The same filter heal off would run, with the same arguments.
            let shown = format!("rtk {}", display_args(&args));
            assert_eq!(Some(shown), heal_off(&command), "{command:?}");
            for arg in &command[1..] {
                assert!(args.contains(arg), "{command:?} lost {arg:?}");
            }
        }
        assert_eq!(
            filtered_argv(&words(&["cat", "my file.txt"])),
            Some(words(&["read", "my file.txt"]))
        );
    }

    #[test]
    fn filtered_argv_runs_raw_when_the_rewrite_reads_an_argument() {
        // Heal off has no filter for it, a placeholder would get one.
        let head = words(&["head", "-n", "5", "a b"]);
        assert_eq!(heal_off(&head), None);
        assert_eq!(filtered_argv(&head), None);
        // No filter at all.
        assert_eq!(filtered_argv(&argv("zq-no-such-tool a")), None);
        assert_eq!(filtered_argv(&[]), None);
    }

    /// Everything `execute_traced` decided, as the debug log writes it: the
    /// `run` line a command produced with debug logging on, and its outcome.
    fn logged_run(
        cfg: &ResolvedHealConfig,
        command: &[String],
        runs: Vec<Ran>,
    ) -> (HealOutcome, serde_json::Value, String) {
        let tmp = test_isolation::tempdir();
        let db = tmp.path().join("data").join("history.db");
        let db = db.display().to_string();
        let runs = RefCell::new(VecDeque::from(runs));
        let run = |_: &[String]| Ok(runs.borrow_mut().pop_front().expect("no more runs"));
        user_env::with_vars(
            &[
                ("RTK_DB_PATH", Some(db.as_str())),
                ("RTK_HEAL_DEBUG", Some("1")),
            ],
            || {
                let mut trace = Trace::default();
                let outcome =
                    execute_traced(command, cfg, Host::Claude, &run, &mut trace).expect("execute");
                trace.log(false);
                let text = fs::read_to_string(tmp.path().join("data").join(debug_log::FILE_NAME))
                    .expect("log file");
                assert_eq!(text.lines().count(), 1, "{text}");
                let line = serde_json::from_str(text.trim()).expect("json");
                (outcome, line, text)
            },
        )
    }

    #[test]
    fn debug_log_says_a_failure_was_not_an_invocation_error() {
        in_project(|_| {
            let stderr = "thread 'x' panicked: No such file or directory (os error 2)\n";
            let (_, line, _) = logged_run(
                &unreachable(),
                &argv("cargo test"),
                vec![ran(b"", stderr, 101)],
            );
            assert_eq!(line["event"], "run");
            assert_eq!(line["command"], "cargo test");
            assert_eq!(line["exit"], 101);
            assert!(
                line["stderr"]
                    .as_str()
                    .expect("excerpt")
                    .contains("panicked")
            );
            assert!(line["detected"].is_null());
            assert_eq!(line["source"], "none");
            assert_eq!(line["outcome"], "not-an-invocation-error");
        });
        in_project(|_| {
            let (_, line, _) = logged_run(&unreachable(), &argv("git log"), vec![ran(b"", "", 0)]);
            assert!(line["stderr"].is_null());
            assert_eq!(line["exit"], 0);
        });
    }

    #[test]
    fn debug_log_records_a_signalled_command() {
        in_project(|_| {
            let mut killed = ran(b"", "", 137);
            killed.signalled = true;
            let (_, line, _) = logged_run(&unreachable(), &argv("git log"), vec![killed]);
            assert_eq!(line["outcome"], "skipped-signalled");
        });
    }

    #[test]
    fn debug_log_records_a_fix_by_the_tools_suggestion() {
        in_project(|_| {
            let (_, line, _) = logged_run(
                &unreachable(),
                &argv("cargo test --al-targets"),
                vec![ran(b"", CARGO_TEST, 1), ran(b"ok\n", "", 0)],
            );
            assert_eq!(line["detected"]["kind"], "unknown-flag");
            assert_eq!(line["detected"]["arg"], "--al-targets");
            assert!(line["detected"]["rule"].is_string());
            assert_eq!(line["source"], "tool-suggestion");
            assert!(line["model"].is_null());
            assert_eq!(line["replacement"], "cargo test --all-targets");
            assert_eq!(line["rerun_exit"], 0);
            assert_eq!(line["outcome"], "fixed");
        });
    }

    #[test]
    fn debug_log_records_a_model_that_cannot_be_reached() {
        in_project(|_| {
            let (_, line, _) = logged_run(
                &unreachable(),
                &argv("git log --onelin -3"),
                vec![ran(b"", GIT_LOG, 128)],
            );
            assert_eq!(line["source"], "model");
            assert_eq!(line["model"], "unreachable");
            assert!(line["model_ms"].is_u64());
            assert_eq!(line["verdict"], "rejected: model-unavailable");
            assert_eq!(line["outcome"], "model-unavailable");
        });
    }

    #[test]
    fn debug_log_records_a_rejected_answer_without_quoting_it() {
        in_project(|_| {
            let body = serde_json::json!({"choices": [{"message": {"content":
                "<replacement>--SECRET-ANSWER one</replacement>"}}]});
            let (port, _server) = serve_once(body.to_string());
            let (_, line, text) = logged_run(
                &model_at(format!("http://127.0.0.1:{port}/v1")),
                &argv("git log --onelin -3"),
                vec![ran(b"", GIT_LOG, 128)],
            );
            assert_eq!(line["model"], "ok");
            assert_eq!(line["verdict"], "rejected: not-a-valid-flag");
            assert_eq!(line["outcome"], "rejected");
            assert!(line["replacement"].is_null());
            assert!(!text.contains("SECRET-ANSWER"));
        });
    }

    #[test]
    fn debug_log_records_an_http_error_status() {
        in_project(|_| {
            let (port, _server) = crate::core::http::test_server::serve_each(vec![(
                "503 Service Unavailable",
                "",
                b"{}".to_vec(),
            )]);
            let (_, line, _) = logged_run(
                &model_at(format!("http://127.0.0.1:{port}/v1")),
                &argv("git log --onelin -3"),
                vec![ran(b"", GIT_LOG, 128)],
            );
            assert_eq!(line["model"], "http-503");
        });
    }

    #[test]
    fn debug_log_records_a_refusal() {
        in_project(|project| {
            claude_rules(project, r#"{"deny":["Bash(git log --oneline:*)"]}"#);
            let body = serde_json::json!({"choices": [{"message": {"content":
                "<replacement>--oneline</replacement>"}}]});
            let (port, _server) = serve_once(body.to_string());
            let (_, line, _) = logged_run(
                &model_at(format!("http://127.0.0.1:{port}/v1")),
                &argv("git log --onelin -3"),
                vec![ran(b"", GIT_LOG, 128)],
            );
            assert_eq!(line["verdict"], "refused: rules");
            assert_eq!(line["outcome"], "refused");
            assert_eq!(line["replacement"], "git log --oneline -3");
            assert!(line["rerun_exit"].is_null());
        });
    }

    #[test]
    fn debug_log_never_holds_the_api_key_or_the_request() {
        in_project(|_| {
            let body = serde_json::json!({"choices": [{"message": {"content":
                "<replacement>--oneline</replacement>"}}]});
            let (port, _server) = serve_once(body.to_string());
            let mut cfg = model_at(format!("http://127.0.0.1:{port}/v1"));
            cfg.api_key = Some("sk-test-key-9f3a".to_string());
            user_env::with_vars(&[("RTK_HEAL_API_KEY", Some("sk-test-key-9f3a"))], || {
                let (_, _, text) = logged_run(
                    &cfg,
                    &argv("git log --onelin -3"),
                    vec![ran(b"", GIT_LOG, 128), ran(b"ok\n", "", 0)],
                );
                assert!(!text.contains("sk-test-key"));
                assert!(!text.contains("Bearer"));
                assert!(!text.contains("temperature"));
            });
        });
    }

    #[test]
    fn tracing_changes_nothing_heal_returns() {
        in_project(|_| {
            let command = argv("cargo test --al-targets");
            let runs = || vec![ran(b"", CARGO_TEST, 1), ran(b"ok\n", "", 0)];
            let (plain, _) = heal_with(&unreachable(), &command, runs());
            let (traced, _, _) = logged_run(&unreachable(), &command, runs());
            assert_eq!(
                (&plain.stdout, &plain.stderr, plain.exit_code),
                (&traced.stdout, &traced.stderr, traced.exit_code)
            );
        });
    }

    #[test]
    fn an_unwritable_debug_log_is_ignored() {
        in_project(|_| {
            let tmp = test_isolation::tempdir();
            let blocker = tmp.path().join("file");
            fs::write(&blocker, "x").expect("write");
            let db = blocker.join("sub").join("history.db").display().to_string();
            let (plain, _) = heal_with(
                &unreachable(),
                &argv("git log --onelin -3"),
                vec![ran(b"", GIT_LOG, 128)],
            );
            user_env::with_vars(
                &[
                    ("RTK_DB_PATH", Some(db.as_str())),
                    ("RTK_HEAL_DEBUG", Some("1")),
                ],
                || assert!(debug_log::DebugLog::open(false).is_none()),
            );
            assert_eq!(outcome_of(&plain), "model_unavailable");
        });
    }

    /// What `run` writes for `command` whose first run is `first`, or `None`
    /// when no log file exists afterwards.
    fn log_text_for(command: &[String], first: Result<Ran>) -> Option<String> {
        let tmp = test_isolation::tempdir();
        let db = tmp
            .path()
            .join("data")
            .join("history.db")
            .display()
            .to_string();
        let first = RefCell::new(Some(first));
        let run = |_: &[String]| first.borrow_mut().take().expect("one run");
        user_env::with_vars(
            &[
                ("RTK_DB_PATH", Some(db.as_str())),
                ("RTK_HEAL_DEBUG", Some("1")),
            ],
            || {
                let mut trace = Trace::default();
                let _ = execute_traced(command, &unreachable(), Host::Claude, &run, &mut trace);
                trace.log(false);
            },
        );
        fs::read_to_string(tmp.path().join("data").join(debug_log::FILE_NAME)).ok()
    }

    #[test]
    fn debug_log_ignores_commands_heal_does_not_handle() {
        in_project(|_| {
            for cmd in ["rm secret", "git push https://u:TOKEN@host/r"] {
                assert_eq!(
                    log_text_for(&argv(cmd), Ok(ran(b"", "boom", 1))),
                    None,
                    "{cmd}"
                );
            }
        });
    }

    #[test]
    fn debug_log_records_a_first_run_that_cannot_start() {
        in_project(|_| {
            let text = log_text_for(&argv("git log"), Err(anyhow::anyhow!("no such program")))
                .expect("a line");
            let line: serde_json::Value = serde_json::from_str(text.trim()).expect("json");
            assert_eq!(line["outcome"], "spawn-failed");
        });
    }

    #[test]
    fn debug_log_keeps_control_characters_on_one_line() {
        in_project(|_| {
            let stderr = "x\r\n\u{1b}[31mfatal: bad\u{1b}[0m\n";
            let text =
                log_text_for(&argv("git log --onelin"), Ok(ran(b"", stderr, 128))).expect("a line");
            assert_eq!(text.lines().count(), 1);
            let line: serde_json::Value = serde_json::from_str(text.trim()).expect("json");
            assert!(
                line["stderr"]
                    .as_str()
                    .expect("excerpt")
                    .contains("fatal: bad")
            );
        });
    }

    #[test]
    fn debug_log_clips_long_fields() {
        in_project(|_| {
            let long = "a".repeat(1000);
            let text = log_text_for(
                &argv(&format!("git log --{long}")),
                Ok(ran(b"", GIT_LOG, 128)),
            )
            .expect("a line");
            let line: serde_json::Value = serde_json::from_str(text.trim()).expect("json");
            assert_eq!(
                line["command"].as_str().expect("command").chars().count(),
                300
            );
        });
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_write_failing_mid_run_changes_nothing_heal_returns() {
        in_project(|_| {
            let command = argv("cargo test --al-targets");
            let runs = || vec![ran(b"", CARGO_TEST, 1), ran(b"ok\n", "", 0)];
            let (plain, _) = heal_with(&unreachable(), &command, runs());
            let mut trace = Trace::default();
            let runs = RefCell::new(VecDeque::from(runs()));
            let run = |_: &[String]| Ok(runs.borrow_mut().pop_front().expect("run"));
            let traced = execute_traced(&command, &unreachable(), Host::Claude, &run, &mut trace)
                .expect("execute");
            // /dev/full accepts the open and fails every write.
            let full = fs::OpenOptions::new()
                .append(true)
                .open("/dev/full")
                .expect("open");
            trace.write(&debug_log::DebugLog::from_file(full));
            assert_eq!(
                (&plain.stdout, &plain.stderr, plain.exit_code),
                (&traced.stdout, &traced.stderr, traced.exit_code)
            );
        });
    }
}
