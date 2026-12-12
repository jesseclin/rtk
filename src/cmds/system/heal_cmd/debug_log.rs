//! The opt-in local debug log of `rtk heal` and its hook: `heal-debug.log`.
//!
//! Why a command was or was not repaired leaves no other trace: only repairs
//! reach `rtk gain --heals`. The log is JSON Lines in the directory of the
//! tracking database, created 0600 and moved to `heal-debug.log.1` once it
//! passes 1 MiB. It is local only; nothing here is sent anywhere. It never
//! holds the API key, a request body or a model reply, and a failure to write
//! it is ignored, so turning it on cannot change what a command prints,
//! returns or how long it takes.
//!
//! Rotation is not locked: two processes that rotate at the same moment can
//! lose debug lines, nothing else. The file is only opened when an event is
//! about to be written, and only if it is a regular file this user owns (a
//! symlink, FIFO or another user's file is skipped; loose permissions on one's
//! own file are tightened to 0600).

use crate::core::{tracking, user_env};
use chrono::{SecondsFormat, Utc};
use serde_json::{Map, Value, json};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

/// The log's file name.
pub const FILE_NAME: &str = "heal-debug.log";
/// Size at which the log is moved aside at open.
const MAX_BYTES: u64 = 1024 * 1024;
/// Longest stderr excerpt logged, in characters.
const EXCERPT_CHARS: usize = 200;

/// Longest `command`, `arg` or `replacement` logged, in characters.
const FIELD_CHARS: usize = 300;

/// An open debug log.
pub struct DebugLog {
    file: File,
    pid: u32,
}

impl DebugLog {
    /// The log, or `None` when debug logging is off (`[heal] debug_log` is
    /// `config_flag`, or `RTK_HEAL_DEBUG` is `1`, `true`, `yes` or `on`) or the
    /// file cannot be opened safely. Call it only when an event is about to be
    /// written.
    pub fn open(config_flag: bool) -> Option<DebugLog> {
        if !enabled(config_flag) {
            return None;
        }
        let dir = tracking::get_db_path().ok()?.parent()?.to_path_buf();
        DebugLog::open_in(&dir)
    }

    fn open_in(dir: &Path) -> Option<DebugLog> {
        fs::create_dir_all(dir).ok()?;
        let path: PathBuf = dir.join(FILE_NAME);
        match fs::symlink_metadata(&path) {
            Ok(meta) => {
                if !safe_own_file(&meta) {
                    return None;
                }
                if meta.len() > MAX_BYTES {
                    // Replaces an older `.1`; a failure leaves the big file appended to.
                    let _ = fs::rename(&path, dir.join(format!("{FILE_NAME}.1")));
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return None,
        }
        let mut options = OpenOptions::new();
        options.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            // O_NONBLOCK: a FIFO swapped in with no reader fails (ENXIO), never blocks.
            options
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        let file = options.open(&path).ok()?;
        // What was opened, not what was looked at.
        let meta = file.metadata().ok()?;
        if !safe_own_file(&meta) {
            return None;
        }
        // On the handle, so a path swapped for a symlink since is not followed.
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            if meta.mode() & 0o077 != 0 {
                file.set_permissions(fs::Permissions::from_mode(0o600))
                    .ok()?;
            }
        }
        Some(DebugLog {
            file,
            pid: std::process::id(),
        })
    }

    #[cfg(test)]
    pub(super) fn from_file(file: File) -> DebugLog {
        DebugLog {
            file,
            pid: std::process::id(),
        }
    }

    /// Append one line: `ts`, `pid`, `event`, then the members of `fields` (a
    /// JSON object). A failed write is ignored.
    pub fn event(&self, event: &str, fields: Value) {
        let mut line = Map::new();
        line.insert(
            "ts".to_string(),
            json!(Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)),
        );
        line.insert("pid".to_string(), json!(self.pid));
        line.insert("event".to_string(), json!(event));
        if let Value::Object(fields) = fields {
            line.extend(fields);
        }
        let mut text = Value::Object(line).to_string();
        text.push('\n');
        // One write call: appended lines from parallel processes stay whole.
        let _ = (&self.file).write_all(text.as_bytes());
    }
}

/// A regular file (not a symlink, FIFO or device) that this user owns.
fn safe_own_file(meta: &fs::Metadata) -> bool {
    if !meta.file_type().is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        meta.uid() == current_uid()
    }
    #[cfg(not(unix))]
    {
        true
    }
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn current_uid() -> u32 {
    // nosemgrep: unsafe-block
    unsafe { libc::geteuid() }
}

/// `text` cut to at most [`FIELD_CHARS`] characters.
pub fn clip(text: &str) -> String {
    text.chars().take(FIELD_CHARS).collect()
}

/// Whether debug logging is on.
pub fn enabled(config_flag: bool) -> bool {
    config_flag
        || user_env::var("RTK_HEAL_DEBUG").is_some_and(|v| {
            ["1", "true", "yes", "on"]
                .iter()
                .any(|on| v.trim().eq_ignore_ascii_case(on))
        })
}

/// What one `execute` did, for the log. Plain data: `execute` fills it in and
/// the caller decides whether to write it.
#[derive(Debug, Default, Clone)]
pub struct Trace {
    pub command: String,
    pub first_exit: Option<i32>,
    pub stderr_excerpt: Option<String>,
    /// `(rule, kind, arg)` of the invocation error a rule found.
    pub detected: Option<(String, &'static str, String)>,
    /// `tool-suggestion`, `model` or `none`.
    pub source: &'static str,
    pub model_outcome: Option<String>,
    pub model_ms: Option<u64>,
    pub replacement: Option<String>,
    pub verdict: Option<String>,
    pub rerun_exit: Option<i32>,
    pub outcome: &'static str,
    /// Whether the run is one heal handles at all; if not, nothing is logged.
    pub loggable: bool,
}

impl Trace {
    pub fn new(command: String) -> Trace {
        Trace {
            command,
            source: "none",
            outcome: "not-an-invocation-error",
            ..Trace::default()
        }
    }

    /// One line of at most 200 characters from `stderr`: its last non-empty
    /// line, since that is where tools put the error.
    pub fn excerpt(stderr: &str) -> Option<String> {
        let line = stderr.lines().rev().find(|l| !l.trim().is_empty())?;
        Some(line.trim().chars().take(EXCERPT_CHARS).collect())
    }

    /// Write the `run` event, opening the log only now. Nothing is opened or
    /// written for a command heal does not handle.
    pub fn log(&self, config_flag: bool) {
        if !self.loggable {
            return;
        }
        if let Some(log) = DebugLog::open(config_flag) {
            self.write(&log);
        }
    }

    pub(super) fn write(&self, log: &DebugLog) {
        let detected = self
            .detected
            .as_ref()
            .map(|(rule, kind, arg)| json!({"rule": rule, "kind": kind, "arg": clip(arg)}));
        log.event(
            "run",
            json!({
                "command": clip(&self.command),
                "exit": self.first_exit,
                "stderr": self.stderr_excerpt,
                "detected": detected,
                "source": self.source,
                "model": self.model_outcome,
                "model_ms": self.model_ms,
                "replacement": self.replacement.as_deref().map(clip),
                "verdict": self.verdict,
                "rerun_exit": self.rerun_exit,
                "outcome": self.outcome,
            }),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::test_isolation;

    fn with_data_dir<R>(vars: &[(&str, Option<&str>)], f: impl FnOnce(&Path) -> R) -> R {
        let tmp = test_isolation::tempdir();
        let db = tmp.path().join("data").join("history.db");
        let db_str = db.display().to_string();
        let mut all = vec![("RTK_DB_PATH", Some(db_str.as_str()))];
        all.extend_from_slice(vars);
        user_env::with_vars(&all, || f(&tmp.path().join("data")))
    }

    #[test]
    fn off_writes_nothing_and_creates_nothing() {
        with_data_dir(&[("RTK_HEAL_DEBUG", None)], |dir| {
            assert!(DebugLog::open(false).is_none());
            assert!(!dir.exists());
        });
        with_data_dir(&[("RTK_HEAL_DEBUG", Some("0"))], |dir| {
            assert!(DebugLog::open(false).is_none());
            assert!(!dir.join(FILE_NAME).exists());
        });
    }

    #[test]
    fn on_by_env_or_config_writes_json_lines() {
        for (flag, env) in [(true, None), (false, Some("1"))] {
            with_data_dir(&[("RTK_HEAL_DEBUG", env)], |dir| {
                let log = DebugLog::open(flag).expect("log");
                log.event("hook", json!({"result": "wrapped"}));
                log.event("hook", json!({"result": "not-wrapped"}));
                let text = fs::read_to_string(dir.join(FILE_NAME)).expect("read");
                let lines: Vec<Value> = text
                    .lines()
                    .map(|l| serde_json::from_str(l).expect("json"))
                    .collect();
                assert_eq!(lines.len(), 2);
                for key in ["ts", "pid", "event", "result"] {
                    assert!(lines[0].get(key).is_some(), "{key}");
                }
                assert!(lines[0]["ts"].as_str().expect("ts").ends_with('Z'));
            });
        }
    }

    #[cfg(unix)]
    #[test]
    fn the_file_is_private() {
        use std::os::unix::fs::PermissionsExt;
        with_data_dir(&[("RTK_HEAL_DEBUG", Some("1"))], |dir| {
            test_isolation::with_umask(0o022, || {
                DebugLog::open(false).expect("log");
            });
            let mode = fs::metadata(dir.join(FILE_NAME))
                .expect("meta")
                .permissions();
            assert_eq!(mode.mode() & 0o777, 0o600);
        });
    }

    #[test]
    fn a_log_over_one_mebibyte_is_rotated_at_open() {
        with_data_dir(&[("RTK_HEAL_DEBUG", Some("1"))], |dir| {
            fs::create_dir_all(dir).expect("mkdir");
            fs::write(dir.join(FILE_NAME), vec![b'x'; 1024 * 1024 + 1]).expect("write");
            fs::write(dir.join("heal-debug.log.1"), "older").expect("write");
            let log = DebugLog::open(false).expect("log");
            log.event("hook", json!({}));
            let old = fs::read(dir.join("heal-debug.log.1")).expect("rotated");
            assert_eq!(old.len(), 1024 * 1024 + 1);
            let fresh = fs::read_to_string(dir.join(FILE_NAME)).expect("fresh");
            assert_eq!(fresh.lines().count(), 1);
        });
    }

    #[test]
    fn an_unwritable_directory_gives_no_log_and_no_panic() {
        let tmp = test_isolation::tempdir();
        let blocker = tmp.path().join("file");
        fs::write(&blocker, "x").expect("write");
        let db = blocker.join("sub").join("history.db");
        let db = db.display().to_string();
        user_env::with_vars(
            &[
                ("RTK_DB_PATH", Some(db.as_str())),
                ("RTK_HEAL_DEBUG", Some("1")),
            ],
            || assert!(DebugLog::open(false).is_none()),
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_fifo_or_foreign_file_is_skipped_and_loose_modes_are_tightened() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        with_data_dir(&[("RTK_HEAL_DEBUG", Some("1"))], |dir| {
            fs::create_dir_all(dir).expect("mkdir");
            let target = dir.join("elsewhere");
            fs::write(&target, "keep").expect("write");
            symlink(&target, dir.join(FILE_NAME)).expect("symlink");
            assert!(DebugLog::open(false).is_none());
            assert_eq!(fs::read_to_string(&target).expect("read"), "keep");
            fs::remove_file(dir.join(FILE_NAME)).expect("rm");

            let fifo =
                std::ffi::CString::new(dir.join(FILE_NAME).display().to_string()).expect("path");
            // nosemgrep: unsafe-block
            #[allow(unsafe_code)]
            let made = unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) };
            assert_eq!(made, 0);
            // No reader: the open must fail at once, not wait for one.
            let started = std::time::Instant::now();
            assert!(DebugLog::open(false).is_none());
            assert!(started.elapsed() < std::time::Duration::from_secs(2));
            fs::remove_file(dir.join(FILE_NAME)).expect("rm");

            fs::write(dir.join(FILE_NAME), "").expect("write");
            fs::set_permissions(dir.join(FILE_NAME), fs::Permissions::from_mode(0o666))
                .expect("chmod");
            assert!(DebugLog::open(false).is_some());
            let mode = fs::metadata(dir.join(FILE_NAME))
                .expect("meta")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        });
    }

    #[test]
    fn debug_values_are_case_insensitive_and_zero_is_off() {
        for on in ["1", "true", "YES", "On"] {
            with_data_dir(&[("RTK_HEAL_DEBUG", Some(on))], |_| assert!(enabled(false)));
        }
        with_data_dir(&[("RTK_HEAL_DEBUG", Some("0"))], |_| {
            assert!(!enabled(false))
        });
    }

    #[test]
    fn the_excerpt_is_one_short_line() {
        assert_eq!(Trace::excerpt(""), None);
        assert_eq!(
            Trace::excerpt("a\nerror: bad\n\n").as_deref(),
            Some("error: bad")
        );
        let long = "é".repeat(500);
        assert_eq!(Trace::excerpt(&long).expect("excerpt").chars().count(), 200);
    }
}
