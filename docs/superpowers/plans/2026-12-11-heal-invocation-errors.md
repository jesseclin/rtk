# Heal Broken Calls Only Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `rtk heal` repairs only commands that were written wrongly, within the host's permission rules, with RTK's filters applied.

**Architecture:** Rules recognise an invocation error from RTK's filtered output; the tool's suggestion or a local model supplies one replacement argument; the replacement is validated and checked against the host's rules before one rerun. Each concern is its own file under `src/cmds/system/heal_cmd/`.

**Tech Stack:** Rust (no async), `regex` with `LazyLock`, `ignore` (walk and gitignore matching), `ureq`, `rusqlite`. No new dependencies.

**Spec:** `docs/superpowers/specs/2026-12-11-heal-invocation-errors-design.md`

## Global Constraints

- A real result is never replaced, hidden or turned into a success.
- Exactly one argument changes; everything else is byte-identical. One repair round.
- Hosts: Claude Code, Codex, Antigravity CLI. Antigravity needs `[heal] antigravity = true`.
- Anything unreachable, slow, malformed or invalid means no fix. Model timeout 3000 ms.
- RTK does not change sandbox or network settings.
- Records are local only; not added to telemetry.
- `anyhow::Result` with `.context()`; no `unwrap()` in production; regexes in `LazyLock`.
- Before every commit: `cargo fmt --all && cargo clippy --all-targets && cargo test --all --offline`. One failure predates this work: `git_log_malformed_digit_run_propagates_real_git_error`.

## Review Focus

- A path outside the working directory (`cat /etc/passwdx`, `cat ../x`): no candidates, no model call (Task 2).
- A file name with spaces (`cat 'my fil.txt'`): the rerun and the banner keep it as one argument (Task 5).
- The bad word appears twice (`grep srcc srcc`): not healed (Task 1).
- A failing test whose output quotes "No such file or directory": not healed (Task 1).
- The model answers with prose or two arguments: rejected (Task 5).

---

### Task 0: Sandbox gate (manual, blocks Tasks 3 and 6)

**Files:**
- Create: `scripts/probe-localhost.py`
- Modify: the spec, section "Sandboxes"

- [ ] **Step 1: Write the probe.** `probe-localhost.py serve` listens on `127.0.0.1`, prints the port and waits; `probe-localhost.py connect PORT` prints `connected` and exits 0, or prints the error and exits 1.
- [ ] **Step 2: Check it outside any sandbox.** Run `serve` in one terminal, `connect <port>` in another. Expected: `connected`.
- [ ] **Step 3: Ask the user to run `connect <port>` from inside a real Codex session and a real `agy` session**, with their normal settings and without approving an escalation. It uses their accounts, so they run it.
- [ ] **Step 4: Record both results in the spec.** If either is blocked, **stop** and return to the user with design choices for that host. Claude Code work (Tasks 1, 2, 4, 5) may continue.
- [ ] **Step 5: Commit** `test(heal): probe localhost access from agent sandboxes`.

### Task 1: Recognise invocation errors

**Files:**
- Create: `src/cmds/system/heal_cmd/rules.rs`, `tests/fixtures/heal/*.txt`
- Modify: `src/cmds/system/heal_cmd/mod.rs` (`pub mod rules;`), `safety.rs` (eligibility)

**Interfaces:**
- Produces:
  ```rust
  pub enum ErrorKind { UnknownFlag, MissingPath }
  pub struct InvocationError {
      pub rule: &'static str,          // e.g. "git-flag", "ls-path"
      pub tool: &'static str,          // "git", "grep", ...
      pub kind: ErrorKind,
      pub arg_index: usize,            // index into argv
      pub suggestion: Option<String>,  // the tool's own "similar argument"
  }
  pub fn detect(argv: &[String], exit_code: i32, stdout: &[u8], stderr: &str) -> Option<InvocationError>;
  // None unless stdout is empty or only ASCII whitespace.
  ```

Rules. Every pattern matches from the start of stderr; a program path such as `/usr/bin/` before the tool name is allowed.

| rule | argv | exit | stderr |
|---|---|---|---|
| `git-flag` | `git status/diff/log/show/branch` | 128, 129 | ``fatal: unrecognized argument: X``, ``error: unknown option `X'`` (X lacks `--`), ``error: invalid option: X`` |
| `grep-flag` | `grep` | 2 | `grep: unrecognized option 'X'` |
| `grep-path` | `grep` | 2 | `grep: X: No such file or directory` |
| `rg-flag` | `rg` | 2 | `rg: unrecognized flag X` |
| `rg-path` | `rg` | 2 | `rg: X: No such file or directory (os error 2)` |
| `ls-path` | `ls` | 2 | `ls: cannot access 'X': No such file or directory` |
| `cat-path` | `cat` | 1 | `cat: X: No such file or directory` |
| `head-path` | `head`, `tail` | 1 | `head: cannot open 'X' for reading: No such file or directory` |
| `find-flag` | `find` | 1 | ``find: unknown predicate `X'`` |
| `cargo-flag` | `cargo check/test` | 1 | `error: unexpected argument 'X' found`, optionally after one line starting `cargo test: `; suggestion from `tip: a similar argument exists: 'Y'` |

X must match exactly one argument: equal to it, or, for a flag, its part before `=`. `rg` is not installed on the development machine: install it and capture the two `rg` fixtures, or leave both `rg` rules out.

- [ ] **Step 1: Capture fixtures** from `rtk <command>` with `LC_ALL=C`, one per row (for example `rtk git log --onelin -3`, `rtk ls srcc`, `rtk cargo test --al-targets`).
- [ ] **Step 2: Write the failing tests.** One `matches_<rule>` per row asserting `rule`, `kind`, `arg_index` against its fixture, plus:
  ```rust
  assert!(detect(&argv("cargo test"), 101, "thread 'x' panicked: No such file or directory").is_none());
  assert!(detect(&argv("grep srcc srcc"), 2, "grep: srcc: No such file or directory\n").is_none());
  assert!(detect(&argv("ls src"), 2, "ls: cannot access 'other': No such file or directory\n").is_none());
  assert!(detect(&argv("cat a"), 2, "cat: a: No such file or directory\n").is_none()); // wrong exit
  assert_eq!(detect(&argv("cargo check --al-targets"), 1, CARGO).unwrap().suggestion.as_deref(), Some("--all-targets"));
  assert!(!is_eligible_command("pytest tests/"));
  assert!(!is_eligible_command("make test"));
  ```
- [ ] **Step 3: Run** `cargo test --offline heal_cmd::rules` and see it fail.
- [ ] **Step 4: Implement `detect`**, and cut the allowlist in `safety.rs` to `grep rg find cat ls head tail`, `git status/diff/log/show/branch`, `cargo check/test`. Update the old tests that expect the removed commands.
- [ ] **Step 5: Run** the same command and the full gate. Expected: PASS.
- [ ] **Step 6: Commit** `feat(heal): recognise invocation errors by rule`.

### Task 2: Limit what a fix may change

**Files:**
- Create: `src/cmds/system/heal_cmd/fix.rs`
- Modify: `safety.rs`

**Interfaces:**
- Produces:
  ```rust
  pub fn is_forbidden(token: &str) -> bool;                       // in safety.rs
  pub fn valid_flag(argv: &[String], old: &str, new: &str) -> bool; // argv: the original command
  pub fn path_candidates(cwd: &Path, missing: &str, denied: &dyn Fn(&Path) -> bool) -> Vec<String>;
  ```

- [ ] **Step 1: Write the failing tests.**
  ```rust
  assert!(valid_flag("--onelin", "--oneline"));
  assert!(valid_flag("--stta", "--stat"));
  assert!(valid_flag("--colr=never", "--color=never"));
  assert!(!valid_flag("--colr=never", "--color=always")); // value changed
  assert!(!valid_flag("--onelin", "--all"));              // too far
  assert!(!valid_flag("--onelin", "--oneline -p"));       // two arguments
  assert!(!valid_flag("--pr", "--pre"));                  // forbidden
  assert!(!valid_flag("-x", "-d"));                       // short flags never change
  assert!(!valid_flag("--onelin", "oneline"));            // dash count changed
  ```
  In a temp dir with `src/`, `docs/config.toml`, `.gitignore` listing `.env`, and `.env`:
  `srcc` gives `["src"]`; `config.toml` gives `["docs/config.toml"]`; `.envv` gives `[]`; `/etc/passwdx` and `../x` give `[]`; a `denied` closure returning true gives `[]`.
- [ ] **Step 2: Run** `cargo test --offline heal_cmd::fix` and see it fail.
- [ ] **Step 3: Implement.** `valid_flag`: same dash prefix, name of 2+ characters, Levenshtein distance 1–2, identical `=value`, not `is_forbidden`. `is_forbidden` is `FORBIDDEN_TOKENS` plus `--pre`, `--pre=…`, `--output…`, `-o`. `path_candidates`: `ignore::WalkBuilder` with `require_git(false)`, depth 8, 20,000 entries, same file name or distance ≤2 (names of 3+ characters), relative paths, none starting with `-`, at most 10.
- [ ] **Step 4: Run** tests and gate. Expected: PASS.
- [ ] **Step 5: Commit** `feat(heal): limit fixes to one near-identical argument`.

### Task 3: Host permission rules

**Files:**
- Create: `src/cmds/system/heal_cmd/policy.rs`
- Modify: `src/hooks/permissions.rs` (add `pub(crate) fn load_claude_read_denies() -> Option<Vec<String>>`, `None` when a settings file cannot be parsed)

**Interfaces:**
- Consumes: `check_command_for(cmd, Host)`, `display_command(argv)`.
- Produces:
  ```rust
  pub fn blocked(argv: &[String], host: Host) -> bool;
  pub fn read_denied(path: &Path, host: Host) -> bool;
  // True when the host has any read rule (Claude `Read(...)` in deny or ask,
  // Antigravity `read_file(...)`), its settings cannot be read, or the host is
  // unknown; false for Codex. `read_denied` covers only the path and its
  // parents: a caller offering a directory to a command that reads under it
  // (grep, rg) must also treat it as denied when this is true.
  pub fn has_read_rules(host: Host) -> bool;
  fn codex_blocks(success: bool, stdout: &str) -> bool;
  fn antigravity_blocks(settings_json: &str, argv: &[String]) -> bool;
  ```

Behaviour:
- Claude: blocked on `Deny`, `Ask`, `Defer`. Read denies are `Read(pattern)` entries, matched with `ignore::gitignore`; unparsable settings deny every path.
- Codex: rule files are `*.rules` in `$CODEX_HOME/rules` (default `~/.codex/rules`) and in `.codex/rules` of the cwd and its ancestors. No files: not blocked. Otherwise run `codex execpolicy check -r <f>… -- <argv>`.
- Antigravity: `permissions.deny` and `.ask` in `~/.gemini/antigravity-cli/settings.json`. `command(*)` blocks all; `command(a b)` is a token prefix; `command(regex:…)` matches each token anchored. `read_file(p)` denies `p` and anything under it. Missing file: nothing blocked. Unparsable: blocked.
- Any other host: blocked.

- [ ] **Step 1: Write the failing tests.**
  ```rust
  assert!(codex_blocks(true, r#"{"matchedRules":[],"decision":"forbidden"}"#));
  assert!(codex_blocks(true, r#"{"matchedRules":[],"decision":"prompt"}"#));
  assert!(!codex_blocks(true, r#"{"matchedRules":[]}"#));
  assert!(codex_blocks(false, "") && codex_blocks(true, "not json"));
  let s = r#"{"permissions":{"deny":["command(git log)"],"ask":["command(regex:ca(t|rgo))"]}}"#;
  assert!(antigravity_blocks(s, &argv("git log -3")));
  assert!(antigravity_blocks(s, &argv("cat x")));
  assert!(!antigravity_blocks(s, &argv("git logs")));
  assert!(antigravity_blocks("{", &argv("ls")));
  assert!(blocked(&argv("ls"), Host::Cursor));
  ```
- [ ] **Step 2: Run** `cargo test --offline heal_cmd::policy` and see it fail.
- [ ] **Step 3: Implement** the four functions.
- [ ] **Step 4: Run** tests and gate. Expected: PASS.
- [ ] **Step 5: Commit** `feat(heal): check fixes against host permission rules`.

### Task 4: Record heals and show them

**Files:**
- Modify: `src/core/tracking.rs` (migration `Heals = 6`, retention in `cleanup_old`), `src/analytics/gain.rs`, `src/lib.rs` (`GainArgs.heals: bool`)

**Interfaces:**
- Produces:
  ```rust
  pub struct HealRecord {
      pub command: String,
      pub rule: &'static str,
      pub fix: Option<String>,
      pub source: Option<&'static str>, // "tool" | "model"
      pub outcome: &'static str,        // "fixed" | "refused" | "rejected" | "still_broken" | "model_unavailable"
      pub model_ms: Option<u64>,
  }
  impl Tracker {
      pub fn record_heal(&self, record: &HealRecord) -> Result<()>;
      pub fn heal_summary(&self, limit: usize) -> Result<HealSummary>;
  }
  pub struct HealSummary { pub by_outcome: Vec<(String, usize)>, pub recent: Vec<(String, String, String, Option<String>)> } // time, command, outcome, fix
  ```
  Table `heals(id INTEGER PRIMARY KEY, timestamp TEXT NOT NULL, project_path TEXT NOT NULL DEFAULT '', command TEXT NOT NULL, rule TEXT NOT NULL, fix TEXT, source TEXT, outcome TEXT NOT NULL, model_ms INTEGER)`.

- [ ] **Step 1: Write the failing tests:** a database stamped at version 5 opens and gains `heals`; two records with outcomes `fixed` and `refused` appear in `heal_summary(10)`, newest first.
- [ ] **Step 2: Run** `cargo test --offline heal` and see them fail.
- [ ] **Step 3: Implement** the migration, both methods and `rtk gain --heals` (counts by outcome, then the 10 newest).
- [ ] **Step 4: Run** tests and gate, including the existing migration tests. Expected: PASS.
- [ ] **Step 5: Commit** `feat(heal): record heals and report them in gain`.

### Task 5: The new repair flow

**Files:**
- Modify: `heal_cmd/client.rs`, `heal_cmd/mod.rs`, `safety.rs` (delete `validate_healed_command` and its tests), `src/lib.rs` (`Heal { host }`)

**Interfaces:**
- Consumes: `detect`, `valid_flag`, `path_candidates`, `blocked`, `read_denied`, `HealRecord`.
- Produces:
  ```rust
  // client.rs
  pub struct RepairRequest<'a> { pub cwd: &'a str, pub command: &'a str, pub bad_arg: &'a str, pub stderr: &'a str, pub candidates: &'a [String] }
  pub enum ModelReply { Replacement(String), Invalid, Unavailable }
  pub fn request_replacement(cfg: &ResolvedHealConfig, req: &RepairRequest) -> ModelReply; // reads <replacement>…</replacement>

  // mod.rs
  pub struct Ran { pub stdout: Vec<u8>, pub stderr: Vec<u8>, pub exit_code: i32, pub signalled: bool }
  pub struct HealOutcome { pub stdout: Vec<u8>, pub stderr: Vec<u8>, pub exit_code: i32, pub record: Option<HealRecord> }
  pub fn execute(command: &[String], cfg: &ResolvedHealConfig, host: Host, run: &dyn Fn(&[String]) -> Result<Ran>) -> Result<HealOutcome>;
  fn run_filtered(argv: &[String]) -> Result<Ran>;
  pub fn run(command: &[String], host: Host, timeout_ms: Option<u64>, model: Option<&str>, verbose: u8) -> Result<i32>;
  ```
  `rtk heal --host claude|codex|antigravity`, default `claude`.

The request sets `"chat_template_kwargs": {"enable_thinking": false}` so a reasoning model does not spend `max_tokens` on thinking. A server that answers 400 gets the request once more without that field. Test both: the field is sent, and a 400 leads to one retry without it.

`run_filtered` passes `display_command(argv)` to `rewrite_command`; when it returns an `rtk …` command, it runs `current_exe()` with the remaining words, otherwise the original argv. Output stays as bytes.

`execute` follows spec "Flow" steps 2–7. Order for step 4: the tool's suggestion if `valid_flag` accepts it, else the model. A path error with no candidates ends without a model call. A model path answer must be one of the candidates.

Exact copy:
- stdout banner, flag: ``[rtk: `--onelin` is not a git option; ran `git log --oneline -3`]``
- stdout banner, path: ``[rtk: `srcc` does not exist; ran `ls src`]``
- stderr, refused: `rtk: not run, your rules cover it: <command>`

- [ ] **Step 1: Write the failing tests**, with a fake `run` closure and the mock HTTP server the current tests use:
  - `fixed_command_that_fails_keeps_its_exit_code`: rerun exits 101 with test failures; outcome is 101, with the banner.
  - `still_broken_returns_the_original`: original bytes and exit code, outcome `still_broken`.
  - `real_failure_makes_no_request`: unreachable endpoint, `record` is `None`.
  - `tool_suggestion_skips_the_model`: cargo fixture, unreachable endpoint, `source == Some("tool")`.
  - `prose_reply_is_rejected` and `two_arguments_are_rejected`: outcome `rejected`, `run` called once.
  - `refused_command_is_not_run`: a Claude deny rule on the corrected command; stderr ends with the refusal line.
  - `spaced_file_name_stays_one_argument`: `cat 'my fil.txt'` heals to `my file.txt` as one argv entry.
  - `success_is_byte_identical`: non-UTF-8 stdout passes through unchanged, `record` is `None`.
- [ ] **Step 2: Run** `cargo test --offline heal_cmd` and see them fail.
- [ ] **Step 3: Implement** the client, flow and CLI flag. `run` writes the record, ignoring a tracking error.
- [ ] **Step 4: Run** tests and gate. Expected: PASS.
- [ ] **Step 5: Try it** with a local model: `cargo run --offline -- heal -- git log --onelin -3`. Expected: the flag banner, then a compact log. If no model server is running, say so and report this step as skipped.
- [ ] **Step 6: Commit** `feat(heal): repair only broken calls`.

### Task 6: Wrap in the three hosts only

**Files:**
- Modify: `src/hooks/decision.rs`, `src/hooks/hook_cmd.rs`, `src/core/config.rs` (`HealConfig.antigravity: bool`, default false), `README` text for `[heal]`

**Interfaces:**
- Consumes: `is_eligible_command`, `split_simple_argv`, `blocked`.
- Produces:
  ```rust
  pub(crate) fn heal_decision(cmd: &str, verdict: PermissionVerdict, host: Host, cwd: Option<&str>) -> Option<HookDecision>;
  ```

`heal_decision` replaces the `heal` parameter of `decide_core` (remove it and `decide_with_heal`; keep the `rtk heal` identity branch). It returns `None` unless: heal is enabled; the host is Claude, Codex, or Antigravity with `heal.antigravity`; the verdict is `Allow` or `Default`; the command is eligible and not excluded; it is not `git` inside a Claude worktree; and `blocked` is false. Otherwise `AllowRewrite` or `AskRewrite` of `rtk heal --host <name> -- <cmd>`. Call it from the Claude hook, the Codex hook, the Antigravity hook and `AgentPath::decide` for those three, before the normal decision. Copilot, which shares `Host::Claude`, does not call it.

- [ ] **Step 1: Write the failing tests:** each of the three hosts wraps `git status` with its own `--host`; Cursor, Gemini and Copilot payloads do not wrap; Antigravity does not wrap with `antigravity = false`; an ineligible, denied, asked or excluded command does not wrap; `git status` in `/r/.claude/worktrees/x` does not wrap.
- [ ] **Step 2: Run** `cargo test --offline heal` and see them fail.
- [ ] **Step 3: Implement** `heal_decision`, the call sites and the config field.
- [ ] **Step 4: Run** tests and gate. Expected: PASS.
- [ ] **Step 5: Measure the hook** with heal off and on: `hyperfine -N 'target/release/rtk hook check --agent claude git status'`. Heal off must be unchanged and under 10 ms. Report the heal-on figure for Codex, which spawns `codex execpolicy`.
- [ ] **Step 6: Commit** `feat(heal): wrap only in Claude Code, Codex and Antigravity`.
