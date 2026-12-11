# `rtk heal`: repair broken calls only

Supersedes the behaviour in `2026-10-20-tool-call-healing-design.md`.

## Intent

A local model repairs a tool call that was written wrongly, so the failed attempt
never reaches the agent's context. A command that ran and reported a real problem
(failing tests, compile errors, no matches) is a correct result and stays as it is.

## Goals

- A broken call is repaired and its real result returned in one turn.
- A real result is never replaced, hidden or turned into a success.
- Nothing runs that the user's deny or ask rules would have stopped.
- Heal on costs no compression compared with heal off.
- The user can see how often healing fires and what it did.

## Non-goals

- Summarizing or shortening genuine failures with a model. RTK's filters do that.
- Pipes, `&&`, `;`, redirects (including `2>&1`).
- Tools other than Bash (Read, Edit).

## Anti-goals

- Exit 0 from a command that tested or searched less than the agent asked for.
- Guessing. When in doubt, the agent sees the original output.

## Flow

1. The hook rewrites an eligible command to `rtk heal --host <host> -- <command>`,
   unless a deny or ask rule already covers the original.
2. `rtk heal` runs the command the way RTK would run it with heal off: through
   `rewrite_command`, so the matching filter applies. No matching rule: run raw.
3. A rule decides whether the outcome is an invocation error. If not, print the
   output unchanged and keep the exit code. The model is not contacted.
4. Get one replacement for the offending argument: the tool's own suggestion when
   it prints one, otherwise the local model's.
5. Validate the replacement and check the new command against permission rules.
6. Run it once, the same way as step 2.
7. If it is again an invocation error, print the original output. Otherwise print
   the banner and the new result **with its own exit code**, zero or not.

## What counts as an invocation error

A rule is: tool, exit code, an anchored message pattern, and a way to find the
offending argument. All must match, and the argument must appear in the command.
A command that wrote anything to stdout is never an invocation error.

| Tool | Exit | Error | Kind |
|---|---|---|---|
| `git status/diff/log/show/branch` | 128, 129 | unknown option, unrecognized argument | flag |
| `grep`, `rg` | 2 | unrecognized option or flag | flag |
| `grep`, `rg`, `ls` | 2 | no such file or directory | path |
| `cat`, `head`, `tail` | 1 | no such file or directory | path |
| `find` | 1 | unknown predicate | flag |
| `cargo check`, `cargo test` | 1 | `error: unexpected argument` | flag |

`find` has no path rule: `rtk find` on a missing directory prints nothing and
exits 0, so there is no error to match.

Patterns are written against output captured from RTK's filtered command, with a
fixture per row. A translated or unfamiliar message does not match, so it is left
alone.

## What a fix may change

Exactly one argument, the one the error names. Everything else is byte-identical.

- **Flag:** the new flag name is within edit distance 2 of the old one. Any
  `=value` stays as it was. A flag is never removed or added. `--pre`, the
  `-exec` family, `--output`, `-o` and the other tokens already forbidden stay
  forbidden. For `git branch` the new flag must be on a list of flags that only
  list branches, narrowed to those that read a name when the command has one.
- **Path:** RTK searches for existing paths with the same file name, or a name
  within edit distance 2, inside the working directory, with a bounded walk that
  respects `.gitignore` and skips files that a file-read deny rule covers
  (`Read(...)` in Claude Code, `read_file(...)` in Antigravity). The model picks
  from that list only. An empty list means no fix.

## Hosts and permissions

Claude Code, Codex and Antigravity CLI. Other hosts are not wrapped.

The original command (before wrapping) and the corrected command (before running)
are both checked against the host's own rules, on the unwrapped argv. A rule that
denies or asks means no wrap, or no run. In the second case the original output is
printed with one line, `rtk: not run, your rules cover it: <command>`.

| Host | How rules are checked |
|---|---|
| Claude Code | `check_command_for(cmd, Host::Claude)`; `Deny`, `Ask`, `Defer` block |
| Codex | `codex execpolicy check` over the `rules/*.rules` files in `$CODEX_HOME` and the project's `.codex/`; `forbidden` and `prompt` block. If `codex` cannot be run or its answer cannot be read, block |
| Antigravity CLI | `deny` and `ask` lists in `~/.gemini/antigravity-cli/settings.json`: `command(...)` as a token prefix, or `regex:` per token |

Limits:

- Codex rules from managed or team config layers are not read.
- Antigravity App and IDE rule storage is undocumented, so those rules are not
  seen. Antigravity healing is therefore opt-in (`[heal] antigravity = true`) and
  documented as CLI only.

## Sandboxes

Codex and Antigravity can run commands without network access, and `rtk heal`
runs inside that sandbox, so it may not reach a model on localhost.

- Codex: its Linux sandbox sets up its own loopback interface, which suggests a
  separate network namespace in which the host's localhost is unreachable. Not
  confirmed: the sandbox failed to start on the development machine.
- Antigravity: the documentation says sandboxed commands have no network access
  and does not mention localhost.

**First implementation task:** run a localhost request from a command inside a real
session of each host. If it is blocked, stop and choose a design for that host
before building further. RTK does not change sandbox or network settings.

## What the agent sees

```
[rtk: `--onelin` is not a git option; ran `git log --oneline -3`]
```

```
[rtk: `srcc` does not exist; ran `ls src`]
```

The banner states what was wrong, so a deliberate existence check still gets its
answer.

## Model

Config and environment variables are unchanged (`[heal]`, `RTK_HEAL_*`, 3 s
timeout, OpenAI-compatible endpoint). The prompt carries the command, the error,
and the path candidates or the tool's usage text, truncated as today. The model
returns the replacement argument only. Anything unreachable, slow, malformed or
invalid means no fix.

## Records

A `heals` table in the tracking database: time, project, original command, rule,
fix, source (tool or model), outcome (fixed, refused by rules, rejected, still
broken, model unavailable), model latency. `rtk gain --heals` shows counts and
recent entries. Local only; not added to telemetry.

## Eligibility

Only the tools in the table. `file`, `stat`, `pytest`, `npm test`, `go test` and
`make` leave the allowlist until each has a rule.

## Testing

- Per rule: a captured fixture that matches, and a near miss that must not.
- A failing test whose own output contains "No such file or directory" is not
  healed and makes no model request.
- Replacements that add an argument, remove one, exceed the distance, or use a
  forbidden token are rejected.
- For each host: a corrected command matching a deny or ask rule is not run, and
  an original one is not wrapped.
- A corrected command that fails for real returns that output and exit code.
- With heal on, a successful command's output equals heal off.
- Non-UTF-8 output passes through byte for byte.

## Approaches

| | Who decides it is broken | Who runs the fix | Trade-off |
|---|---|---|---|
| **A (chosen)** | rules | RTK | predictable; coverage grows rule by rule |
| B | model | RTK | wider, but a small model can mistake a real failure |
| C | rules | agent | safest to run, but costs a turn and context |

A was chosen to keep failures out of context without relying on the model's
judgment.

## Left to the builder

Module layout inside `heal_cmd/`, the exact regexes, search bounds, table columns'
types and the layout of `rtk gain --heals`.
