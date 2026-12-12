//! Asks the repair model for one replacement argument.
//!
//! The model sees text the failed command printed, so its answer is untrusted:
//! the caller validates it before anything runs.

use crate::core::config::ResolvedHealConfig;
use crate::core::http;
use std::time::{Duration, Instant};

/// The most of a reply body read.
const MAX_REPLY: u64 = 64 * 1024;

/// What the model is asked to repair.
pub struct RepairRequest<'a> {
    pub cwd: &'a str,
    pub command: &'a str,
    pub bad_arg: &'a str,
    pub stderr: &'a str,
    /// Existing paths the answer must be one of; empty for a flag.
    pub candidates: &'a [String],
}

#[derive(Debug, PartialEq, Eq)]
pub enum ModelReply {
    Replacement(String),
    /// An answer without exactly one usable `<replacement>`.
    Invalid,
    /// No answer: unreachable, slow, refused, or not a chat completion.
    Unavailable,
}

/// Truncate stderr to at most the last 40 lines and at most 1024 bytes,
/// slicing at a valid UTF-8 character boundary.
pub fn truncate_stderr(stderr: &str) -> &str {
    let total_bytes = stderr.len();
    if total_bytes == 0 {
        return "";
    }

    // 1. Line truncation: keep at most last 40 lines
    let mut line_start = 0;
    let mut count = 0;
    for (idx, b) in stderr.bytes().enumerate().rev() {
        if b == b'\n' {
            count += 1;
            if count == 40 {
                line_start = idx + 1;
                break;
            }
        }
    }

    // 2. Byte truncation: keep at most 1024 bytes from the end
    let byte_limit_start = total_bytes.saturating_sub(1024);

    let mut start = line_start.max(byte_limit_start);
    // Advance to the next valid char boundary if needed
    while start < total_bytes && !stderr.is_char_boundary(start) {
        start += 1;
    }

    &stderr[start..]
}

const SYSTEM_PROMPT: &str = "You correct one wrongly written argument of a terminal command.\n\
     Reply with only the corrected argument inside <replacement></replacement> tags.\n\
     Never add or remove arguments. Do not explain.";

/// The OpenAI-compatible chat request for `req`. With `no_thinking`, a
/// reasoning model is asked not to spend its tokens thinking.
fn build_payload(model: &str, req: &RepairRequest, no_thinking: bool) -> serde_json::Value {
    let mut prompt = format!(
        "Directory: {}\nCommand: {}\nWrong argument: {}\nError output:\n{}",
        req.cwd,
        req.command,
        req.bad_arg,
        truncate_stderr(req.stderr)
    );
    if !req.candidates.is_empty() {
        prompt.push_str("\nExisting paths; answer with one of them exactly:\n");
        for candidate in req.candidates {
            prompt.push_str(candidate);
            prompt.push('\n');
        }
    }
    let mut payload = serde_json::json!({
        "model": model,
        "messages": [
            { "role": "system", "content": SYSTEM_PROMPT },
            { "role": "user", "content": prompt }
        ],
        "temperature": 0.0,
        "max_tokens": 128
    });
    if no_thinking {
        payload["chat_template_kwargs"] = serde_json::json!({ "enable_thinking": false });
    }
    payload
}

/// The one argument inside `<replacement>…</replacement>`, without surrounding
/// space or backticks.
fn extract_replacement(content: &str) -> Option<String> {
    const OPEN: &str = "<replacement>";
    const CLOSE: &str = "</replacement>";
    let (_, rest) = content.split_once(OPEN)?;
    let (inner, after) = rest.split_once(CLOSE)?;
    if after.contains(OPEN) {
        return None;
    }
    let inner = inner.trim();
    let inner = inner
        .strip_prefix('`')
        .and_then(|s| s.strip_suffix('`'))
        .unwrap_or(inner);
    let usable = !inner.is_empty() && !inner.chars().any(char::is_control) && inner.trim() == inner;
    usable.then(|| inner.to_string())
}

/// Ask the model at `cfg` for the argument to put in place of `req.bad_arg`.
///
/// A server that rejects the request with 400 is asked once more without
/// `chat_template_kwargs`, which strict servers do not accept. Both attempts
/// share the one timeout.
#[cfg(test)]
pub fn request_replacement(cfg: &ResolvedHealConfig, req: &RepairRequest) -> ModelReply {
    request_replacement_traced(cfg, req).0
}

/// [`request_replacement`], with how the call went as a short fixed string for
/// the debug log: `ok`, `timeout`, `unreachable`, `malformed` or `http-<status>`.
pub fn request_replacement_traced(
    cfg: &ResolvedHealConfig,
    req: &RepairRequest,
) -> (ModelReply, String) {
    let deadline = Instant::now() + Duration::from_millis(cfg.timeout_ms);
    let content = match send(cfg, req, true, deadline) {
        Err(SendError::Http(400)) => send(cfg, req, false, deadline),
        other => other,
    };
    match content {
        Ok(content) => match extract_replacement(&content) {
            Some(replacement) => (ModelReply::Replacement(replacement), "ok".to_string()),
            None => (ModelReply::Invalid, "ok".to_string()),
        },
        Err(error) => (ModelReply::Unavailable, error.label()),
    }
}

/// Why a request got no message text.
#[derive(Debug, PartialEq, Eq)]
enum SendError {
    Http(u16),
    Timeout,
    Unreachable,
    Malformed,
}

impl SendError {
    fn label(&self) -> String {
        match self {
            SendError::Http(status) => format!("http-{status}"),
            SendError::Timeout => "timeout".to_string(),
            SendError::Unreachable => "unreachable".to_string(),
            SendError::Malformed => "malformed".to_string(),
        }
    }
}

/// Whether a body read failed on the request's time limit.
fn is_timeout(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause.downcast_ref::<std::io::Error>().is_some_and(|io| {
            io.kind() == std::io::ErrorKind::TimedOut
                || io.get_ref().is_some_and(|inner| {
                    matches!(
                        inner.downcast_ref::<ureq::Error>(),
                        Some(ureq::Error::Timeout(_))
                    )
                })
        })
    })
}

/// The reply's message text, or why there is none.
fn send(
    cfg: &ResolvedHealConfig,
    req: &RepairRequest,
    no_thinking: bool,
    deadline: Instant,
) -> Result<String, SendError> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(SendError::Timeout);
    }
    let url = format!("{}/chat/completions", cfg.endpoint.trim_end_matches('/'));
    let request = ureq::post(&url)
        .config()
        .http_status_as_error(false)
        .build();
    let mut request = http::global_timeout(request, remaining);
    if let Some(key) = &cfg.api_key {
        request = request.header("Authorization", format!("Bearer {key}"));
    }
    let mut response = request
        .send_json(build_payload(&cfg.model, req, no_thinking))
        .map_err(|error| match error {
            ureq::Error::Timeout(_) => SendError::Timeout,
            _ => SendError::Unreachable,
        })?;
    let status = response.status().as_u16();
    if status != 200 {
        return Err(SendError::Http(status));
    }
    let body = http::read_text_lossy(&mut response, MAX_REPLY).map_err(|error| {
        if is_timeout(&error) {
            SendError::Timeout
        } else {
            SendError::Unreachable
        }
    })?;
    let json: serde_json::Value = serde_json::from_str(&body).map_err(|_| SendError::Malformed)?;
    json.pointer("/choices/0/message/content")
        .and_then(|c| c.as_str())
        .map(str::to_string)
        .ok_or(SendError::Malformed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::http::test_server::{serve_each, serve_once};
    use std::net::TcpListener;
    use std::thread;

    fn cfg(endpoint: String, timeout_ms: u64) -> ResolvedHealConfig {
        ResolvedHealConfig {
            enabled: true,
            endpoint,
            model: "test".to_string(),
            api_key: None,
            timeout_ms,
        }
    }

    fn local(port: u16) -> ResolvedHealConfig {
        cfg(format!("http://127.0.0.1:{port}/v1"), 2000)
    }

    fn completion(content: &str) -> Vec<u8> {
        serde_json::json!({"choices": [{"message": {"content": content}}]})
            .to_string()
            .into_bytes()
    }

    const NO_CANDIDATES: &[String] = &[];

    fn flag_request() -> RepairRequest<'static> {
        RepairRequest {
            cwd: "/repo",
            command: "git log --onelin -3",
            bad_arg: "--onelin",
            stderr: "fatal: unrecognized argument: --onelin\n",
            candidates: NO_CANDIDATES,
        }
    }

    #[test]
    fn reads_the_replacement_and_asks_the_model_not_to_think() {
        let (port, server) = serve_once(completion("<replacement>--oneline</replacement>"));
        let reply = request_replacement(&local(port), &flag_request());
        let request = server.join().expect("server");
        assert_eq!(reply, ModelReply::Replacement("--oneline".to_string()));
        let (_, body) = request.split_once("\r\n\r\n").expect("a body");
        let body: serde_json::Value = serde_json::from_str(body).expect("JSON");
        assert_eq!(
            body["chat_template_kwargs"],
            serde_json::json!({"enable_thinking": false})
        );
        assert!(request.contains("--onelin"));
    }

    #[test]
    fn a_400_is_retried_once_without_the_thinking_switch() {
        let (port, server) = serve_each(vec![
            ("400 Bad Request", "", b"{}".to_vec()),
            (
                "200 OK",
                "",
                completion("<replacement>--oneline</replacement>"),
            ),
        ]);
        let reply = request_replacement(&local(port), &flag_request());
        let requests = server.join().expect("server");
        assert_eq!(reply, ModelReply::Replacement("--oneline".to_string()));
        assert!(requests[0].contains("chat_template_kwargs"));
        assert!(!requests[1].contains("chat_template_kwargs"));
    }

    #[test]
    fn a_second_400_or_another_error_is_unavailable() {
        let (port, server) = serve_each(vec![
            ("400 Bad Request", "", b"{}".to_vec()),
            ("400 Bad Request", "", b"{}".to_vec()),
        ]);
        assert_eq!(
            request_replacement(&local(port), &flag_request()),
            ModelReply::Unavailable
        );
        server.join().expect("server");

        let (port, server) = serve_each(vec![("500 Internal Server Error", "", b"{}".to_vec())]);
        assert_eq!(
            request_replacement(&local(port), &flag_request()),
            ModelReply::Unavailable
        );
        server.join().expect("server");
    }

    #[test]
    fn the_prompt_lists_path_candidates() {
        let candidates = vec!["src".to_string(), "docs/src".to_string()];
        let req = RepairRequest {
            cwd: "/repo",
            command: "ls srcc",
            bad_arg: "srcc",
            stderr: "ls: cannot access 'srcc': No such file or directory\n",
            candidates: &candidates,
        };
        let (port, server) = serve_once(completion("<replacement>src</replacement>"));
        let reply = request_replacement(&local(port), &req);
        let request = server.join().expect("server");
        assert_eq!(reply, ModelReply::Replacement("src".to_string()));
        assert!(request.contains("docs/src"));
    }

    #[test]
    fn an_answer_without_one_clean_replacement_is_invalid() {
        for content in [
            "Use --oneline instead.",
            "<replacement></replacement>",
            "<replacement>  </replacement>",
            "<replacement>--oneline\n-p</replacement>",
            "<replacement>--oneline</replacement><replacement>--all</replacement>",
            "<replacement>--oneline",
        ] {
            let (port, server) = serve_once(completion(content));
            let reply = request_replacement(&local(port), &flag_request());
            server.join().expect("server");
            assert_eq!(reply, ModelReply::Invalid, "{content:?}");
        }
    }

    #[test]
    fn surrounding_space_and_backticks_are_dropped() {
        let (port, server) = serve_once(completion("<replacement> `my file.txt` </replacement>"));
        let reply = request_replacement(&local(port), &flag_request());
        server.join().expect("server");
        assert_eq!(reply, ModelReply::Replacement("my file.txt".to_string()));
    }

    #[test]
    fn unreachable_slow_or_malformed_is_unavailable() {
        let unreachable = cfg("http://127.0.0.1:1/v1".to_string(), 200);
        assert_eq!(
            request_replacement(&unreachable, &flag_request()),
            ModelReply::Unavailable
        );

        // nosemgrep: raw-socket-usage -- test-only stand-in for a slow endpoint
        let slow = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = slow.local_addr().expect("addr").port();
        thread::spawn(move || {
            if let Ok((_stream, _)) = slow.accept() {
                thread::sleep(Duration::from_millis(800));
            }
        });
        let slow_cfg = cfg(format!("http://127.0.0.1:{port}/v1"), 100);
        let started = Instant::now();
        assert_eq!(
            request_replacement(&slow_cfg, &flag_request()),
            ModelReply::Unavailable
        );
        assert!(started.elapsed() < Duration::from_millis(700));

        let (port, server) = serve_once("not json");
        assert_eq!(
            request_replacement(&local(port), &flag_request()),
            ModelReply::Unavailable
        );
        server.join().expect("server");
    }

    #[test]
    fn test_truncate_stderr_respects_lines_bytes_and_utf8_boundaries() {
        let many_lines = (1..=60)
            .map(|i| format!("line {i}"))
            .collect::<Vec<_>>()
            .join("\n");
        let truncated = truncate_stderr(&many_lines);
        assert_eq!(truncated.lines().count(), 40);
        assert!(truncated.starts_with("line 21"));

        // Multi-byte UTF-8 ("🦀" is 4 bytes) exceeding 1024 bytes
        let utf8_heavy = "🦀".repeat(400); // 1600 bytes
        let truncated_utf8 = truncate_stderr(&utf8_heavy);
        assert!(truncated_utf8.len() <= 1024);
        assert_eq!(truncated_utf8.len() % 4, 0);
    }
}
