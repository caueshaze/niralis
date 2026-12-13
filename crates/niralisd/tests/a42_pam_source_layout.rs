use std::fs;
use std::path::PathBuf;

fn source(path: &str) -> String {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let workspace = root.parent().and_then(|path| path.parent()).unwrap();
    fs::read_to_string(workspace.join(path)).unwrap()
}

#[test]
fn pam_prompt_handling_requires_conversation_authority() {
    let text = source("crates/niralis-session/src/launcher/pam_prompt.rs");
    assert!(text.contains("pam_authority"));
    assert!(text.contains("accept_wire_prompt"));
    assert!(text.contains("accept_wire_response"));
}

#[test]
fn pam_response_correlation_is_not_request_id_only() {
    let text = source("crates/niralis-session/src/launcher/pam_prompt.rs");
    for field in [
        "connection_id",
        "connection_epoch",
        "transaction_id",
        "conversation_id",
        "prompt_id",
        "sequence",
        "style",
    ] {
        assert!(
            text.contains(&format!("response.{field}")),
            "missing response identity {field}"
        );
    }
}

#[test]
fn pam_secret_response_is_not_clonable_or_debuggable() {
    let protocol = source("crates/niralis-protocol/src/pam.rs");
    let worker = source("crates/niralis-session/src/protocol/worker_messages/variants.rs");
    assert!(protocol.contains("PamPromptResponse::Secret([redacted])"));
    assert!(!worker.contains("enum WorkerControlRequest {\n    Clone"));
}

#[test]
fn pam_public_failure_hides_raw_pam_details() {
    let auth = source("crates/niralis-auth/src/lib.rs");
    let root = source("crates/niralisd/src/handler/login.rs");
    assert!(root.contains("include!(\"login_p2.rs\")"));
    let handler = format!(
        "{root}\n{}",
        source("crates/niralisd/src/handler/login_p2.rs")
    );
    assert!(auth.contains("#[error(\"login failed\")]"));
    assert!(handler.contains("login_failed()"));
    assert!(!handler.contains("pam_status"));
}

#[test]
fn pam_reconnect_path_never_reuses_old_conversation() {
    let authority = format!(
        "{}\n{}",
        source("crates/niralis-session/src/pam_conversation.rs"),
        source("crates/niralis-session/src/pam_wire.rs")
    );
    let transport = source("crates/niralisd/src/server/client_protocol.rs");
    assert!(authority.contains("connection_epoch"));
    assert!(authority.contains("response.connection_epoch"));
    assert!(authority.contains("response.request_id"));
    assert!(transport.contains("next_connection_authority"));
}

#[test]
fn pam_success_consumes_authority_before_commit() {
    let transaction = source("crates/niralis-session/src/launcher/login_transaction.rs");
    let commit = source("crates/niralis-session/src/launcher/launch_commit.rs");
    let completion = source("crates/niralis-session/src/launcher/launch_completion.rs");
    assert!(transaction.contains("consume_authenticated_conversation"));
    assert!(commit.contains("fn consume_pending_conversation("));
    assert!(commit.contains("consume_authenticated_conversation()?"));
    assert!(!completion.contains("consume_authenticated_conversation()?"));
    // Textual hardening (no Rust parsing): the method body is delimited
    // by raw-line indentation rules, and a call counts only on an
    // eligible code line (not a comment line, and no `//` or `"` before
    // the pattern on that line). Remaining limitations: only
    // single-line strings are covered this way; multiline/raw strings
    // and macros are not parsed, and a nested `fn` item inside the
    // body would end the body early.
    let lines: Vec<&str> = commit.lines().collect();
    let is_method_start = |line: &str| {
        let trimmed = line.trim_start();
        trimmed.starts_with("fn begin_commit_and_consume_pending(")
            || trimmed.starts_with("pub fn begin_commit_and_consume_pending(")
            || trimmed.starts_with("pub(crate) fn begin_commit_and_consume_pending(")
    };
    let start = lines
        .iter()
        .position(|line| is_method_start(line))
        .expect("commit method must exist in launch_commit.rs");
    let body_start = (start..lines.len())
        .find(|&index| lines[index].contains('{'))
        .expect("commit method signature must open a body")
        + 1;
    let is_next_method = |line: &str| {
        let trimmed = line.trim_start();
        trimmed.starts_with("fn ")
            || trimmed.starts_with("pub fn ")
            || trimmed.starts_with("pub(crate) fn ")
    };
    let mut body_end = lines.len();
    for (index, line) in lines.iter().enumerate().skip(body_start) {
        if is_next_method(line) || *line == "}" || *line == "    }" {
            body_end = index;
            break;
        }
    }
    let eligible_pos = |line: &str, pattern: &str| -> Option<usize> {
        let pos = line.find(pattern)?;
        if line.trim_start().starts_with("//") {
            return None;
        }
        if line[..pos].contains("//") || line[..pos].contains('"') {
            return None;
        }
        if pos > 0 {
            let prev = line[..pos].chars().last().unwrap();
            if prev.is_alphanumeric() || prev == '_' {
                return None;
            }
        }
        Some(pos)
    };
    let call = (body_start..body_end)
        .find_map(|index| {
            eligible_pos(lines[index], "consume_pending_conversation(pending_guard)")
                .map(|pos| (index, pos))
        })
        .expect("commit method must call the consume helper");
    let finish = (body_start..body_end)
        .find_map(|index| eligible_pos(lines[index], "attempt.finish();").map(|pos| (index, pos)))
        .expect("commit method must finish the attempt");
    assert!(
        call < finish,
        "consume helper must be called before attempt.finish() in begin_commit_and_consume_pending"
    );
}

#[test]
fn pam_failure_consumes_authority_as_failed_before_rollback() {
    let transaction = source("crates/niralis-session/src/launcher/login_transaction.rs");
    let guards = source("crates/niralis-session/src/launcher/contracts/guards.rs");
    assert!(transaction.contains("consume_failed_conversation"));
    assert!(transaction.contains("conversation.fail()"));
    assert!(guards.contains("transaction.consume_failed_conversation()"));
}
