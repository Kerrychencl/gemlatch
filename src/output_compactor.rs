//! Framework-aware output compaction and ANSI/progress stripping.
//!
//! Redaction always runs BEFORE any compaction or byte truncation so secret
//! values can never leak through truncated or summarized command output.

use std::collections::BTreeSet;
use std::sync::LazyLock;

use regex::Regex;

use crate::redact::{Redactor, TextKind};

pub(crate) const DEFAULT_COMPACT_MAX_BYTES: usize = 8 * 1024;
const MIN_COMPACT_MAX_BYTES: usize = 256;
const MAX_COMPACT_MAX_BYTES: usize = 64 * 1024;
const CLIXML_MARKER: &str = "#< CLIXML";
const CLIXML_NS: &str = "schemas.microsoft.com/powershell/2004/04";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OutputFramework {
    Cargo,
    Tsc,
    Pytest,
    VitestJest,
    GoTest,
    Node,
    Generic,
}

impl OutputFramework {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Cargo => "cargo",
            Self::Tsc => "tsc",
            Self::Pytest => "pytest",
            Self::VitestJest => "vitest_jest",
            Self::GoTest => "go_test",
            Self::Node => "node",
            Self::Generic => "generic",
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct CompactOptions<'a> {
    pub(crate) command: Option<&'a str>,
    pub(crate) exit_code: Option<i32>,
    pub(crate) max_bytes: usize,
}

impl Default for CompactOptions<'_> {
    fn default() -> Self {
        Self {
            command: None,
            exit_code: None,
            max_bytes: DEFAULT_COMPACT_MAX_BYTES,
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct CompactResult {
    pub(crate) text: String,
    pub(crate) framework: OutputFramework,
    pub(crate) redacted: usize,
}

static ANSI_OSC_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)").expect("static OSC regex"));
static ANSI_CSI_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\x1b\[[0-?]*[ -/]*[@-~]").expect("static CSI regex"));
static ANSI_TWO_BYTE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\x1b[@-Z\\-_]").expect("static 2-byte ESC regex"));
static LINE_ERASE_CSI_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\x1b\[(?:2K|0?K)").expect("static line erase regex"));
static LEADING_CLEAR_TO_EOL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:\x1b\[(?:[0-9;]*m|[01]?G|\?[0-9;]*[hl]))*(?:\x1b\[0?K)+")
        .expect("static leading erase regex")
});

static TSC_ERROR_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"error TS\d+:").expect("static tsc error regex"));
static PYTEST_SESSION_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)={3,}\s*(?:test session starts|short test summary info)\s*={3,}")
        .expect("static pytest header regex")
});
static PYTEST_SUMMARY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^={3,}\s*.*\b(?:passed|failed|error|skipped|warnings?)\b.*={3,}$")
        .expect("static pytest summary regex")
});
static VITEST_SUMMARY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^(?:Test Files|Test Suites|Tests|Snapshots|Start at|Duration|Time)\b")
        .expect("static vitest summary regex")
});
static CARGO_ERROR_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:error(?:\[E\d+\])?:|aborting due to)").expect("static cargo")
});
static CARGO_PROGRESS_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:Compiling|Checking|Downloading|Downloaded|Updating|Fresh|Locking|Packaging|Documenting)\s+\S")
        .expect("static cargo progress")
});
static GO_BUILD_ERR_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:#\s+\S+|\S+\.go:\d+(?::\d+)?:)").expect("static go build err")
});
static NODE_STACK_FRAME_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s+at\s+\S").expect("static node stack frame"));
static NODE_ERROR_HEADER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^(?:(?:[A-Za-z_][\w.]*)?(?:Error|Exception)|AssertionError|UnhandledPromiseRejection)\b",
    )
    .expect("static node error header")
});
static BENIGN_ZERO_LEADING_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:0|no)\s+(?:errors?|warnings?|fail(?:ed|ures?|ing)?)(?:\(s\))?\b")
        .expect("static benign zero leading")
});
static BENIGN_ZERO_TRAILING_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:errors?|warnings?|failures?|failed|failing)\s*(?:[:=]\s*0\b|\(\s*0\s*\))")
        .expect("static benign zero trailing")
});
static GENERIC_ERROR_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?:\berr!|\b(?:errors?|fail(?:ed|ing|ure|ures)?|exception|traceback|panic|fatal|assert(?:ion)?|syntaxerror|typeerror|referenceerror|enoent|econnrefused|ts\d{4}|e\d{4}|cannot find|timed out)\b|^\s*(?:not ok\b|[✖✕✘✗×]\s+\S)|caused by:)",
    )
    .expect("static generic error")
});

/// Strip ANSI escape sequences, PowerShell CLIXML noise, and resolve `\r`
/// progress-bar overwrites and terminal line-erase sequences (`\x1b[2K`,
/// `\x1b[0K`, `\x1b[K`).
pub(crate) fn strip_ansi_and_progress(raw: &str) -> String {
    let normalized = raw.replace("\r\n", "\n");
    let mut out_lines = Vec::new();

    for raw_line in normalized.split('\n') {
        if raw_line.is_empty() {
            out_lines.push(String::new());
            continue;
        }
        let had_erase = LINE_ERASE_CSI_RE.is_match(raw_line);
        let working = match raw_line.rfind("\x1b[2K") {
            Some(pos) => &raw_line[pos + 4..],
            None => raw_line,
        };
        if !working.contains('\r') && !had_erase {
            out_lines.push(strip_ansi_only(working));
            continue;
        }
        let mut current = String::new();
        for (idx, seg) in working.split('\r').enumerate() {
            if idx > 0 && LEADING_CLEAR_TO_EOL_RE.is_match(seg) {
                let cleared = LEADING_CLEAR_TO_EOL_RE.replace(seg, "");
                current = strip_ansi_only(&cleared);
                continue;
            }
            let clean = strip_ansi_only(seg);
            if !clean.is_empty() {
                current = clean;
            }
        }
        if had_erase && current.is_empty() {
            continue;
        }
        out_lines.push(current);
    }

    let joined = out_lines.join("\n");
    strip_powershell_clixml(&joined).trim_end().to_owned()
}

/// Strip Windows PowerShell CLIXML serialization markers (`#< CLIXML`) and
/// `<Objs ... xmlns="http://schemas.microsoft.com/powershell/2004/04">...</Objs>`
/// blocks. Progress/information/verbose/debug records are removed, while
/// meaningful `<S S="Error">`, `<S S="warning">`, and `<Obj S="error"|"warning">`
/// messages are preserved alongside any interleaved plain text lines.
pub(crate) fn strip_powershell_clixml(text: &str) -> String {
    if !text.contains(CLIXML_MARKER) && !text.contains(CLIXML_NS) {
        return text.to_owned();
    }

    let mut stage = String::with_capacity(text.len());
    let mut cursor = 0usize;
    while cursor < text.len() {
        let Some(rel) = text[cursor..].find("<Objs") else {
            stage.push_str(&text[cursor..]);
            break;
        };
        let tag_start = cursor + rel;
        let rest = &text[tag_start..];
        let is_objs_tag = rest
            .as_bytes()
            .get(5)
            .is_some_and(|b| b.is_ascii_whitespace() || *b == b'>');
        let Some(open_gt) = rest.find('>') else {
            stage.push_str(&text[cursor..]);
            break;
        };
        let open_tag = &rest[..=open_gt];
        if !is_objs_tag || !open_tag.contains(CLIXML_NS) {
            let next = tag_start + open_gt + 1;
            stage.push_str(&text[cursor..next]);
            cursor = next;
            continue;
        }

        let after_open = tag_start + open_gt + 1;
        let (inner, block_end) = match text[after_open..].find("</Objs>") {
            Some(close_rel) => {
                let close_start = after_open + close_rel;
                (
                    &text[after_open..close_start],
                    close_start + "</Objs>".len(),
                )
            }
            None => {
                // Truncated CLIXML block without a closing tag: strip to end of line.
                let line_end = text[after_open..]
                    .find('\n')
                    .map_or(text.len(), |nl| after_open + nl);
                (&text[after_open..line_end], line_end)
            }
        };

        let extracted = extract_clixml_messages(inner);
        stage.push_str(&text[cursor..tag_start]);

        if extracted.is_empty() {
            let line_prefix_blank = stage
                .rsplit_once('\n')
                .map_or(stage.as_str(), |(_, tail)| tail)
                .trim()
                .is_empty();
            let rest_after = &text[block_end..];
            let nl_len = if rest_after.starts_with("\r\n") {
                2
            } else if rest_after.starts_with('\n') {
                1
            } else {
                0
            };
            let at_eof = rest_after.is_empty();
            if line_prefix_blank && (nl_len > 0 || at_eof) {
                if let Some(last_nl) = stage.rfind('\n') {
                    stage.truncate(last_nl + 1);
                } else {
                    stage.clear();
                }
                if nl_len > 0 {
                    cursor = block_end + nl_len;
                } else {
                    if stage.ends_with("\r\n") {
                        stage.truncate(stage.len() - 2);
                    } else if stage.ends_with('\n') {
                        stage.pop();
                    }
                    cursor = block_end;
                }
            } else {
                cursor = block_end;
            }
        } else {
            if !stage.is_empty() && !stage.ends_with('\n') {
                stage.push('\n');
            }
            stage.push_str(&extracted);
            if !text[block_end..].is_empty() && !text[block_end..].starts_with(['\r', '\n']) {
                stage.push('\n');
            }
            cursor = block_end;
        }
    }

    let mut out_lines = Vec::new();
    for line in stage.split('\n') {
        if line.trim() == CLIXML_MARKER {
            continue;
        }
        if let Some(stripped) = line.strip_prefix(CLIXML_MARKER) {
            out_lines.push(stripped);
        } else {
            out_lines.push(line);
        }
    }

    out_lines.join("\n")
}

fn extract_clixml_messages(inner: &str) -> String {
    let mut messages = Vec::new();
    let mut pos = 0usize;
    let bytes = inner.as_bytes();

    while pos < bytes.len() {
        let Some(rel) = inner[pos..].find('<') else {
            break;
        };
        let lt = pos + rel;
        let rest = &inner[lt..];

        if rest.starts_with("<Obj")
            && rest
                .as_bytes()
                .get(4)
                .is_some_and(|b| b.is_ascii_whitespace() || *b == b'>' || *b == b'/')
        {
            let Some(open_gt) = rest.find('>') else {
                break;
            };
            let open_tag = &rest[..=open_gt];
            let after_open = lt + open_gt + 1;
            if rest[..open_gt].ends_with('/') {
                pos = after_open;
                continue;
            }
            let Some((body, close_end_rel)) = find_matching_obj_close(&inner[after_open..]) else {
                break;
            };
            if extract_xml_attr(open_tag, "S=\"").is_some_and(is_clixml_error_or_warning)
                && let Some(msg) = extract_obj_message(body)
            {
                messages.push(msg);
            }
            pos = after_open + close_end_rel;
            continue;
        }

        if rest.starts_with("<S")
            && rest
                .as_bytes()
                .get(2)
                .is_some_and(|b| b.is_ascii_whitespace() || *b == b'>' || *b == b'/')
        {
            let Some(open_gt) = rest.find('>') else {
                break;
            };
            let open_tag = &rest[..=open_gt];
            let after_open = lt + open_gt + 1;
            if rest[..open_gt].ends_with('/') {
                pos = after_open;
                continue;
            }
            let Some(close_rel) = inner[after_open..].find("</S>") else {
                break;
            };
            let fragment = &inner[after_open..after_open + close_rel];
            if extract_xml_attr(open_tag, "S=\"").is_some_and(is_clixml_error_or_warning)
                && let Some(msg) = clean_clixml_fragment(fragment)
            {
                messages.push(msg);
            }
            pos = after_open + close_rel + "</S>".len();
            continue;
        }

        pos = lt + 1;
    }

    messages.join("\n")
}

fn find_matching_obj_close(s: &str) -> Option<(&str, usize)> {
    let mut depth = 1usize;
    let mut pos = 0usize;
    let bytes = s.as_bytes();
    while pos < bytes.len() {
        let rel = s[pos..].find('<')?;
        let lt = pos + rel;
        let rest = &s[lt..];
        if rest.starts_with("</Obj>") {
            depth -= 1;
            if depth == 0 {
                return Some((&s[..lt], lt + "</Obj>".len()));
            }
            pos = lt + "</Obj>".len();
        } else if rest.starts_with("<Obj")
            && rest
                .as_bytes()
                .get(4)
                .is_some_and(|b| b.is_ascii_whitespace() || *b == b'>' || *b == b'/')
        {
            let gt = rest.find('>')?;
            if !rest[..gt].ends_with('/') {
                depth += 1;
            }
            pos = lt + gt + 1;
        } else {
            pos = lt + 1;
        }
    }
    None
}

fn extract_xml_attr<'a>(tag: &'a str, attr_prefix: &str) -> Option<&'a str> {
    let bytes = tag.as_bytes();
    let mut search_from = 0usize;
    while let Some(rel) = tag[search_from..].find(attr_prefix) {
        let start = search_from + rel;
        let val_start = start + attr_prefix.len();
        if start > 0 && bytes[start - 1].is_ascii_whitespace() {
            let val_end = tag[val_start..].find('"')?;
            return Some(&tag[val_start..val_start + val_end]);
        }
        search_from = val_start;
    }
    None
}

fn is_clixml_error_or_warning(stream: &str) -> bool {
    stream.eq_ignore_ascii_case("error") || stream.eq_ignore_ascii_case("warning")
}

fn extract_tag_text<'a>(body: &'a str, open_tag: &str, close_tag: &str) -> Option<&'a str> {
    let start = body.find(open_tag)? + open_tag.len();
    let end = body[start..].find(close_tag)?;
    Some(&body[start..start + end])
}

fn extract_obj_message(body: &str) -> Option<String> {
    for (open_tag, close_tag) in [("<ToString>", "</ToString>"), ("<S N=\"Message\">", "</S>")] {
        if let Some(raw) = extract_tag_text(body, open_tag, close_tag)
            && let Some(msg) = clean_clixml_fragment(raw)
        {
            return Some(msg);
        }
    }
    None
}

fn clean_clixml_fragment(raw: &str) -> Option<String> {
    let decoded = decode_clixml_text(raw);
    let clean = strip_ansi_only(&decoded);
    let trimmed = clean.trim_end_matches(['\r', '\n']);
    (!trimmed.trim().is_empty()).then(|| trimmed.to_owned())
}

fn decode_clixml_text(raw: &str) -> String {
    let mut text = if raw.contains("_x") {
        raw.replace("_x000D__x000A_", "\n")
            .replace("_x000A_", "\n")
            .replace("_x000D_", "")
            .replace("_x0009_", "\t")
            .replace("_x001B_", "\x1b")
    } else {
        raw.to_owned()
    };
    if text.contains('&') {
        text = text
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\"")
            .replace("&apos;", "'")
            .replace("&amp;", "&");
    }
    text
}

fn strip_ansi_only(text: &str) -> String {
    if !text.contains('\x1b') {
        return text.to_owned();
    }
    let stage = ANSI_OSC_RE.replace_all(text, "");
    let stage = ANSI_CSI_RE.replace_all(&stage, "");
    ANSI_TWO_BYTE_RE.replace_all(&stage, "").into_owned()
}

/// Redact secrets FIRST, strip ANSI/progress noise, apply framework-aware
/// compaction, and enforce a UTF-8-safe byte cap.
pub(crate) fn compact_output(
    raw: &str,
    redactor: &Redactor,
    kind: TextKind,
    options: CompactOptions<'_>,
) -> CompactResult {
    let max_bytes = options
        .max_bytes
        .clamp(MIN_COMPACT_MAX_BYTES, MAX_COMPACT_MAX_BYTES);

    // Mandatory: redact BEFORE ANSI-stripping, compaction, or truncation.
    let (safe_raw, mut redacted) = redactor.redact_counted(kind, raw);
    let stripped = strip_ansi_and_progress(&safe_raw);
    // Defense-in-depth second pass in case ANSI codes split a secret token.
    let (clean, post_hits) = redactor.redact_counted(kind, &stripped);
    redacted += post_hits;
    let clean = clean.trim();

    let framework = detect_framework(clean, options.command);
    if clean.is_empty() {
        return CompactResult {
            text: String::new(),
            framework,
            redacted,
        };
    }

    let lines: Vec<&str> = clean.lines().collect();
    let extracted = compact_for_framework(framework, &lines, options.exit_code);

    let bounded = enforce_max_bytes(extracted.trim(), max_bytes);
    CompactResult {
        text: bounded,
        framework,
        redacted,
    }
}

/// Compact already-redacted acceptance-gate command output within `max_bytes`.
///
/// Callers MUST redact secrets BEFORE calling this helper (and may run a
/// defense-in-depth redaction pass afterward in case ANSI or CLIXML markup
/// split a token).
/// - When `passed == true`: strips ANSI escapes, `\r` overwrites, and
///   PowerShell CLIXML progress noise, collapses excess blank lines, and keeps
///   the UTF-8-safe tail within `max_bytes`.
/// - When `passed == false`: strips ANSI/\r/CLIXML noise and applies
///   framework-aware compaction so actionable diagnostics survive within
///   `max_bytes`.
pub(crate) fn compact_acceptance_output(
    command: &str,
    redacted_output: &str,
    passed: bool,
    max_bytes: usize,
) -> String {
    if max_bytes == 0 {
        return String::new();
    }

    let stripped = strip_ansi_and_progress(redacted_output);
    let clean = stripped.trim();
    if clean.is_empty() {
        return String::new();
    }

    let lines: Vec<&str> = clean.lines().collect();
    if passed {
        let collapsed = collapse_blank_lines(&lines).join("\n");
        return enforce_tail_bytes(collapsed.trim(), max_bytes);
    }

    let framework = detect_framework(clean, Some(command));
    let extracted = compact_for_framework(framework, &lines, Some(1));
    enforce_max_bytes(extracted.trim(), max_bytes)
}

fn compact_for_framework(
    framework: OutputFramework,
    lines: &[&str],
    exit_code: Option<i32>,
) -> String {
    match framework {
        OutputFramework::Cargo => compact_cargo(lines, exit_code),
        OutputFramework::Tsc => compact_tsc(lines, exit_code),
        OutputFramework::Pytest => compact_pytest(lines, exit_code),
        OutputFramework::VitestJest => compact_vitest_jest(lines, exit_code),
        OutputFramework::GoTest => compact_go(lines, exit_code),
        OutputFramework::Node => compact_node(lines, exit_code),
        OutputFramework::Generic => compact_generic(lines, exit_code),
    }
}

pub(crate) fn detect_framework(clean: &str, command: Option<&str>) -> OutputFramework {
    if is_node_test_output(clean) {
        return OutputFramework::Node;
    }
    if TSC_ERROR_RE.is_match(clean) {
        return OutputFramework::Tsc;
    }
    if PYTEST_SESSION_RE.is_match(clean)
        || clean
            .lines()
            .any(|l| l.trim_start().starts_with("FAILED ") && l.contains("::"))
    {
        return OutputFramework::Pytest;
    }
    if is_vitest_jest_output(clean) {
        return OutputFramework::VitestJest;
    }
    if is_go_output(clean) {
        return OutputFramework::GoTest;
    }
    if is_cargo_output(clean) {
        return OutputFramework::Cargo;
    }
    if is_node_stacktrace(clean) {
        return OutputFramework::Node;
    }

    if let Some(cmd) = command {
        let lower = cmd.to_ascii_lowercase();
        if contains_word(&lower, "tsc") {
            return OutputFramework::Tsc;
        }
        if contains_word(&lower, "pytest") {
            return OutputFramework::Pytest;
        }
        if contains_word(&lower, "vitest") || contains_word(&lower, "jest") {
            return OutputFramework::VitestJest;
        }
        if lower.contains("go test") || lower.contains("go vet") || lower.contains("go build") {
            return OutputFramework::GoTest;
        }
        if contains_word(&lower, "cargo") || contains_word(&lower, "rustc") {
            return OutputFramework::Cargo;
        }
        if contains_word(&lower, "node") {
            return OutputFramework::Node;
        }
    }

    OutputFramework::Generic
}

fn contains_word(haystack: &str, word: &str) -> bool {
    haystack
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .any(|token| token == word)
}

fn is_node_test_output(clean: &str) -> bool {
    let mut has_pass_check = false;
    let mut has_info_pass = false;
    for line in clean.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("ℹ tests ")
            || trimmed.starts_with("not ok ")
            || trimmed.starts_with("✖ ")
        {
            return true;
        }
        if trimmed.starts_with("✔ ") {
            has_pass_check = true;
        }
        if trimmed.starts_with("ℹ pass ") {
            has_info_pass = true;
        }
    }
    has_pass_check && has_info_pass
}

fn is_node_stacktrace(clean: &str) -> bool {
    let frame_count = clean
        .lines()
        .filter(|line| NODE_STACK_FRAME_RE.is_match(line))
        .count();
    frame_count >= 2
        && clean
            .lines()
            .any(|line| NODE_ERROR_HEADER_RE.is_match(line.trim()))
}

fn is_vitest_jest_output(clean: &str) -> bool {
    let mut has_fail_or_pass = false;
    let mut has_summary = false;
    for line in clean.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("Test Files ") || trimmed.starts_with("Test Suites:") {
            return true;
        }
        if trimmed.starts_with("FAIL ") || trimmed.starts_with("PASS ") {
            has_fail_or_pass = true;
        }
        if VITEST_SUMMARY_RE.is_match(trimmed) {
            has_summary = true;
        }
    }
    has_fail_or_pass && has_summary
}

fn is_go_output(clean: &str) -> bool {
    clean.lines().any(|line| {
        let trimmed = line.trim();
        trimmed.starts_with("--- FAIL: ")
            || line.starts_with("FAIL\t")
            || line.starts_with("ok\t")
            || (trimmed.starts_with("./") && trimmed.contains(".go:"))
    })
}

fn is_cargo_output(clean: &str) -> bool {
    let mut has_arrow = false;
    let mut has_diag = false;
    for line in clean.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("test result: ok.")
            || trimmed.starts_with("test result: FAILED.")
            || trimmed.starts_with("error[E")
        {
            return true;
        }
        if trimmed.starts_with("--> ") && trimmed.contains(".rs:") {
            has_arrow = true;
        }
        if trimmed.starts_with("error:") || trimmed.starts_with("warning:") {
            has_diag = true;
        }
    }
    has_arrow && has_diag
}

fn compact_cargo(lines: &[&str], exit_code: Option<i32>) -> String {
    let mut out = Vec::new();
    let mut diag_budget = 0usize;
    let mut in_failures = false;
    let mut collapsed_progress = 0usize;

    for &line in lines {
        let trimmed = line.trim();
        if CARGO_PROGRESS_RE.is_match(trimmed) {
            collapsed_progress += 1;
            continue;
        }
        if CARGO_ERROR_RE.is_match(trimmed) {
            diag_budget = 10;
            in_failures = false;
            out.push(line);
            continue;
        }
        if trimmed == "failures:" {
            in_failures = true;
            diag_budget = 0;
            out.push(line);
            continue;
        }
        if trimmed.starts_with("test result:") || trimmed.starts_with("Finished ") {
            in_failures = false;
            diag_budget = 0;
            out.push(line);
            continue;
        }
        if trimmed.starts_with("warning:") && exit_code == Some(0) {
            diag_budget = 4;
            out.push(line);
            continue;
        }
        if diag_budget > 0 {
            if trimmed.is_empty() {
                diag_budget = 0;
                continue;
            }
            out.push(line);
            diag_budget -= 1;
            continue;
        }
        if in_failures && out.len() < 120 {
            out.push(line);
        }
    }

    if out.is_empty() {
        return compact_generic(lines, exit_code);
    }
    if collapsed_progress >= 3 {
        format!(
            "... ({collapsed_progress} cargo build progress lines collapsed) ...\n{}",
            out.join("\n")
        )
    } else {
        out.join("\n")
    }
}

fn compact_tsc(lines: &[&str], exit_code: Option<i32>) -> String {
    let mut out = Vec::new();
    let mut error_count = 0usize;
    let mut has_found_summary = false;
    let mut detail_budget = 0usize;

    for &line in lines {
        let trimmed = line.trim();
        if TSC_ERROR_RE.is_match(line) {
            error_count += 1;
            detail_budget = 2;
            out.push(line.to_owned());
            continue;
        }
        if trimmed.starts_with("Found ") && trimmed.contains("error") {
            has_found_summary = true;
            detail_budget = 0;
            out.push(line.to_owned());
            continue;
        }
        if detail_budget > 0
            && (line.starts_with(' ') || line.starts_with('\t'))
            && !trimmed.is_empty()
        {
            out.push(line.to_owned());
            detail_budget -= 1;
        } else {
            detail_budget = 0;
        }
    }

    if error_count > 0 && !has_found_summary {
        out.push(format!("Found {error_count} TypeScript error(s)."));
    }
    if out.is_empty() {
        compact_generic(lines, exit_code)
    } else {
        out.join("\n")
    }
}

fn compact_pytest(lines: &[&str], exit_code: Option<i32>) -> String {
    let mut out = Vec::new();
    let mut in_short_summary = false;
    let mut e_lines = 0usize;

    for &line in lines {
        let trimmed = line.trim();
        if trimmed
            .to_ascii_lowercase()
            .contains("short test summary info")
            && trimmed.starts_with("===")
        {
            in_short_summary = true;
            out.push(line);
            continue;
        }
        if in_short_summary {
            out.push(line);
            continue;
        }
        if trimmed.starts_with("FAILED ") || trimmed.starts_with("ERROR ") {
            out.push(line);
            continue;
        }
        if line.starts_with("E   ") && e_lines < 30 {
            out.push(line);
            e_lines += 1;
            continue;
        }
        if PYTEST_SUMMARY_RE.is_match(trimmed) {
            out.push(line);
        }
    }

    if out.is_empty() {
        compact_generic(lines, exit_code)
    } else {
        out.join("\n")
    }
}

fn compact_vitest_jest(lines: &[&str], exit_code: Option<i32>) -> String {
    let mut out = Vec::new();
    let mut in_fail_block = false;
    let mut fail_budget = 0usize;

    for &line in lines {
        let trimmed = line.trim();
        if VITEST_SUMMARY_RE.is_match(trimmed) {
            in_fail_block = false;
            out.push(line);
            continue;
        }
        if trimmed.starts_with("FAIL ")
            || trimmed.starts_with("● ")
            || trimmed.starts_with("× ")
            || trimmed.starts_with("✕ ")
            || trimmed.starts_with("FAIL\t")
        {
            in_fail_block = true;
            fail_budget = 12;
            out.push(line);
            continue;
        }
        if trimmed.starts_with("PASS ") || trimmed.starts_with("✓ ") || trimmed.starts_with("✔ ")
        {
            in_fail_block = false;
            continue;
        }
        if in_fail_block && fail_budget > 0 && !trimmed.is_empty() {
            out.push(line);
            fail_budget -= 1;
        }
    }

    if out.is_empty() {
        compact_generic(lines, exit_code)
    } else {
        out.join("\n")
    }
}

fn compact_go(lines: &[&str], exit_code: Option<i32>) -> String {
    let mut out = Vec::new();
    let mut fail_budget = 0usize;

    for &line in lines {
        let trimmed = line.trim();
        if trimmed.starts_with("--- FAIL: ") {
            fail_budget = 12;
            out.push(line);
            continue;
        }
        if line.starts_with("FAIL\t")
            || line.starts_with("ok\t")
            || trimmed == "FAIL"
            || GO_BUILD_ERR_RE.is_match(trimmed)
        {
            fail_budget = 0;
            out.push(line);
            continue;
        }
        if fail_budget > 0 {
            if trimmed.starts_with("=== RUN ") || trimmed.starts_with("--- PASS:") {
                fail_budget = 0;
                continue;
            }
            out.push(line);
            fail_budget -= 1;
        }
    }

    if out.is_empty() {
        compact_generic(lines, exit_code)
    } else {
        out.join("\n")
    }
}

fn compact_node(lines: &[&str], exit_code: Option<i32>) -> String {
    let mut out = Vec::new();
    let mut in_failure_block = false;
    let mut block_lines = 0usize;
    let mut omitted_internal = 0usize;

    let flush_internal = |omitted: &mut usize, dest: &mut Vec<String>| {
        if *omitted > 0 {
            let count = *omitted;
            dest.push(format!("    ... ({count} internal stack frames omitted)"));
            *omitted = 0;
        }
    };

    for &line in lines {
        let trimmed = line.trim();
        if trimmed.starts_with("ℹ ") {
            flush_internal(&mut omitted_internal, &mut out);
            in_failure_block = false;
            out.push(line.to_owned());
            continue;
        }
        if trimmed.starts_with("not ok ")
            || trimmed.starts_with("✖ ")
            || trimmed == "failing tests:"
            || NODE_ERROR_HEADER_RE.is_match(trimmed)
        {
            flush_internal(&mut omitted_internal, &mut out);
            in_failure_block = true;
            block_lines = 0;
            out.push(line.to_owned());
            continue;
        }
        if NODE_STACK_FRAME_RE.is_match(line) {
            if line.contains("node:internal/") || line.contains("node_modules") {
                omitted_internal += 1;
            } else {
                flush_internal(&mut omitted_internal, &mut out);
                out.push(line.to_owned());
            }
            continue;
        }
        if in_failure_block {
            if trimmed.is_empty() && block_lines > 0 {
                flush_internal(&mut omitted_internal, &mut out);
                in_failure_block = false;
                continue;
            }
            if trimmed.starts_with("ok ") || trimmed.starts_with("✔ ") || trimmed.starts_with("▶ ")
            {
                flush_internal(&mut omitted_internal, &mut out);
                in_failure_block = false;
                continue;
            }
            if block_lines < 12 {
                flush_internal(&mut omitted_internal, &mut out);
                out.push(line.to_owned());
                block_lines += 1;
            }
        }
    }
    flush_internal(&mut omitted_internal, &mut out);

    if out.is_empty() {
        compact_generic(lines, exit_code)
    } else {
        out.join("\n")
    }
}

fn is_generic_error_line(line: &str) -> bool {
    let stage = BENIGN_ZERO_LEADING_RE.replace_all(line, " ");
    let cleaned = BENIGN_ZERO_TRAILING_RE.replace_all(&stage, " ");
    GENERIC_ERROR_RE.is_match(&cleaned)
}

fn collapse_blank_lines<'a>(lines: &[&'a str]) -> Vec<&'a str> {
    let mut collapsed: Vec<&'a str> = Vec::with_capacity(lines.len());
    for &line in lines {
        if !line.trim().is_empty() || collapsed.last().is_some_and(|prev| !prev.trim().is_empty()) {
            collapsed.push(line);
        }
    }
    collapsed
}

fn compact_generic(lines: &[&str], exit_code: Option<i32>) -> String {
    let collapsed = collapse_blank_lines(lines);
    if collapsed.len() <= 30 {
        return collapsed.join("\n");
    }

    let is_failure = exit_code.is_some_and(|code| code != 0);
    if !is_failure {
        let head = &collapsed[..10];
        let tail = &collapsed[collapsed.len() - 15..];
        let omitted = collapsed.len() - head.len() - tail.len();
        let mut out = Vec::with_capacity(head.len() + tail.len() + 1);
        out.extend(head.iter().map(|s| (*s).to_owned()));
        out.push(format!("... ({omitted} lines omitted) ..."));
        out.extend(tail.iter().map(|s| (*s).to_owned()));
        return out.join("\n");
    }

    let mut keep = BTreeSet::new();
    for idx in 0..collapsed.len().min(6) {
        keep.insert(idx);
    }
    let mut matched = 0usize;
    for (idx, line) in collapsed.iter().enumerate() {
        if is_generic_error_line(line) && matched < 40 {
            matched += 1;
            if idx > 0 {
                keep.insert(idx - 1);
            }
            keep.insert(idx);
            if idx + 1 < collapsed.len() {
                keep.insert(idx + 1);
            }
        }
    }
    let tail_start = collapsed.len().saturating_sub(12);
    for idx in tail_start..collapsed.len() {
        keep.insert(idx);
    }

    let mut out = Vec::new();
    let mut prev: Option<usize> = None;
    for idx in keep {
        if let Some(last) = prev
            && idx > last + 1
        {
            out.push(format!("... ({} lines omitted) ...", idx - last - 1));
        }
        out.push(collapsed[idx].to_owned());
        prev = Some(idx);
    }
    out.join("\n")
}

/// UTF-8-safe head+tail byte cap for compacted output.
pub(crate) fn enforce_max_bytes(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    let divider = "\n... [compacted output truncated] ...\n";
    if max_bytes <= divider.len() + 24 {
        return slice_utf8_tail(text, max_bytes).to_owned();
    }
    let budget = max_bytes - divider.len();
    let head_budget = (budget * 2) / 5;
    let tail_budget = budget - head_budget;
    let head = slice_utf8_head(text, head_budget);
    let tail = slice_utf8_tail(text, tail_budget);
    format!("{head}{divider}{tail}")
}

fn enforce_tail_bytes(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    let prefix = "...[tail]\n";
    if max_bytes <= prefix.len() {
        return slice_utf8_tail(text, max_bytes).to_owned();
    }
    let tail = slice_utf8_tail(text, max_bytes - prefix.len());
    format!("{prefix}{tail}")
}

fn slice_utf8_head(text: &str, max_bytes: usize) -> &str {
    if text.len() <= max_bytes {
        return text;
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

fn slice_utf8_tail(text: &str, max_bytes: usize) -> &str {
    if text.len() <= max_bytes {
        return text;
    }
    let mut start = text.len() - max_bytes;
    while start < text.len() && !text.is_char_boundary(start) {
        start += 1;
    }
    &text[start..]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_ansi_and_progress_overwrites_cleanly() {
        let raw = concat!(
            "\x1b[32mStarting...\x1b[0m\n",
            "10%\r50%\r100% done\n",
            "\x1b[2K\x1b[0K\n",
            "\x1b[31merror: boom\x1b[0m\n",
        );
        let clean = strip_ansi_and_progress(raw);
        assert_eq!(clean, "Starting...\n100% done\nerror: boom");
    }

    #[test]
    fn redacts_secrets_before_compaction_and_truncation() {
        let redactor = Redactor::default();
        let fake_key = format!("{}FAKEKEY123456789", "AKIA");
        let raw = format!(
            "error[E0425]: cannot find value\n  --> src/lib.rs:10:5\n   |\n10 | let k = \"{fake_key}\";\n"
        );
        let result = compact_output(
            &raw,
            &redactor,
            TextKind::Output,
            CompactOptions {
                command: Some("cargo check"),
                exit_code: Some(101),
                max_bytes: 512,
            },
        );
        assert_eq!(result.framework, OutputFramework::Cargo);
        assert!(result.redacted >= 1);
        assert!(!result.text.contains(&fake_key));
        assert!(result.text.contains("[REDACTED:AWS_ACCESS_KEY_ID]"));
    }

    #[test]
    fn detects_and_compacts_frameworks() {
        let redactor = Redactor::default();

        let tsc = concat!(
            "src/a.ts(4,10): error TS2322: Type 'number' is not assignable to type 'string'.\n",
            "  The expected type comes from property 'name'.\n",
            "Found 1 error.\n",
        );
        let tsc_res = compact_output(
            tsc,
            &redactor,
            TextKind::Output,
            CompactOptions {
                command: Some("tsc --noEmit"),
                exit_code: Some(2),
                max_bytes: 2048,
            },
        );
        assert_eq!(tsc_res.framework, OutputFramework::Tsc);
        assert!(tsc_res.text.contains("TS2322"));

        let pytest = concat!(
            "=== test session starts ===\n",
            "collected 2 items\n",
            "test_a.py .F\n",
            "E   AssertionError: 1 != 2\n",
            "=== short test summary info ===\n",
            "FAILED test_a.py::test_two\n",
            "=== 1 failed, 1 passed in 0.12s ===\n",
        );
        let py_res = compact_output(
            pytest,
            &redactor,
            TextKind::Output,
            CompactOptions {
                command: Some("pytest"),
                exit_code: Some(1),
                max_bytes: 2048,
            },
        );
        assert_eq!(py_res.framework, OutputFramework::Pytest);
        assert!(py_res.text.contains("FAILED test_a.py::test_two"));

        let vitest = concat!(
            "PASS src/a.test.ts\n",
            "FAIL src/b.test.ts\n",
            "× fails cleanly\n",
            "  Expected 1 to be 2\n",
            "Test Files  1 failed | 1 passed (2)\n",
            "Tests  1 failed | 4 passed (5)\n",
        );
        let vitest_res = compact_output(
            vitest,
            &redactor,
            TextKind::Output,
            CompactOptions {
                command: Some("vitest run"),
                exit_code: Some(1),
                max_bytes: 2048,
            },
        );
        assert_eq!(vitest_res.framework, OutputFramework::VitestJest);
        assert!(!vitest_res.text.contains("PASS src/a.test.ts"));
        assert!(vitest_res.text.contains("FAIL src/b.test.ts"));

        let go = concat!(
            "=== RUN   TestOk\n",
            "--- PASS: TestOk (0.00s)\n",
            "=== RUN   TestBad\n",
            "    bad_test.go:12: boom\n",
            "--- FAIL: TestBad (0.01s)\n",
            "FAIL\texample.com/pkg\t0.02s\n",
        );
        let go_res = compact_output(
            go,
            &redactor,
            TextKind::Output,
            CompactOptions {
                command: Some("go test ./..."),
                exit_code: Some(1),
                max_bytes: 2048,
            },
        );
        assert_eq!(go_res.framework, OutputFramework::GoTest);
        assert!(go_res.text.contains("--- FAIL: TestBad"));
        assert!(!go_res.text.contains("--- PASS: TestOk"));

        let node = concat!(
            "TypeError: cannot read properties of undefined\n",
            "    at myApp (src/index.js:12:5)\n",
            "    at Module._compile (node:internal/modules/cjs/loader:1234:14)\n",
            "    at run (node_modules/pkg/index.js:9:3)\n",
        );
        let node_res = compact_output(
            node,
            &redactor,
            TextKind::Output,
            CompactOptions {
                command: Some("node src/index.js"),
                exit_code: Some(1),
                max_bytes: 2048,
            },
        );
        assert_eq!(node_res.framework, OutputFramework::Node);
        assert!(node_res.text.contains("at myApp (src/index.js:12:5)"));
        assert!(node_res.text.contains("internal stack frames omitted"));
    }

    #[test]
    fn generic_compactor_handles_multibyte_utf8_truncation_safely() {
        let redactor = Redactor::default();
        let line = "中文日志信息🙂 ".repeat(40);
        let raw = vec![line; 40].join("\n");
        let res = compact_output(
            &raw,
            &redactor,
            TextKind::Output,
            CompactOptions {
                command: None,
                exit_code: Some(0),
                max_bytes: 300,
            },
        );
        assert!(res.text.len() <= 300);
        assert!(res.text.len() < raw.len());
    }

    #[test]
    fn strips_powershell_clixml_progress_and_preserves_interleaved_vite_warning() {
        let raw = concat!(
            "\x1b[36mvite v6.4.6 \x1b[32mbuilding for production...\x1b[36m\x1b[39m\r\n",
            "dist/index.html   0.45 kB\r\n",
            "#< CLIXML\r\n\x1b[33m\n(!) Some chunks are larger than 500 kB after minification...\n",
            "<Objs Version=\"1.1.0.1\" xmlns=\"http://schemas.microsoft.com/powershell/2004/04\">",
            "<Obj S=\"progress\" RefId=\"0\"><TN RefId=\"0\">",
            "<T>System.Management.Automation.PSCustomObject</T><T>System.Object</T></TN>",
            "<MS><I64 N=\"SourceId\">1</I64><PR N=\"Record\">",
            "<AV>正在準備模組以便第一次使用。</AV><AI>0</AI><Nil /><PI>-1</PI><PC>-1</PC>",
            "<T>Completed</T><SR>-1</SR><SD> </SD></PR></MS></Obj></Objs>\r\n",
        );

        let clean = strip_ansi_and_progress(raw);
        assert!(!clean.contains('\x1b'), "ANSI leaked: {clean:?}");
        assert!(
            !clean.contains("#< CLIXML"),
            "CLIXML marker leaked: {clean:?}"
        );
        assert!(!clean.contains("<Objs"), "CLIXML block leaked: {clean:?}");
        assert!(
            !clean.contains("正在準備模組"),
            "progress payload leaked: {clean:?}"
        );
        assert!(
            clean.contains("vite v6.4.6 building for production..."),
            "{clean}"
        );
        assert!(clean.contains("dist/index.html   0.45 kB"), "{clean}");
        assert!(
            clean.contains("(!) Some chunks are larger than 500 kB after minification..."),
            "{clean}"
        );
    }

    #[test]
    fn preserves_clixml_error_and_warning_text_while_dropping_progress() {
        let raw = concat!(
            "#< CLIXML\r\n",
            "<Objs Version=\"1.1.0.1\" xmlns=\"http://schemas.microsoft.com/powershell/2004/04\">",
            "<Obj S=\"progress\" RefId=\"0\"><MS><Obj RefId=\"1\"><S>nested</S></Obj></MS></Obj>",
            "<S S=\"Error\">missing ok.txt_x000D__x000A_</S>",
            "<Obj S=\"error\" RefId=\"2\"><ToString>Fatal &lt;module&gt; &amp; build error</ToString></Obj>",
            "<S S=\"warning\">deprecated flag_x000D__x000A_</S>",
            "<Obj S=\"information\" RefId=\"3\"><ToString>info noise</ToString></Obj>",
            "</Objs>\r\n",
        );

        let clean = strip_ansi_and_progress(raw);
        assert!(!clean.contains("<Objs"), "{clean:?}");
        assert!(!clean.contains("nested"), "{clean:?}");
        assert!(!clean.contains("info noise"), "{clean:?}");
        assert!(clean.contains("missing ok.txt"), "{clean:?}");
        assert!(clean.contains("Fatal <module> & build error"), "{clean:?}");
        assert!(clean.contains("deprecated flag"), "{clean:?}");
    }

    #[test]
    fn leaves_non_powershell_xml_untouched() {
        let xml = "<Objs Version=\"1.0\"><Obj S=\"progress\">keep me</Obj></Objs>";
        assert_eq!(strip_powershell_clixml(xml), xml);
    }

    #[test]
    fn compact_acceptance_output_handles_pass_and_fail_within_budget() {
        let pass_raw = concat!(
            "\x1b[36mvite v6.4.6 \x1b[32mbuilding for production...\x1b[0m\r\n",
            "10%\r50%\r100% transformed\r\n\r\n\r\n\r\n",
            "#< CLIXML\r\n",
            "\x1b[33m(!) Some chunks are larger than 500 kB\x1b[0m\r\n",
            "<Objs Version=\"1.1.0.1\" xmlns=\"http://schemas.microsoft.com/powershell/2004/04\">",
            "<Obj S=\"progress\" RefId=\"0\"><MS><PR N=\"Record\"><AV>loading</AV></PR></MS></Obj>",
            "</Objs>\r\n",
        );
        let pass_out = compact_acceptance_output("npm run build", pass_raw, true, 4096);
        assert!(pass_out.len() <= 4096);
        assert!(!pass_out.contains('\x1b'));
        assert!(!pass_out.contains("10%"));
        assert!(!pass_out.contains("#< CLIXML"));
        assert!(!pass_out.contains("<Objs"));
        assert!(!pass_out.contains("\n\n\n"));
        assert!(pass_out.contains("100% transformed"), "{pass_out}");
        assert!(
            pass_out.contains("(!) Some chunks are larger than 500 kB"),
            "{pass_out}"
        );

        let utf8_pass = "中文輸出日誌🙂\n".repeat(120);
        let utf8_out = compact_acceptance_output("npm run build", &utf8_pass, true, 200);
        assert!(utf8_out.len() <= 200);
        assert!(utf8_out.starts_with("...[tail]\n"));

        let mut fail_lines = vec![
            "#< CLIXML".to_owned(),
            concat!(
                "<Objs Version=\"1.1.0.1\" ",
                "xmlns=\"http://schemas.microsoft.com/powershell/2004/04\">",
                "<Obj S=\"progress\" RefId=\"0\"><MS><PR N=\"Record\">",
                "<AV>prep</AV></PR></MS></Obj></Objs>",
            )
            .to_owned(),
        ];
        for i in 0..80 {
            fail_lines.push(format!("   Compiling dep_{i} v0.1.0"));
        }
        fail_lines.push("\x1b[31merror[E0425]: cannot find value `missing_id`\x1b[0m".to_owned());
        fail_lines.push("  --> src/lib.rs:42:5".to_owned());
        for i in 80..180 {
            fail_lines.push(format!("   Compiling trailing_dep_{i} v0.1.0"));
        }
        let fail_raw = fail_lines.join("\n");
        let fail_out = compact_acceptance_output("cargo check", &fail_raw, false, 1024);
        assert!(fail_out.len() <= 1024);
        assert!(!fail_out.contains('\x1b'));
        assert!(!fail_out.contains("#< CLIXML"));
        assert!(!fail_out.contains("<Objs"));
        assert!(fail_out.contains("error[E0425]"), "{fail_out}");
        assert!(fail_out.contains("src/lib.rs:42:5"), "{fail_out}");
    }
}
