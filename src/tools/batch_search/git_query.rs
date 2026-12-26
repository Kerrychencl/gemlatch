use std::fs;
use std::path::{Component, Path, PathBuf};

use regex::{Regex, RegexBuilder};
use tokio_util::sync::CancellationToken;

use super::SearchCtx;
use crate::process::{CaptureMode, run_with_capture};
use crate::redact::{Redactor, TextKind};
use crate::tools::ToolResult;
use crate::tools::args::BatchSearchQuery;
use crate::tools::helpers::problem;

const GIT_TIMEOUT_MS: u64 = 10_000;
const GIT_CAPTURE_BYTES: usize = 512 * 1024;

// ---------------------------------------------------------------------------
// Mode 7: strictly read-only git inspection
// ---------------------------------------------------------------------------

const READONLY_GIT_SUBCOMMANDS: &[&str] = &[
    "log",
    "status",
    "diff",
    "show",
    "blame",
    "grep",
    "branch",
    "rev-parse",
    "ls-files",
    "shortlog",
    "describe",
    "tag",
];

const FORBIDDEN_GIT_FLAGS: &[&str] = &[
    "-c",
    "-C",
    "-o",
    "-O",
    "--config",
    "--config-env",
    "--exec-path",
    "--html-path",
    "--man-path",
    "--info-path",
    "--git-dir",
    "--work-tree",
    "--namespace",
    "--super-prefix",
    "--bare",
    "--paginate",
    "--exec",
    "--upload-pack",
    "--receive-pack",
    "--ext-diff",
    "--ext",
    "--textconv",
    "--output",
    "--open-files-in-pager",
    "--no-index",
    "--pathspec-from-file",
    "--exclude-from",
    "--exclude-per-directory",
    "--contents",
];

const ALLOWED_BRANCH_BOOL_FLAGS: &[&str] = &[
    "--all",
    "--remotes",
    "--verbose",
    "--list",
    "--show-current",
    "--no-abbrev",
    "--no-color",
    "--ignore-case",
    "--omit-empty",
    "--no-column",
    "--quiet",
];

const ALLOWED_BRANCH_EQ_FLAGS: &[&str] = &["--abbrev", "--color", "--column"];
const ALLOWED_BRANCH_COMMIT_OPT_FLAGS: &[&str] = &["--merged", "--no-merged"];
const ALLOWED_BRANCH_COMMIT_VAL_FLAGS: &[&str] = &["--contains", "--no-contains", "--points-at"];
const ALLOWED_BRANCH_VAL_FLAGS: &[&str] = &[
    "--contains",
    "--no-contains",
    "--points-at",
    "--sort",
    "--format",
];

const ALLOWED_TAG_BOOL_FLAGS: &[&str] = &[
    "--list",
    "--no-color",
    "--ignore-case",
    "--omit-empty",
    "--no-column",
];
const ALLOWED_TAG_EQ_FLAGS: &[&str] = &["--color", "--column"];
const ALLOWED_TAG_COMMIT_OPT_FLAGS: &[&str] = &["--merged", "--no-merged"];
const ALLOWED_TAG_COMMIT_VAL_FLAGS: &[&str] = &["--contains", "--no-contains", "--points-at"];
const ALLOWED_TAG_VAL_FLAGS: &[&str] = &[
    "--contains",
    "--no-contains",
    "--points-at",
    "--sort",
    "--format",
];

const SHORTLOG_VALUE_FLAGS: &[&str] = &[
    "--group",
    "--format",
    "--since",
    "--after",
    "--until",
    "--before",
    "--author",
    "--committer",
    "--grep",
    "--max-count",
    "--skip",
];

const SHORTLOG_REV_SELECTORS: &[&str] = &[
    "--all",
    "--branches",
    "--tags",
    "--remotes",
    "--glob",
    "--stdin",
];

fn tokenize_git_args(input: &str) -> ToolResult<Vec<String>> {
    if input.chars().any(char::is_control) {
        return Err(problem("git query must not contain control characters"));
    }
    for bad in [';', '|', '&', '`', '$', '>', '<'] {
        if input.contains(bad) {
            return Err(problem(format!(
                "shell metacharacter '{bad}' is not allowed in read-only git query"
            )));
        }
    }

    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut escape = false;

    for ch in input.chars() {
        if escape {
            current.push(ch);
            escape = false;
            continue;
        }
        if ch == '\\' && quote != Some('\'') {
            escape = true;
            continue;
        }
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            } else {
                current.push(ch);
            }
            continue;
        }
        if ch == '\'' || ch == '"' {
            quote = Some(ch);
            continue;
        }
        if ch.is_whitespace() {
            if !current.is_empty() {
                tokens.push(std::mem::take(&mut current));
            }
            continue;
        }
        current.push(ch);
    }

    if escape || quote.is_some() {
        return Err(problem("unterminated quote or escape in git query"));
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    Ok(tokens)
}

fn has_parent_traversal(token: &str) -> bool {
    token == ".."
        || token.starts_with("../")
        || token.starts_with("..\\")
        || token.ends_with("/..")
        || token.ends_with("\\..")
        || token.contains("/../")
        || token.contains("\\..\\")
        || token.contains("/..\\")
        || token.contains("\\../")
        || Path::new(token)
            .components()
            .any(|part| matches!(part, Component::ParentDir))
}

fn looks_absolute_path(token: &str) -> bool {
    let bytes = token.as_bytes();
    let windows_drive = bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':';
    token.starts_with('/')
        || token.starts_with('\\')
        || windows_drive
        || Path::new(token).is_absolute()
}

fn validate_git_path_token(
    ctx: &SearchCtx,
    cwd: &Path,
    token: &str,
    after_dd: bool,
) -> ToolResult<()> {
    // Inspect the whole token and any `rev:path` / `:stage:path` suffix (`HEAD:.env`, `:0:.env`).
    let mut candidates = vec![token];
    if let Some((left, right)) = token.split_once(':')
        && !right.is_empty()
        && !left.starts_with('(')
    {
        candidates.push(right);
    }
    if let Some((_, tail)) = token.rsplit_once(':')
        && !tail.is_empty()
        && !candidates.contains(&tail)
    {
        candidates.push(tail);
    }

    for candidate in candidates {
        if has_parent_traversal(candidate) {
            return Err(problem(format!(
                "path traversal '{token}' is not allowed in read-only git query"
            )));
        }
        if candidate.starts_with(":(") && candidate.contains("..") {
            return Err(problem(format!(
                "path traversal '{token}' is not allowed in read-only git query"
            )));
        }
        if looks_absolute_path(candidate) && !ctx.sandbox.is_unrestricted() {
            return Err(problem(format!(
                "absolute path '{token}' is not allowed in sandboxed git query"
            )));
        }
        let path = Path::new(candidate);
        if ctx.redactor.is_sensitive_file(path) {
            return Err(problem(format!(
                "refusing sensitive path '{token}' in read-only git query"
            )));
        }
        for comp in path.components() {
            if let Component::Normal(part) = comp {
                let name = part.to_string_lossy();
                if name.eq_ignore_ascii_case(".git") || name.eq_ignore_ascii_case(".mcp-trash") {
                    return Err(problem(format!(
                        "reserved path '{token}' is not allowed in read-only git query"
                    )));
                }
            }
        }
    }

    let candidate_path = if Path::new(token).is_absolute() {
        PathBuf::from(token)
    } else {
        cwd.join(token)
    };
    if after_dd || fs::symlink_metadata(&candidate_path).is_ok() {
        if let Ok(resolved) = ctx.sandbox.resolve_for_write(&candidate_path) {
            if ctx.redactor.is_sensitive_read(Path::new(token), &resolved) {
                return Err(problem(format!(
                    "refusing sensitive path '{token}' in read-only git query"
                )));
            }
            if !ctx.sandbox.is_unrestricted() && !resolved.starts_with(ctx.sandbox.root()) {
                return Err(problem(format!(
                    "git pathspec '{token}' escapes workspace sandbox"
                )));
            }
        } else if !ctx.sandbox.is_unrestricted() {
            return Err(problem(format!(
                "git pathspec '{token}' escapes workspace sandbox"
            )));
        }
    }
    Ok(())
}

fn validate_readonly_git_args(
    ctx: &SearchCtx,
    cwd: &Path,
    raw: &str,
) -> ToolResult<(String, Vec<String>)> {
    let raw_tokens = tokenize_git_args(raw.trim())?;
    let tokens = match raw_tokens.first().map(String::as_str) {
        Some("git") => &raw_tokens[1..],
        _ => &raw_tokens[..],
    };
    let Some(subcmd) = tokens.first() else {
        return Err(problem(
            "empty git query; example: 'status --short' or 'log -n 5 --oneline'",
        ));
    };
    if subcmd.starts_with('-') {
        return Err(problem(format!(
            "git query must start with a read-only subcommand (got '{subcmd}')"
        )));
    }
    if !READONLY_GIT_SUBCOMMANDS.contains(&subcmd.as_str()) {
        return Err(problem(format!(
            "git subcommand '{subcmd}' is not allowed in read-only batch_search"
        )));
    }

    let rest = &tokens[1..];
    let mut after_dd = false;

    for arg in rest {
        if arg == "--" {
            after_dd = true;
            continue;
        }
        if after_dd {
            validate_git_path_token(ctx, cwd, arg, true)?;
            continue;
        }
        let flag_name = arg.split_once('=').map_or(arg.as_str(), |(name, _)| name);
        if FORBIDDEN_GIT_FLAGS.contains(&flag_name)
            || flag_name.starts_with("--ext-")
            || flag_name.starts_with("--textc")
            || flag_name.starts_with("--output")
            || (arg.starts_with("-c") && arg.len() > 2)
            || (arg.starts_with("-C") && arg.len() > 2)
            || (arg.starts_with("-o") && arg.len() > 2)
            || (arg.starts_with("-O") && arg.len() > 2)
        {
            return Err(problem(format!(
                "flag '{arg}' is not allowed in read-only git query"
            )));
        }
        if !arg.starts_with('-') {
            validate_git_path_token(ctx, cwd, arg, false)?;
        }
    }

    match subcmd.as_str() {
        "status" => validate_git_status_args(rest)?,
        "branch" => validate_git_branch_args(rest)?,
        "tag" => validate_git_tag_args(rest)?,
        "grep" => validate_git_grep_args(rest)?,
        "rev-parse" => validate_git_rev_parse_args(rest)?,
        _ => {}
    }

    Ok((subcmd.clone(), rest.to_vec()))
}

fn validate_git_status_args(rest: &[String]) -> ToolResult<()> {
    for arg in rest {
        if arg == "--" {
            break;
        }
        if arg.starts_with("--") {
            let name = arg.split_once('=').map_or(arg.as_str(), |(n, _)| n);
            if name.starts_with("--v") {
                return Err(problem(format!(
                    "flag '{arg}' is not allowed in read-only git status"
                )));
            }
        } else if let Some(short) = arg.strip_prefix('-') {
            for ch in short.chars() {
                if ch == 'u' || ch == 'M' {
                    break;
                }
                if ch == 'v' {
                    return Err(problem(format!(
                        "flag '{arg}' is not allowed in read-only git status"
                    )));
                }
            }
        }
    }
    Ok(())
}

fn validate_git_branch_args(rest: &[String]) -> ToolResult<()> {
    let mut has_list = false;
    let mut expect_val = false;
    let mut expect_commit = false;
    for arg in rest {
        if expect_val {
            expect_val = false;
            continue;
        }
        if expect_commit {
            expect_commit = false;
            if arg.starts_with('-') {
                return Err(problem(format!(
                    "expected commit ref after branch filter flag (got '{arg}')"
                )));
            }
            continue;
        }
        if arg == "--" {
            if !has_list {
                return Err(problem(
                    "positional git branch arguments require --list in read-only mode",
                ));
            }
            break;
        }
        if arg.starts_with("--") {
            if let Some((name, _)) = arg.split_once('=') {
                if !ALLOWED_BRANCH_VAL_FLAGS.contains(&name)
                    && !ALLOWED_BRANCH_EQ_FLAGS.contains(&name)
                    && !ALLOWED_BRANCH_COMMIT_OPT_FLAGS.contains(&name)
                {
                    return Err(problem(format!(
                        "flag '{arg}' is not allowed in read-only git branch"
                    )));
                }
                if ALLOWED_BRANCH_COMMIT_OPT_FLAGS.contains(&name)
                    || ALLOWED_BRANCH_COMMIT_VAL_FLAGS.contains(&name)
                {
                    has_list = true;
                }
            } else if ALLOWED_BRANCH_COMMIT_VAL_FLAGS.contains(&arg.as_str())
                || ALLOWED_BRANCH_COMMIT_OPT_FLAGS.contains(&arg.as_str())
            {
                expect_commit = true;
                has_list = true;
            } else if ALLOWED_BRANCH_VAL_FLAGS.contains(&arg.as_str()) {
                expect_val = true;
            } else if ALLOWED_BRANCH_BOOL_FLAGS.contains(&arg.as_str())
                || ALLOWED_BRANCH_EQ_FLAGS.contains(&arg.as_str())
            {
                if arg == "--list" {
                    has_list = true;
                }
            } else {
                return Err(problem(format!(
                    "flag '{arg}' is not allowed in read-only git branch"
                )));
            }
        } else if let Some(short) = arg.strip_prefix('-') {
            if short.is_empty() {
                return Err(problem("invalid flag '-' in git branch"));
            }
            for ch in short.chars() {
                if !matches!(ch, 'a' | 'r' | 'v' | 'l' | 'q' | 'i') {
                    return Err(problem(format!(
                        "flag '{arg}' is not allowed in read-only git branch"
                    )));
                }
                if ch == 'l' {
                    has_list = true;
                }
            }
        } else if !has_list {
            return Err(problem(format!(
                "positional git branch argument '{arg}' requires --list in read-only mode"
            )));
        }
    }
    Ok(())
}

fn validate_git_tag_args(rest: &[String]) -> ToolResult<()> {
    let mut allows_pos = false;
    let mut expect_val = false;
    let mut expect_commit = false;
    for arg in rest {
        if expect_val {
            expect_val = false;
            continue;
        }
        if expect_commit {
            expect_commit = false;
            if arg.starts_with('-') {
                return Err(problem(format!(
                    "expected commit ref after tag filter flag (got '{arg}')"
                )));
            }
            continue;
        }
        if arg == "--" {
            if !allows_pos {
                return Err(problem(
                    "positional git tag arguments require --list in read-only mode",
                ));
            }
            break;
        }
        if arg.starts_with("--") {
            if let Some((name, _)) = arg.split_once('=') {
                if !ALLOWED_TAG_VAL_FLAGS.contains(&name)
                    && !ALLOWED_TAG_EQ_FLAGS.contains(&name)
                    && !ALLOWED_TAG_COMMIT_OPT_FLAGS.contains(&name)
                {
                    return Err(problem(format!(
                        "flag '{arg}' is not allowed in read-only git tag"
                    )));
                }
                if ALLOWED_TAG_COMMIT_OPT_FLAGS.contains(&name)
                    || ALLOWED_TAG_COMMIT_VAL_FLAGS.contains(&name)
                {
                    allows_pos = true;
                }
            } else if ALLOWED_TAG_COMMIT_VAL_FLAGS.contains(&arg.as_str())
                || ALLOWED_TAG_COMMIT_OPT_FLAGS.contains(&arg.as_str())
            {
                expect_commit = true;
                allows_pos = true;
            } else if ALLOWED_TAG_VAL_FLAGS.contains(&arg.as_str()) {
                expect_val = true;
            } else if ALLOWED_TAG_BOOL_FLAGS.contains(&arg.as_str())
                || ALLOWED_TAG_EQ_FLAGS.contains(&arg.as_str())
            {
                if arg == "--list" {
                    allows_pos = true;
                }
            } else {
                return Err(problem(format!(
                    "flag '{arg}' is not allowed in read-only git tag"
                )));
            }
        } else if let Some(short) = arg.strip_prefix('-') {
            if let Some(rest_digits) = short.strip_prefix('n')
                && rest_digits.bytes().all(|b| b.is_ascii_digit())
            {
                allows_pos = true;
            } else {
                if short.is_empty() {
                    return Err(problem("invalid flag '-' in git tag"));
                }
                for ch in short.chars() {
                    if !matches!(ch, 'l' | 'i') {
                        return Err(problem(format!(
                            "flag '{arg}' is not allowed in read-only git tag"
                        )));
                    }
                    if ch == 'l' {
                        allows_pos = true;
                    }
                }
            }
        } else if !allows_pos {
            return Err(problem(format!(
                "positional git tag argument '{arg}' requires --list in read-only mode"
            )));
        }
    }
    Ok(())
}

fn validate_git_grep_args(rest: &[String]) -> ToolResult<()> {
    for arg in rest {
        if arg == "--" {
            break;
        }
        let name = arg.split_once('=').map_or(arg.as_str(), |(n, _)| n);
        if matches!(
            name,
            "-f" | "--file" | "--untracked" | "--no-exclude-standard" | "--recurse-submodules"
        ) || (arg.starts_with("-f") && arg.len() > 2)
        {
            return Err(problem(format!(
                "flag '{arg}' is not allowed in read-only git grep"
            )));
        }
    }
    Ok(())
}

fn validate_git_rev_parse_args(rest: &[String]) -> ToolResult<()> {
    for arg in rest {
        if arg == "--" {
            break;
        }
        let name = arg.split_once('=').map_or(arg.as_str(), |(n, _)| n);
        if matches!(
            name,
            "--git-common-dir" | "--absolute-git-dir" | "--git-path" | "--shared-index-path"
        ) {
            return Err(problem(format!(
                "flag '{arg}' is not allowed in read-only git rev-parse"
            )));
        }
    }
    Ok(())
}

fn harden_git_args(subcmd: &str, rest: &[String]) -> Vec<String> {
    let mut out = vec![subcmd.to_owned()];
    match subcmd {
        "diff" | "log" | "show" => {
            out.push("--no-ext-diff".to_owned());
            out.push("--no-textconv".to_owned());
            out.push("--no-color".to_owned());
            out.extend(rest.iter().cloned());
        }
        "blame" => {
            out.push("--no-textconv".to_owned());
            out.extend(rest.iter().cloned());
        }
        "grep" => {
            out.push("--no-color".to_owned());
            out.extend(rest.iter().cloned());
        }
        "shortlog" => {
            out.push("--no-ext-diff".to_owned());
            out.push("--no-textconv".to_owned());
            let mut has_rev = false;
            let mut expect_val = false;
            let mut dd_idx = None;
            for (idx, arg) in rest.iter().enumerate() {
                if expect_val {
                    expect_val = false;
                    continue;
                }
                if arg == "--" {
                    dd_idx = Some(idx);
                    break;
                }
                if arg.starts_with('-') {
                    let name = arg.split_once('=').map_or(arg.as_str(), |(n, _)| n);
                    if SHORTLOG_REV_SELECTORS.contains(&name) {
                        has_rev = true;
                    } else if !arg.contains('=') && SHORTLOG_VALUE_FLAGS.contains(&name) {
                        expect_val = true;
                    }
                    continue;
                }
                has_rev = true;
            }
            if has_rev {
                out.extend(rest.iter().cloned());
            } else if let Some(idx) = dd_idx {
                out.extend(rest[..idx].iter().cloned());
                out.push("HEAD".to_owned());
                out.extend(rest[idx..].iter().cloned());
            } else {
                out.extend(rest.iter().cloned());
                out.push("HEAD".to_owned());
            }
        }
        _ => {
            out.extend(rest.iter().cloned());
        }
    }
    out
}

fn hide_sensitive_git_diffs(raw: &str, root: &Path, redactor: &Redactor) -> String {
    if !redactor.blocks_sensitive_files() || !raw.contains("diff --git ") {
        return raw.to_owned();
    }
    let mut out = String::with_capacity(raw.len());
    let mut offset = 0usize;
    let indices = raw.match_indices("\ndiff --git ").map(|(at, _)| at + 1);
    let ends = indices.chain(std::iter::once(raw.len()));
    for end in ends {
        let chunk = &raw[offset..end];
        offset = end;
        let mut sensitive = false;
        for line in chunk.lines() {
            for prefix in ["--- a/", "--- \"a/", "+++ b/", "+++ \"b/"] {
                if let Some(file) = line.strip_prefix(prefix) {
                    let clean = file.trim_end_matches('"');
                    if clean != "/dev/null" && redactor.is_sensitive_file(&root.join(clean)) {
                        sensitive = true;
                    }
                }
            }
        }
        if sensitive {
            out.push_str("[sensitive file diff omitted]\n");
        } else {
            out.push_str(chunk);
        }
    }
    out
}

fn extract_grep_patterns(rest: &[String]) -> (Vec<String>, bool) {
    let mut patterns = Vec::new();
    let mut ignore_case = false;
    let mut expect_pattern = false;
    let mut expect_value = false;
    for arg in rest {
        if arg == "--" {
            break;
        }
        if expect_pattern {
            patterns.push(arg.clone());
            expect_pattern = false;
            continue;
        }
        if expect_value {
            expect_value = false;
            continue;
        }
        if arg == "-i" || arg == "--ignore-case" {
            ignore_case = true;
            continue;
        }
        if arg == "-e" {
            expect_pattern = true;
            continue;
        }
        if let Some(pat) = arg.strip_prefix("-e") {
            patterns.push(pat.to_owned());
            continue;
        }
        if matches!(
            arg.as_str(),
            "-A" | "-B" | "-C" | "-m" | "--max-count" | "--threads"
        ) {
            expect_value = true;
            continue;
        }
        if arg.starts_with('-') {
            if !arg.starts_with("--") && arg.contains('i') {
                ignore_case = true;
            }
            continue;
        }
        if patterns.is_empty() {
            patterns.push(arg.clone());
        }
    }
    (patterns, ignore_case)
}

fn filter_redacted_grep_output(
    raw: &str,
    rest: &[String],
    cwd: &Path,
    redactor: &Redactor,
) -> (String, usize) {
    let (patterns, ignore_case) = extract_grep_patterns(rest);
    let compiled: Vec<Option<Regex>> = patterns
        .iter()
        .map(|pat| {
            RegexBuilder::new(pat)
                .case_insensitive(ignore_case)
                .build()
                .ok()
        })
        .collect();
    let mut kept = Vec::new();
    let mut redacted_hits = 0usize;

    for line in raw.lines() {
        let (file_part, content_part) = match line.split_once(':') {
            Some((file, rest_line)) => (file, Some(rest_line)),
            None => (line, None),
        };
        if redactor.is_sensitive_file(&cwd.join(file_part)) {
            continue;
        }
        let Some(content) = content_part else {
            let (safe, hits) = redactor.redact_counted(TextKind::Output, line);
            redacted_hits += hits;
            kept.push(safe);
            continue;
        };
        let (safe_content, hits) = redactor.redact_counted(TextKind::Output, content);
        redacted_hits += hits;
        // Enforce redact-before-match: if redaction changed the line and the grep
        // pattern no longer matches the redacted content, suppress the hit.
        if hits > 0 && !patterns.is_empty() {
            let still_matches = patterns.iter().zip(&compiled).any(|(pat, re)| {
                if let Some(regex) = re {
                    regex.is_match(&safe_content)
                } else if ignore_case {
                    safe_content
                        .to_ascii_lowercase()
                        .contains(&pat.to_ascii_lowercase())
                } else {
                    safe_content.contains(pat.as_str())
                }
            });
            if !still_matches {
                continue;
            }
        }
        let (safe_file, file_hits) = redactor.redact_counted(TextKind::Source, file_part);
        redacted_hits += file_hits;
        kept.push(format!("{safe_file}:{safe_content}"));
    }

    if kept.is_empty() {
        ("(no matches)".to_owned(), redacted_hits)
    } else {
        (kept.join("\n"), redacted_hits)
    }
}

pub(super) async fn run_git_query(
    ctx: &SearchCtx,
    query: &BatchSearchQuery,
    cancel: CancellationToken,
) -> ToolResult<(String, usize)> {
    let resolved = ctx.resolve_read_path(query.path.as_deref().unwrap_or("."))?;
    if resolved.in_extra_read_root {
        return Err(problem(
            "git queries are restricted to the workspace repository, not extra_read_roots",
        ));
    }
    let cwd = if resolved.path.is_dir() {
        resolved.path.clone()
    } else {
        resolved
            .path
            .parent()
            .unwrap_or(ctx.sandbox.root())
            .to_path_buf()
    };

    let (subcmd, rest) = validate_readonly_git_args(ctx, &cwd, &query.pattern)?;
    let exec_args = harden_git_args(&subcmd, &rest);

    let mut command = crate::git_diff::git(&cwd);
    command
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            "diff.external=",
            "-c",
            "gpg.program=false",
        ])
        .args(&exec_args);

    let result = run_with_capture(
        command,
        GIT_TIMEOUT_MS,
        GIT_CAPTURE_BYTES,
        CaptureMode::Prefix,
        cancel,
    )
    .await?;

    if result.cancelled {
        return Err(problem("execution was cancelled"));
    }
    if result.timed_out {
        return Err(problem("git query timed out"));
    }
    if subcmd == "grep" && result.exit_code == Some(1) {
        return Ok(("(no matches)".to_owned(), 0));
    }
    if result.exit_code != Some(0) {
        let msg = if result.stderr.trim().is_empty() {
            result.stdout.trim()
        } else {
            result.stderr.trim()
        };
        let safe_msg = ctx.redactor.redact(TextKind::Output, msg);
        return Err(problem(if safe_msg.is_empty() {
            format!("git exited with code {:?}", result.exit_code)
        } else {
            safe_msg
        }));
    }

    let raw = if result.stdout_truncated {
        result
            .stdout
            .rsplit_once('\n')
            .map_or(result.stdout.as_str(), |(head, _)| head)
    } else {
        result.stdout.as_str()
    };
    let trimmed = raw.trim_end();
    if trimmed.is_empty() {
        return Ok(("(empty output)".to_owned(), 0));
    }

    let (mut body, redacted) = if subcmd == "grep" {
        filter_redacted_grep_output(trimmed, &rest, &cwd, &ctx.redactor)
    } else if matches!(subcmd.as_str(), "diff" | "show" | "log") {
        let visible = hide_sensitive_git_diffs(trimmed, &cwd, &ctx.redactor);
        let (diff_safe, diff_hits) = ctx.redactor.redact_diff(&visible);
        let (out_safe, out_hits) = ctx.redactor.redact_counted(TextKind::Output, &diff_safe);
        (out_safe, diff_hits + out_hits)
    } else {
        ctx.redactor.redact_counted(TextKind::Output, trimmed)
    };

    if result.stdout_truncated {
        body.push_str("\n... [git output truncated at capture limit]");
    }
    Ok((body, redacted))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::sandbox::SandboxPath;

    #[test]
    fn git_validator_rejects_mutating_flags_metachars_and_traversal() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("root");
        fs::create_dir(&root).unwrap();
        let ctx = SearchCtx {
            sandbox: SandboxPath::new(&root).unwrap(),
            redactor: Arc::new(Redactor::default()),
        };

        for allowed in [
            "status --short",
            "log -n 5 --oneline",
            "diff --stat",
            "show HEAD --stat",
            "branch --list",
            "branch --show-current",
            "rev-parse HEAD",
            "grep needle",
            "tag --list",
        ] {
            assert!(
                validate_readonly_git_args(&ctx, &root, allowed).is_ok(),
                "expected allowed: {allowed}"
            );
        }

        for rejected in [
            "push origin main",
            "commit -m oops",
            "reset --hard HEAD",
            "branch new-branch",
            "branch -D main",
            "tag v1.0",
            "log -c core.pager=evil",
            "log --git-dir=/tmp/x",
            "diff --work-tree=/tmp/x",
            "diff --ext-diff",
            "diff --textconv",
            "diff --output=/tmp/out",
            "diff --no-index /etc/passwd /dev/null",
            "log --exec=id",
            "status -v",
            "status --verbose",
            "log; rm -rf /",
            "log && whoami",
            "log | cat",
            "show HEAD:.env",
            "show :0:.env",
            "diff -- ../outside.txt",
            "blame ../outside.txt",
            "grep -f /etc/passwd foo",
            "-c core.pager=evil log",
        ] {
            assert!(
                validate_readonly_git_args(&ctx, &root, rejected).is_err(),
                "expected rejected: {rejected}"
            );
        }
    }
}
