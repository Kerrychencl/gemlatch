//! Multi-query parallel read-only search tool (`batch_search`).

mod budget_spill;
mod git_query;

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;

use globset::{Glob, GlobMatcher};
use ignore::WalkBuilder;
use regex::{Regex, RegexBuilder};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use self::budget_spill::{assemble_budgeted_output, default_spill_dir};
use self::git_query::run_git_query;
use super::args::{BatchOutputMode, BatchSearchArgs, BatchSearchKind, BatchSearchQuery};
use super::helpers::{clip_chars, problem, read_lossy, read_text, walk};
use super::{AgentTools, ToolResult, ToolText};
use crate::redact::{Redactor, TextKind, text_kind_for_path};
use crate::sandbox::{ReadablePath, SandboxPath};

const MAX_QUERIES: usize = 16;
const MAX_CONCURRENT_QUERIES: usize = 8;
const MAX_CONTEXT_LINES: usize = 10;
const DEFAULT_MAX_RESULTS_TEXT: usize = 50;
const DEFAULT_MAX_RESULTS_GLOB: usize = 100;
const DEFAULT_MAX_RESULTS_FUZZY: usize = 30;
const DEFAULT_MAX_RESULTS_SYMBOL: usize = 50;
const DEFAULT_MAX_RESULTS_RELATED: usize = 50;
const MAX_RESULTS_CAP: usize = 500;
const MAX_SCAN_FILES: usize = 10_000;
const MAX_SYMBOL_SCAN_FILES: usize = 400;
const MAX_SYMBOL_SCAN_BYTES: usize = 16 * 1024 * 1024;
const MAX_LINE_PREVIEW_CHARS: usize = 220;

impl AgentTools {
    pub async fn batch_search(&self, args: BatchSearchArgs, cancel: CancellationToken) -> String {
        self.bounded_text(self.batch_search_inner(args, cancel).await)
            .text
    }

    pub(super) async fn batch_search_inner(
        &self,
        args: BatchSearchArgs,
        cancel: CancellationToken,
    ) -> ToolResult<ToolText> {
        if cancel.is_cancelled() {
            return Err(problem("execution was cancelled"));
        }
        if args.queries.is_empty() {
            return Err(problem(
                "batch_search requires between 1 and 16 queries (got 0)",
            ));
        }
        if args.queries.len() > MAX_QUERIES {
            return Err(problem(format!(
                "batch_search accepts at most {MAX_QUERIES} queries (got {})",
                args.queries.len()
            )));
        }
        if args.max_bytes == Some(0) {
            return Err(problem("max_bytes must be greater than 0"));
        }
        let max_bytes = args
            .max_bytes
            .unwrap_or(self.response_bytes)
            .min(self.response_bytes);

        let ctx = SearchCtx {
            sandbox: self.sandbox.clone(),
            redactor: self.redactor.clone(),
        };
        let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_QUERIES));
        let mut join_set = JoinSet::new();

        for (index, query) in args.queries.into_iter().enumerate() {
            let ctx = ctx.clone();
            let semaphore = semaphore.clone();
            let task_cancel = cancel.clone();
            join_set.spawn(async move {
                let _permit = tokio::select! {
                    biased;
                    _ = task_cancel.cancelled() => {
                        return QueryOutcome::cancelled(index, &query);
                    }
                    permit = semaphore.acquire_owned() => match permit {
                        Ok(permit) => permit,
                        Err(_) => return QueryOutcome::cancelled(index, &query),
                    },
                };
                execute_query(ctx, index, query, task_cancel).await
            });
        }

        let mut outcomes = Vec::new();
        loop {
            let next = tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    join_set.abort_all();
                    return Err(problem("execution was cancelled"));
                }
                next = join_set.join_next() => next,
            };
            let Some(joined) = next else {
                break;
            };
            match joined {
                Ok(outcome) => outcomes.push(outcome),
                Err(error) => {
                    join_set.abort_all();
                    return Err(problem(format!("batch_search worker failed: {error}")));
                }
            }
        }

        if cancel.is_cancelled() {
            return Err(problem("execution was cancelled"));
        }

        outcomes.sort_by_key(|outcome| outcome.index);

        if outcomes.iter().all(|outcome| outcome.is_error) {
            let combined = if outcomes.len() == 1 {
                outcomes[0].body.clone()
            } else {
                outcomes
                    .iter()
                    .map(|outcome| format!("Query {}: {}", outcome.index + 1, outcome.body))
                    .collect::<Vec<_>>()
                    .join("; ")
            };
            let clean = self.redactor.redact(TextKind::Source, &combined);
            return Err(problem(clean));
        }

        let mut total_redacted = 0usize;
        let mut sections = Vec::with_capacity(outcomes.len());
        for outcome in outcomes {
            total_redacted += outcome.redacted;
            let raw_section = if outcome.is_error {
                format!("{}\n[ERROR] {}", outcome.header, outcome.body)
            } else {
                format!("{}\n{}", outcome.header, outcome.body)
            };
            let (safe_section, extra_hits) =
                self.redactor.redact_counted(TextKind::Source, &raw_section);
            total_redacted += extra_hits;
            sections.push(safe_section);
        }

        let spill_dir = default_spill_dir();
        let text = assemble_budgeted_output(
            &sections,
            max_bytes,
            args.spill,
            self.sandbox.is_unrestricted(),
            &spill_dir,
            &self.redactor,
        );
        let (final_text, final_hits) = self.redactor.redact_counted(TextKind::Source, &text);
        Ok(ToolText {
            text: final_text,
            redacted: total_redacted + final_hits,
        })
    }
}

#[derive(Clone)]
struct SearchCtx {
    sandbox: SandboxPath,
    redactor: Arc<Redactor>,
}

impl SearchCtx {
    fn resolve_read_path(&self, input: &str) -> ToolResult<ReadablePath> {
        let unrestricted = self.sandbox.is_unrestricted();
        let raw = Path::new(input);
        if !raw.is_absolute() {
            super::helpers::reject_reserved_with_mode(raw, unrestricted)?;
        }
        let resolved = self.sandbox.resolve_existing_readable(input)?;
        if resolved.in_extra_read_root {
            if let Some((_, rel)) = resolved.display_path.split_once('/') {
                super::helpers::reject_reserved_with_mode(Path::new(rel), unrestricted)?;
            }
        } else if let Ok(rel) = resolved.path.strip_prefix(self.sandbox.root()) {
            super::helpers::reject_reserved_with_mode(rel, unrestricted)?;
        } else {
            super::helpers::reject_external_reserved(&resolved.path)?;
        }
        if self.redactor.is_sensitive_read(raw, &resolved.path) {
            return Err(problem(format!(
                "refusing to read sensitive file: {}",
                resolved.display_path
            )));
        }
        Ok(resolved)
    }

    fn resolve_walk_entry(&self, path: &Path) -> Option<ReadablePath> {
        let resolved = self.sandbox.resolve_existing_readable(path).ok()?;
        if self.redactor.is_sensitive_file(&resolved.path) {
            return None;
        }
        Some(resolved)
    }

    fn owning_root<'a>(&'a self, resolved: &ReadablePath, fallback: &'a Path) -> &'a Path {
        self.sandbox
            .read_root_for(&resolved.path)
            .map_or(fallback, |read_root| read_root.root.as_path())
    }

    fn build_walker(&self, path: &Path, include_ignored: bool) -> WalkBuilder {
        let mut builder = walk(path, &self.sandbox);
        if include_ignored {
            builder.git_ignore(false).git_exclude(false).ignore(false);
        }
        builder
    }
}

struct QueryOutcome {
    index: usize,
    header: String,
    body: String,
    redacted: usize,
    is_error: bool,
}

impl QueryOutcome {
    fn cancelled(index: usize, query: &BatchSearchQuery) -> Self {
        Self {
            index,
            header: query_header(index, query),
            body: "execution was cancelled".to_owned(),
            redacted: 0,
            is_error: true,
        }
    }
}

fn kind_label(kind: BatchSearchKind) -> &'static str {
    match kind {
        BatchSearchKind::Text => "text",
        BatchSearchKind::Regex => "regex",
        BatchSearchKind::Glob => "glob",
        BatchSearchKind::Fuzzy => "fuzzy",
        BatchSearchKind::Symbol => "symbol",
        BatchSearchKind::Related => "related",
        BatchSearchKind::Git => "git",
    }
}

fn query_header(index: usize, query: &BatchSearchQuery) -> String {
    let label = kind_label(query.kind);
    let compact_pattern = clip_chars(&query.pattern.replace(['\r', '\n'], " "), 120);
    match query.path.as_deref() {
        Some(path) if !path.is_empty() => {
            format!(
                "## Query {} [{label}] {compact_pattern} (in {path})",
                index + 1
            )
        }
        _ => format!("## Query {} [{label}] {compact_pattern}", index + 1),
    }
}

async fn execute_query(
    ctx: SearchCtx,
    index: usize,
    query: BatchSearchQuery,
    cancel: CancellationToken,
) -> QueryOutcome {
    let header = query_header(index, &query);
    if cancel.is_cancelled() {
        return QueryOutcome {
            index,
            header,
            body: "execution was cancelled".to_owned(),
            redacted: 0,
            is_error: true,
        };
    }

    let result = match query.kind {
        BatchSearchKind::Git => run_git_query(&ctx, &query, cancel).await,
        _ => {
            let task_cancel = cancel.clone();
            match tokio::task::spawn_blocking(move || {
                run_filesystem_query(&ctx, &query, &task_cancel)
            })
            .await
            {
                Ok(res) => res,
                Err(error) => Err(problem(format!("search worker panicked: {error}"))),
            }
        }
    };

    match result {
        Ok((body, redacted)) => QueryOutcome {
            index,
            header,
            body,
            redacted,
            is_error: false,
        },
        Err(error) => QueryOutcome {
            index,
            header,
            body: error.to_string(),
            redacted: 0,
            is_error: true,
        },
    }
}

fn run_filesystem_query(
    ctx: &SearchCtx,
    query: &BatchSearchQuery,
    cancel: &CancellationToken,
) -> ToolResult<(String, usize)> {
    match query.kind {
        BatchSearchKind::Text | BatchSearchKind::Regex => run_text_or_regex(ctx, query, cancel),
        BatchSearchKind::Glob => run_glob(ctx, query, cancel),
        BatchSearchKind::Fuzzy => run_fuzzy(ctx, query, cancel),
        BatchSearchKind::Symbol => run_symbol(ctx, query, cancel),
        BatchSearchKind::Related => run_related(ctx, query, cancel),
        BatchSearchKind::Git => Err(problem("git queries must run asynchronously")),
    }
}

// ---------------------------------------------------------------------------
// Noise filtering & glob matching
// ---------------------------------------------------------------------------

const LOCKFILE_NAMES: &[&str] = &[
    "cargo.lock",
    "package-lock.json",
    "npm-shrinkwrap.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "bun.lockb",
    "bun.lock",
    "poetry.lock",
    "pipfile.lock",
    "uv.lock",
    "pdm.lock",
    "composer.lock",
    "gemfile.lock",
    "go.sum",
    "flake.lock",
    "mix.lock",
    "pubspec.lock",
    "podfile.lock",
    "packages.lock.json",
    "gradle.lockfile",
    "deno.lock",
];

fn is_lockfile_name(lower_name: &str) -> bool {
    LOCKFILE_NAMES.contains(&lower_name)
}

fn is_minified_or_map_name(lower_name: &str) -> bool {
    lower_name.contains(".min.") || lower_name.ends_with(".map")
}

fn pattern_targets_lockfile(pattern: &str) -> bool {
    let lower = pattern.to_ascii_lowercase();
    lower.contains(".lock")
        || lower.contains("lock.json")
        || lower.contains("lock.yaml")
        || lower.contains("lock.yml")
        || lower.contains("lockb")
        || lower.contains("lockfile")
        || lower.contains("go.sum")
        || lower.contains("shrinkwrap")
}

fn pattern_targets_minified_or_map(pattern: &str) -> bool {
    let lower = pattern.to_ascii_lowercase();
    lower.contains(".min.")
        || lower.contains("min.js")
        || lower.contains("min.css")
        || lower.contains(".map")
}

#[derive(Clone, Copy)]
struct NoisePolicy {
    skip_lockfiles: bool,
    skip_minified: bool,
}

impl NoisePolicy {
    fn for_query(query: &BatchSearchQuery, is_file_target: bool) -> Self {
        if query.include_lockfiles || is_file_target {
            return Self {
                skip_lockfiles: false,
                skip_minified: false,
            };
        }
        let glob_lock = query.glob.as_deref().is_some_and(pattern_targets_lockfile);
        let glob_min = query
            .glob
            .as_deref()
            .is_some_and(pattern_targets_minified_or_map);
        let pat_targets_path = matches!(query.kind, BatchSearchKind::Glob | BatchSearchKind::Fuzzy);
        let pat_lock = pat_targets_path && pattern_targets_lockfile(&query.pattern);
        let pat_min = pat_targets_path && pattern_targets_minified_or_map(&query.pattern);
        Self {
            skip_lockfiles: !(glob_lock || pat_lock),
            skip_minified: !(glob_min || pat_min),
        }
    }

    fn should_skip(self, path: &Path) -> bool {
        if !self.skip_lockfiles && !self.skip_minified {
            return false;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            return false;
        };
        let lower = name.to_ascii_lowercase();
        (self.skip_lockfiles && is_lockfile_name(&lower))
            || (self.skip_minified && is_minified_or_map_name(&lower))
    }
}

struct GlobFilter {
    matcher: GlobMatcher,
    match_basename: bool,
    negated: bool,
}

impl GlobFilter {
    fn new(raw: &str) -> ToolResult<Self> {
        let trimmed = raw.trim();
        let (negated, body) = match trimmed.strip_prefix('!') {
            Some(rest) => (true, rest.trim()),
            None => (false, trimmed),
        };
        if body.is_empty() {
            return Err(problem("glob filter must not be empty"));
        }
        let normalized = body.replace('\\', "/");
        let match_basename = !normalized.contains('/');
        let matcher = Glob::new(&normalized)
            .map_err(|error| problem(format!("invalid glob '{raw}': {error}")))?
            .compile_matcher();
        Ok(Self {
            matcher,
            match_basename,
            negated,
        })
    }

    fn matches(&self, display_path: &str) -> bool {
        let mut matched = self.matcher.is_match(display_path);
        if !matched
            && display_path.starts_with('@')
            && let Some((_, rest)) = display_path.split_once('/')
        {
            matched = self.matcher.is_match(rest);
        }
        if !matched && self.match_basename {
            let base = display_path.rsplit('/').next().unwrap_or(display_path);
            matched = self.matcher.is_match(base);
        }
        if self.negated { !matched } else { matched }
    }
}

fn optional_glob_filter(glob: Option<&str>) -> ToolResult<Option<GlobFilter>> {
    match glob {
        Some(raw) => Ok(Some(GlobFilter::new(raw)?)),
        None => Ok(None),
    }
}

fn normalize_crlf(text: &str) -> Cow<'_, str> {
    if !text.contains('\r') {
        return Cow::Borrowed(text);
    }
    let replaced = text.replace("\r\n", "\n");
    if replaced.contains('\r') {
        Cow::Owned(replaced.replace('\r', "\n"))
    } else {
        Cow::Owned(replaced)
    }
}

fn preview_line(raw: &str, match_span: Option<(usize, usize)>) -> String {
    let char_count = raw.chars().count();
    if char_count <= MAX_LINE_PREVIEW_CHARS {
        return raw.to_owned();
    }
    if let Some((start, end)) = match_span
        && start <= raw.len()
        && end <= raw.len()
        && raw.is_char_boundary(start)
        && raw.is_char_boundary(end)
    {
        let start_col = raw[..start].chars().count();
        let end_col = raw[..end].chars().count();
        if end_col > MAX_LINE_PREVIEW_CHARS {
            let win_start_byte = raw[..start]
                .char_indices()
                .rev()
                .nth(40)
                .map_or(0, |(idx, _)| idx);
            let col = start_col + 1;
            return format!(
                "... [col {col}] {}",
                clip_chars(&raw[win_start_byte..], MAX_LINE_PREVIEW_CHARS)
            );
        }
    }
    clip_chars(raw, MAX_LINE_PREVIEW_CHARS)
}

fn is_under_dist(path: &Path, owning_root: &Path) -> bool {
    path.strip_prefix(owning_root)
        .unwrap_or(path)
        .components()
        .any(|part| {
            part.as_os_str()
                .to_string_lossy()
                .eq_ignore_ascii_case("dist")
        })
}

fn clamp_max_results(requested: Option<usize>, default: usize) -> usize {
    requested.unwrap_or(default).clamp(1, MAX_RESULTS_CAP)
}

fn unqualified_symbol_name(name: &str) -> &str {
    let after_colon = name.rsplit("::").next().unwrap_or(name);
    after_colon.rsplit('.').next().unwrap_or(after_colon)
}

fn extract_file_symbols(path: &Path, safe_source: &str) -> Vec<crate::symbols::Symbol> {
    if let Some(symbols) = crate::symbols::extract(path, safe_source)
        && !symbols.is_empty()
    {
        return symbols;
    }
    let entries = crate::outliners::extract_entries(path, safe_source);
    entries
        .into_iter()
        .map(|entry| {
            let display = entry.display_label();
            let h = crate::symbols::hash(&display);
            crate::symbols::Symbol {
                name: entry.name,
                public: entry.depth == 0,
                display,
                lines: (entry.start_line, entry.end_line),
                overload: None,
                signature_hash: h,
                full_hash: h,
            }
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Mode 1 & 2: text / regex
// ---------------------------------------------------------------------------

type MatchSpan = (usize, usize);
type MatchedLine = (usize, Option<MatchSpan>);

struct LineHit {
    line_num: usize,
    text: String,
    is_match: bool,
    match_span: Option<MatchSpan>,
}

fn build_search_regex(query: &BatchSearchQuery) -> ToolResult<Regex> {
    if query.pattern.is_empty() {
        return Err(problem("search pattern must not be empty"));
    }
    let pattern = match query.kind {
        BatchSearchKind::Text => Cow::Owned(regex::escape(&query.pattern)),
        BatchSearchKind::Regex => Cow::Borrowed(query.pattern.as_str()),
        _ => return Err(problem("unexpected query kind for regex builder")),
    };
    RegexBuilder::new(pattern.as_ref())
        .case_insensitive(!query.case_sensitive)
        .multi_line(true)
        .size_limit(10 * 1024 * 1024)
        .build()
        .map_err(|error| problem(format!("invalid pattern '{}': {error}", query.pattern)))
}

fn collect_single_line_hits(
    lines: &[&str],
    regex: &Regex,
    max_matches: usize,
) -> (Vec<MatchedLine>, usize, bool) {
    let mut hits = Vec::new();
    let mut total = 0usize;
    let mut truncated = false;
    for (idx, line) in lines.iter().enumerate() {
        if let Some(found) = regex.find(line) {
            total += 1;
            if hits.len() < max_matches {
                hits.push((idx + 1, Some((found.start(), found.end()))));
            } else {
                truncated = true;
            }
        }
    }
    (hits, total, truncated)
}

fn collect_multiline_hits(
    text: &str,
    regex: &Regex,
    max_matches: usize,
) -> (Vec<MatchedLine>, usize, bool) {
    let mut line_starts = vec![0usize];
    for (idx, byte) in text.bytes().enumerate() {
        if byte == b'\n' {
            line_starts.push(idx + 1);
        }
    }

    let mut seen_lines = BTreeSet::new();
    let mut hits = Vec::new();
    let mut match_count = 0usize;
    let mut truncated = false;

    for found in regex.find_iter(text) {
        match_count += 1;
        let start = found.start();
        let end_inclusive = found.end().saturating_sub(1).max(start);
        let first_line_idx = match line_starts.binary_search(&start) {
            Ok(pos) => pos,
            Err(pos) => pos.saturating_sub(1),
        };
        let last_line_idx = match line_starts.binary_search(&end_inclusive) {
            Ok(pos) => pos,
            Err(pos) => pos.saturating_sub(1),
        };
        for line_idx in first_line_idx..=last_line_idx {
            let line_num = line_idx + 1;
            if !seen_lines.insert(line_num) {
                continue;
            }
            if hits.len() >= max_matches {
                truncated = true;
                continue;
            }
            let line_start = line_starts[line_idx];
            let line_end = line_starts
                .get(line_idx + 1)
                .map_or(text.len(), |next| next.saturating_sub(1));
            let rel_start = start.saturating_sub(line_start);
            let rel_end = found
                .end()
                .min(line_end)
                .saturating_sub(line_start)
                .max(rel_start);
            hits.push((line_num, Some((rel_start, rel_end))));
        }
    }
    (hits, match_count, truncated)
}

fn expand_context_lines(
    lines: &[&str],
    matched: &[MatchedLine],
    context_lines: usize,
) -> Vec<LineHit> {
    let mut by_line: BTreeMap<usize, LineHit> = BTreeMap::new();
    for &(line_num, span) in matched {
        let from = line_num.saturating_sub(context_lines).max(1);
        let to = (line_num + context_lines).min(lines.len());
        for ln in from..=to {
            let text = lines.get(ln - 1).copied().unwrap_or("");
            if ln == line_num {
                by_line.insert(
                    ln,
                    LineHit {
                        line_num: ln,
                        text: text.to_owned(),
                        is_match: true,
                        match_span: span,
                    },
                );
            } else {
                by_line.entry(ln).or_insert_with(|| LineHit {
                    line_num: ln,
                    text: text.to_owned(),
                    is_match: false,
                    match_span: None,
                });
            }
        }
    }
    by_line.into_values().collect()
}

fn run_text_or_regex(
    ctx: &SearchCtx,
    query: &BatchSearchQuery,
    cancel: &CancellationToken,
) -> ToolResult<(String, usize)> {
    let regex = build_search_regex(query)?;
    let glob_filter = optional_glob_filter(query.glob.as_deref())?;
    let resolved = ctx.resolve_read_path(query.path.as_deref().unwrap_or("."))?;
    let is_file_target = resolved.path.is_file();
    let noise = NoisePolicy::for_query(query, is_file_target);
    let output_mode = query.output_mode.unwrap_or_default();
    let context_lines = query.context_lines.unwrap_or(0).min(MAX_CONTEXT_LINES);
    let max_results = clamp_max_results(query.max_results, DEFAULT_MAX_RESULTS_TEXT);

    let mut redacted = 0usize;
    let mut scanned = 0usize;
    let mut truncated = false;

    let mut file_list: Vec<String> = Vec::new();
    let mut file_counts: Vec<(String, usize)> = Vec::new();
    let mut content_blocks: Vec<String> = Vec::new();
    let mut total_kept_matches = 0usize;

    for entry in ctx
        .build_walker(&resolved.path, query.include_ignored)
        .build()
    {
        if cancel.is_cancelled() {
            return Err(problem("execution was cancelled"));
        }
        let Ok(entry) = entry else {
            continue;
        };
        if !entry.file_type().is_some_and(|kind| kind.is_file()) {
            continue;
        }
        if noise.should_skip(entry.path()) {
            continue;
        }
        let Some(safe_path) = ctx.resolve_walk_entry(entry.path()) else {
            continue;
        };
        if let Some(filter) = &glob_filter
            && !filter.matches(&safe_path.display_path)
        {
            continue;
        }
        scanned += 1;
        if scanned > MAX_SCAN_FILES {
            truncated = true;
            break;
        }

        let raw = match read_lossy(&safe_path.path) {
            Ok(Some(text)) => text,
            Ok(None) | Err(_) => continue,
        };
        // Mandatory security invariant: redact BEFORE matching.
        let kind = text_kind_for_path(&safe_path.path);
        let (safe_source, secret_hits) = ctx.redactor.redact_counted(kind, &raw);
        redacted += secret_hits;

        let normalized = normalize_crlf(&safe_source);
        let lines: Vec<&str> = normalized.split('\n').collect();

        match output_mode {
            BatchOutputMode::FilesWithMatches => {
                let matched = if query.multiline {
                    regex.is_match(normalized.as_ref())
                } else {
                    lines.iter().any(|line| regex.is_match(line))
                };
                if matched {
                    if file_list.len() >= max_results {
                        truncated = true;
                        break;
                    }
                    file_list.push(safe_path.display_path);
                }
            }
            BatchOutputMode::Count => {
                let count = if query.multiline {
                    regex.find_iter(normalized.as_ref()).count()
                } else {
                    lines.iter().filter(|line| regex.is_match(line)).count()
                };
                if count > 0 {
                    if file_counts.len() >= max_results {
                        truncated = true;
                        break;
                    }
                    file_counts.push((safe_path.display_path, count));
                }
            }
            BatchOutputMode::Content => {
                if total_kept_matches >= max_results {
                    let has_more = if query.multiline {
                        regex.is_match(normalized.as_ref())
                    } else {
                        lines.iter().any(|line| regex.is_match(line))
                    };
                    if has_more {
                        truncated = true;
                        break;
                    }
                    continue;
                }
                let remaining = max_results - total_kept_matches;
                let (matched_lines, _total, file_trunc) = if query.multiline {
                    collect_multiline_hits(normalized.as_ref(), &regex, remaining)
                } else {
                    collect_single_line_hits(&lines, &regex, remaining)
                };
                if matched_lines.is_empty() {
                    continue;
                }
                total_kept_matches += matched_lines.len();
                truncated |= file_trunc;
                let expanded = expand_context_lines(&lines, &matched_lines, context_lines);
                let mut block = String::new();
                block.push_str(&safe_path.display_path);
                for item in expanded {
                    let sep = if item.is_match { ':' } else { '-' };
                    let snippet = preview_line(&item.text, item.match_span);
                    block.push_str(&format!("\n  {}{sep} {snippet}", item.line_num));
                }
                content_blocks.push(block);
            }
        }
    }

    let body = match output_mode {
        BatchOutputMode::FilesWithMatches => {
            if file_list.is_empty() {
                "(no matches)".to_owned()
            } else {
                let mut out = file_list.join("\n");
                if truncated {
                    out.push_str(&format!(
                        "\n... [truncated; showing {} files]",
                        file_list.len()
                    ));
                }
                out
            }
        }
        BatchOutputMode::Count => {
            if file_counts.is_empty() {
                "(no matches)".to_owned()
            } else {
                let mut out = file_counts
                    .iter()
                    .map(|(file, count)| format!("{file}: {count}"))
                    .collect::<Vec<_>>()
                    .join("\n");
                if truncated {
                    out.push_str(&format!(
                        "\n... [truncated; showing {} files]",
                        file_counts.len()
                    ));
                }
                out
            }
        }
        BatchOutputMode::Content => {
            if content_blocks.is_empty() {
                "(no matches)".to_owned()
            } else {
                let mut out = content_blocks.join("\n");
                if truncated {
                    out.push_str(&format!(
                        "\n... [truncated at {total_kept_matches} matches]"
                    ));
                }
                out
            }
        }
    };

    Ok((body, redacted))
}

// ---------------------------------------------------------------------------
// Mode 3: glob
// ---------------------------------------------------------------------------

fn run_glob(
    ctx: &SearchCtx,
    query: &BatchSearchQuery,
    cancel: &CancellationToken,
) -> ToolResult<(String, usize)> {
    let pattern = query.pattern.trim();
    if pattern.is_empty() {
        return Err(problem("glob pattern must not be empty"));
    }
    let primary_filter = GlobFilter::new(pattern)?;
    let extra_filter = optional_glob_filter(query.glob.as_deref())?;
    let resolved = ctx.resolve_read_path(query.path.as_deref().unwrap_or("."))?;
    let is_file_target = resolved.path.is_file();
    let noise = NoisePolicy::for_query(query, is_file_target);
    let output_mode = query.output_mode.unwrap_or_default();
    let max_results = clamp_max_results(query.max_results, DEFAULT_MAX_RESULTS_GLOB);

    let mut matched_paths = Vec::new();
    let mut scanned = 0usize;
    let mut scan_capped = false;

    for entry in ctx
        .build_walker(&resolved.path, query.include_ignored)
        .build()
    {
        if cancel.is_cancelled() {
            return Err(problem("execution was cancelled"));
        }
        let Ok(entry) = entry else {
            continue;
        };
        if !entry.file_type().is_some_and(|kind| kind.is_file()) {
            continue;
        }
        if noise.should_skip(entry.path()) {
            continue;
        }
        let Some(safe_path) = ctx.resolve_walk_entry(entry.path()) else {
            continue;
        };
        scanned += 1;
        if scanned > MAX_SCAN_FILES {
            scan_capped = true;
            break;
        }
        if !primary_filter.matches(&safe_path.display_path) {
            continue;
        }
        if let Some(extra) = &extra_filter
            && !extra.matches(&safe_path.display_path)
        {
            continue;
        }
        matched_paths.push(safe_path.display_path);
    }

    if matched_paths.is_empty() {
        return Ok(("(no files matched)".to_owned(), 0));
    }

    matched_paths.sort();
    let total = matched_paths.len();

    let body = match output_mode {
        BatchOutputMode::Count => {
            let mut by_dir: BTreeMap<String, usize> = BTreeMap::new();
            for item in &matched_paths {
                let bucket = match item.split_once('/') {
                    Some((top, _)) => format!("{top}/"),
                    None => "(root)".to_owned(),
                };
                *by_dir.entry(bucket).or_insert(0) += 1;
            }
            let mut lines: Vec<String> = by_dir
                .into_iter()
                .take(max_results)
                .map(|(dir, count)| format!("{dir}: {count}"))
                .collect();
            let suffix = if scan_capped { "+" } else { "" };
            lines.push(format!("total: {total}{suffix}"));
            lines.join("\n")
        }
        BatchOutputMode::Content | BatchOutputMode::FilesWithMatches => {
            let truncated = total > max_results || scan_capped;
            let shown: Vec<&str> = matched_paths
                .iter()
                .take(max_results)
                .map(String::as_str)
                .collect();
            let mut out = shown.join("\n");
            if truncated {
                let suffix = if scan_capped { "+" } else { "" };
                out.push_str(&format!(
                    "\n... [truncated at {} of {total}{suffix} files]",
                    shown.len()
                ));
            }
            out
        }
    };

    Ok((body, 0))
}

// ---------------------------------------------------------------------------
// Mode 4: fuzzy (subsequence path & symbol matching)
// ---------------------------------------------------------------------------

fn is_boundary_char(ch: char) -> bool {
    matches!(ch, '/' | '\\' | '_' | '-' | '.' | ':' | ' ')
}

fn score_subsequence_token(token: &str, candidate: &str) -> Option<i32> {
    if token.is_empty() || candidate.is_empty() {
        return None;
    }
    let needle: Vec<char> = token.to_lowercase().chars().collect();
    let hay_orig: Vec<char> = candidate.chars().collect();
    let hay_lower: Vec<char> = candidate.to_lowercase().chars().collect();
    if needle.len() > hay_lower.len() {
        return None;
    }

    // Exact match gets highest score.
    if hay_lower == needle {
        return Some(1_500);
    }

    // Contiguous substring match.
    if let Some(pos) = hay_lower
        .windows(needle.len())
        .position(|win| win == needle)
    {
        let mut score = 1_150 - (pos.min(120) as i32) * 2;
        if pos == 0 {
            score += 120;
        } else if is_boundary_char(hay_orig[pos - 1])
            || (hay_orig[pos].is_uppercase() && hay_orig[pos - 1].is_lowercase())
        {
            score += 70;
        }
        let len_penalty = (hay_lower.len() - needle.len()).min(80) as i32;
        return Some((score - len_penalty).max(1));
    }

    // Greedy subsequence scan with boundary bonus.
    let mut cursor = 0usize;
    let mut first = None;
    let mut last = 0usize;
    let mut boundary_hits = 0i32;
    let mut consecutive_hits = 0i32;
    let mut prev_match: Option<usize> = None;

    for &target in &needle {
        let mut found_at = None;
        // Prefer an upcoming boundary match over an arbitrary mid-word match
        // only when it matches the same character; otherwise pick earliest.
        while cursor < hay_lower.len() {
            if hay_lower[cursor] == target {
                found_at = Some(cursor);
                break;
            }
            cursor += 1;
        }
        let pos = found_at?;
        if first.is_none() {
            first = Some(pos);
        }
        if prev_match == Some(pos.saturating_sub(1)) && pos > 0 {
            consecutive_hits += 1;
        }
        if pos == 0
            || is_boundary_char(hay_orig[pos - 1])
            || (hay_orig[pos].is_uppercase() && hay_orig[pos - 1].is_lowercase())
        {
            boundary_hits += 1;
        }
        prev_match = Some(pos);
        last = pos;
        cursor = pos + 1;
    }

    let first_pos = first?;
    let span = last - first_pos + 1;
    let gaps = span.saturating_sub(needle.len()) as i32;
    let score = 900 - gaps * 8 + boundary_hits * 22 + consecutive_hits * 15
        - (first_pos.min(60) as i32)
        - ((hay_lower.len() - needle.len()).min(80) as i32);
    Some(score.max(1))
}

fn fuzzy_score_path(query: &str, display_path: &str) -> Option<i32> {
    let trimmed = query.trim().replace('\\', "/");
    if trimmed.is_empty() {
        return None;
    }
    let basename = display_path.rsplit('/').next().unwrap_or(display_path);
    let mut total = 0i32;
    let mut any_token = false;
    for token in trimmed.split_whitespace() {
        any_token = true;
        let full = score_subsequence_token(token, display_path)?;
        let best = if !token.contains('/') {
            match score_subsequence_token(token, basename) {
                Some(base_score) => full.max(base_score + 60),
                None => full,
            }
        } else {
            full
        };
        total += best;
    }
    any_token.then_some(total)
}

fn fuzzy_score_symbol(query: &str, display_path: &str, symbol_name: &str) -> Option<i32> {
    let trimmed = query.trim();
    if trimmed.is_empty() {
        return None;
    }
    let short_name = unqualified_symbol_name(symbol_name);
    let combined = format!("{display_path}::{symbol_name}");
    let mut total = 0i32;
    let mut any_token = false;
    for token in trimmed.split_whitespace() {
        any_token = true;
        let short_score = score_subsequence_token(token, short_name).map(|s| s + 80);
        let full_sym_score = score_subsequence_token(token, symbol_name).map(|s| s + 30);
        let combined_score = score_subsequence_token(token, &combined);
        let best = [short_score, full_sym_score, combined_score]
            .into_iter()
            .flatten()
            .max()?;
        total += best;
    }
    any_token.then_some(total)
}

struct FuzzyEntry {
    score: i32,
    is_symbol: bool,
    path: String,
    line: Option<usize>,
    label: String,
}

fn run_fuzzy(
    ctx: &SearchCtx,
    query: &BatchSearchQuery,
    cancel: &CancellationToken,
) -> ToolResult<(String, usize)> {
    let pattern = query.pattern.trim();
    if pattern.is_empty() {
        return Err(problem("fuzzy pattern must not be empty"));
    }
    let glob_filter = optional_glob_filter(query.glob.as_deref())?;
    let resolved = ctx.resolve_read_path(query.path.as_deref().unwrap_or("."))?;
    let is_file_target = resolved.path.is_file();
    let fallback = if is_file_target {
        resolved.path.parent().unwrap_or(&resolved.path)
    } else {
        &resolved.path
    };
    let owning_root = ctx.owning_root(&resolved, fallback);
    let noise = NoisePolicy::for_query(query, is_file_target);
    let output_mode = query.output_mode.unwrap_or_default();
    let max_results = clamp_max_results(query.max_results, DEFAULT_MAX_RESULTS_FUZZY);

    let mut matches = Vec::new();
    let mut scanned = 0usize;
    let mut symbol_files = 0usize;
    let mut symbol_bytes = 0usize;
    let mut redacted = 0usize;

    for entry in ctx
        .build_walker(&resolved.path, query.include_ignored)
        .build()
    {
        if cancel.is_cancelled() {
            return Err(problem("execution was cancelled"));
        }
        let Ok(entry) = entry else {
            continue;
        };
        if !entry.file_type().is_some_and(|kind| kind.is_file()) {
            continue;
        }
        if noise.should_skip(entry.path()) {
            continue;
        }
        let Some(safe_path) = ctx.resolve_walk_entry(entry.path()) else {
            continue;
        };
        if let Some(filter) = &glob_filter
            && !filter.matches(&safe_path.display_path)
        {
            continue;
        }
        scanned += 1;
        if scanned > MAX_SCAN_FILES {
            break;
        }

        if let Some(score) = fuzzy_score_path(pattern, &safe_path.display_path) {
            matches.push(FuzzyEntry {
                score,
                is_symbol: false,
                path: safe_path.display_path.clone(),
                line: None,
                label: format!("[path] {}", safe_path.display_path),
            });
        }

        if crate::symbols::supported_outline(&safe_path.path)
            && !is_under_dist(&safe_path.path, owning_root)
            && symbol_files < MAX_SYMBOL_SCAN_FILES
            && symbol_bytes < MAX_SYMBOL_SCAN_BYTES
            && let Ok(source) = read_text(&safe_path.path)
        {
            symbol_files += 1;
            symbol_bytes += source.len();
            let kind = text_kind_for_path(&safe_path.path);
            let (safe_source, secret_hits) = ctx.redactor.redact_counted(kind, &source);
            redacted += secret_hits;
            for symbol in extract_file_symbols(&safe_path.path, &safe_source) {
                if let Some(score) =
                    fuzzy_score_symbol(pattern, &safe_path.display_path, &symbol.name)
                {
                    let start_line = symbol.lines.0;
                    let sig = clip_chars(&symbol.display, 140);
                    matches.push(FuzzyEntry {
                        score,
                        is_symbol: true,
                        path: safe_path.display_path.clone(),
                        line: Some(start_line),
                        label: format!("[symbol] {}:{start_line} {sig}", safe_path.display_path),
                    });
                }
            }
        }
    }

    if matches.is_empty() {
        return Ok(("(no matches)".to_owned(), redacted));
    }

    matches.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| a.is_symbol.cmp(&b.is_symbol))
            .then_with(|| a.label.len().cmp(&b.label.len()))
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.label.cmp(&b.label))
    });

    let total = matches.len();
    let body = match output_mode {
        BatchOutputMode::FilesWithMatches => {
            let mut seen = BTreeSet::new();
            let mut ordered = Vec::new();
            for item in &matches {
                if seen.insert(item.path.clone()) {
                    ordered.push(item.path.as_str());
                    if ordered.len() >= max_results {
                        break;
                    }
                }
            }
            ordered.join("\n")
        }
        BatchOutputMode::Count => {
            let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
            for item in &matches {
                *counts.entry(item.path.as_str()).or_insert(0) += 1;
            }
            counts
                .into_iter()
                .take(max_results)
                .map(|(path, count)| format!("{path}: {count}"))
                .collect::<Vec<_>>()
                .join("\n")
        }
        BatchOutputMode::Content => {
            let lines: Vec<&str> = matches
                .iter()
                .take(max_results)
                .map(|item| item.label.as_str())
                .collect();
            let truncated = total > max_results;
            let mut out = lines.join("\n");
            if truncated {
                out.push_str(&format!(
                    "\n... [truncated; showing {max_results} of {total} matches]"
                ));
            }
            out
        }
    };

    Ok((body, redacted))
}

// ---------------------------------------------------------------------------
// Mode 5: symbol (definition-first reusing src/symbols.rs + src/outliners.rs)
// ---------------------------------------------------------------------------

struct SymbolDefHit {
    tier: u8,
    public: bool,
    path: String,
    start_line: usize,
    end_line: usize,
    display: String,
}

struct ReferenceHit {
    path: String,
    line_num: usize,
    text: String,
}

fn match_symbol_tier(candidate: &str, requested: &str, case_sensitive: bool) -> Option<u8> {
    if crate::context_files::simple_symbol_matches(candidate, requested)
        && (!case_sensitive || candidate.contains(requested))
    {
        return Some(0);
    }
    let short = unqualified_symbol_name(candidate);
    if case_sensitive {
        if candidate == requested || short == requested {
            return Some(0);
        }
        if short.starts_with(requested) || candidate.starts_with(requested) {
            return Some(1);
        }
        if candidate.contains(requested) {
            return Some(2);
        }
        None
    } else {
        let req_lower = requested.to_ascii_lowercase();
        let cand_lower = candidate.to_ascii_lowercase();
        let short_lower = short.to_ascii_lowercase();
        if cand_lower == req_lower || short_lower == req_lower {
            return Some(0);
        }
        if short_lower.starts_with(&req_lower) || cand_lower.starts_with(&req_lower) {
            return Some(1);
        }
        if cand_lower.contains(&req_lower) {
            return Some(2);
        }
        None
    }
}

fn build_word_regex(ident: &str, case_sensitive: bool) -> Option<Regex> {
    let trimmed = ident.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return None;
    }
    let bare = unqualified_symbol_name(trimmed);
    if bare.is_empty()
        || !bare
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '$')
    {
        return None;
    }
    let pat = format!(r"\b{}\b", regex::escape(bare));
    RegexBuilder::new(&pat)
        .case_insensitive(!case_sensitive)
        .build()
        .ok()
}

fn run_symbol(
    ctx: &SearchCtx,
    query: &BatchSearchQuery,
    cancel: &CancellationToken,
) -> ToolResult<(String, usize)> {
    let pattern = query.pattern.trim();
    if pattern.is_empty() {
        return Err(problem("symbol pattern must not be empty"));
    }
    let glob_filter = optional_glob_filter(query.glob.as_deref())?;
    let resolved = ctx.resolve_read_path(query.path.as_deref().unwrap_or("."))?;
    let is_file_target = resolved.path.is_file();
    let fallback = if is_file_target {
        resolved.path.parent().unwrap_or(&resolved.path)
    } else {
        &resolved.path
    };
    let owning_root = ctx.owning_root(&resolved, fallback);
    let noise = NoisePolicy::for_query(query, is_file_target);
    let output_mode = query.output_mode.unwrap_or_default();
    let max_results = clamp_max_results(query.max_results, DEFAULT_MAX_RESULTS_SYMBOL);
    let ref_regex = build_word_regex(pattern, query.case_sensitive);

    let mut defs: Vec<SymbolDefHit> = Vec::new();
    let mut def_lines: BTreeSet<(String, usize)> = BTreeSet::new();
    let mut refs: Vec<ReferenceHit> = Vec::new();
    let mut redacted = 0usize;
    let mut scanned_files = 0usize;
    let mut scanned_bytes = 0usize;

    for entry in ctx
        .build_walker(&resolved.path, query.include_ignored)
        .build()
    {
        if cancel.is_cancelled() {
            return Err(problem("execution was cancelled"));
        }
        let Ok(entry) = entry else {
            continue;
        };
        if !entry.file_type().is_some_and(|kind| kind.is_file()) {
            continue;
        }
        if noise.should_skip(entry.path()) || is_under_dist(entry.path(), owning_root) {
            continue;
        }
        let Some(safe_path) = ctx.resolve_walk_entry(entry.path()) else {
            continue;
        };
        if let Some(filter) = &glob_filter
            && !filter.matches(&safe_path.display_path)
        {
            continue;
        }
        if !crate::symbols::supported_outline(&safe_path.path) {
            continue;
        }
        if scanned_files >= MAX_SYMBOL_SCAN_FILES || scanned_bytes >= MAX_SYMBOL_SCAN_BYTES {
            break;
        }
        let Ok(raw) = read_text(&safe_path.path) else {
            continue;
        };
        scanned_files += 1;
        scanned_bytes += raw.len();

        let kind = text_kind_for_path(&safe_path.path);
        let (safe_source, secret_hits) = ctx.redactor.redact_counted(kind, &raw);
        redacted += secret_hits;

        for symbol in extract_file_symbols(&safe_path.path, &safe_source) {
            if let Some(tier) = match_symbol_tier(&symbol.name, pattern, query.case_sensitive) {
                def_lines.insert((safe_path.display_path.clone(), symbol.lines.0));
                defs.push(SymbolDefHit {
                    tier,
                    public: symbol.public,
                    path: safe_path.display_path.clone(),
                    start_line: symbol.lines.0,
                    end_line: symbol.lines.1,
                    display: clip_chars(&symbol.display, 180),
                });
            }
        }

        if let Some(word_re) = &ref_regex
            && refs.len() < max_results * 2
        {
            let normalized = normalize_crlf(&safe_source);
            for (idx, line) in normalized.split('\n').enumerate() {
                let line_num = idx + 1;
                if def_lines.contains(&(safe_path.display_path.clone(), line_num)) {
                    continue;
                }
                if let Some(found) = word_re.find(line) {
                    refs.push(ReferenceHit {
                        path: safe_path.display_path.clone(),
                        line_num,
                        text: preview_line(line, Some((found.start(), found.end()))),
                    });
                    if refs.len() >= max_results * 2 {
                        break;
                    }
                }
            }
        }
    }

    defs.sort_by(|a, b| {
        a.tier
            .cmp(&b.tier)
            .then_with(|| b.public.cmp(&a.public))
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.start_line.cmp(&b.start_line))
    });

    if defs.is_empty() && refs.is_empty() {
        return Ok(("(no symbols matched)".to_owned(), redacted));
    }

    let body = match output_mode {
        BatchOutputMode::FilesWithMatches => {
            let mut seen = BTreeSet::new();
            let mut files = Vec::new();
            for def in &defs {
                if seen.insert(def.path.clone()) {
                    files.push(def.path.as_str());
                }
            }
            for hit in &refs {
                if seen.insert(hit.path.clone()) {
                    files.push(hit.path.as_str());
                }
            }
            files
                .into_iter()
                .take(max_results)
                .collect::<Vec<_>>()
                .join("\n")
        }
        BatchOutputMode::Count => {
            let mut counts: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
            for def in &defs {
                counts.entry(def.path.as_str()).or_insert((0, 0)).0 += 1;
            }
            for hit in &refs {
                counts.entry(hit.path.as_str()).or_insert((0, 0)).1 += 1;
            }
            counts
                .into_iter()
                .take(max_results)
                .map(|(path, (d, r))| format!("{path}: {d} def(s), {r} ref(s)"))
                .collect::<Vec<_>>()
                .join("\n")
        }
        BatchOutputMode::Content => {
            let mut out = Vec::new();
            let mut used = 0usize;
            if !defs.is_empty() {
                out.push("[definitions]".to_owned());
                for def in defs.iter().take(max_results) {
                    let span = if def.end_line > def.start_line {
                        format!("L{}-L{}", def.start_line, def.end_line)
                    } else {
                        format!("L{}", def.start_line)
                    };
                    out.push(format!("{}:{span} {}", def.path, def.display));
                    used += 1;
                }
            }
            let rem = max_results.saturating_sub(used);
            if rem > 0 && !refs.is_empty() {
                out.push("[references]".to_owned());
                for hit in refs.iter().take(rem) {
                    out.push(format!("{}:{}: {}", hit.path, hit.line_num, hit.text));
                    used += 1;
                }
            }
            let total = defs.len() + refs.len();
            if total > used {
                out.push(format!(
                    "... [truncated; showing {used} of {total} symbol hits]"
                ));
            }
            out.join("\n")
        }
    };

    Ok((body, redacted))
}

// ---------------------------------------------------------------------------
// Mode 6: related (importers / references / paired test files)
// ---------------------------------------------------------------------------

fn looks_like_import_line(line: &str) -> bool {
    let trimmed = line.trim_start();
    trimmed.starts_with("use ")
        || trimmed.starts_with("pub use ")
        || trimmed.starts_with("pub(crate) use ")
        || trimmed.starts_with("pub(super) use ")
        || trimmed.starts_with("mod ")
        || trimmed.starts_with("pub mod ")
        || trimmed.starts_with("pub(crate) mod ")
        || trimmed.starts_with("import ")
        || trimmed.starts_with("import(")
        || trimmed.starts_with("from ")
        || trimmed.starts_with("export ")
        || trimmed.starts_with("#include ")
        || trimmed.contains("require(")
        || trimmed.contains("import(")
}

fn stem_without_test_affix(stem: &str) -> Option<&str> {
    if let Some(base) = stem.strip_prefix("test_")
        && !base.is_empty()
    {
        return Some(base);
    }
    for suffix in ["_tests", "_test", ".tests", ".test", ".spec"] {
        if let Some(base) = stem.strip_suffix(suffix)
            && !base.is_empty()
        {
            return Some(base);
        }
    }
    None
}

fn is_paired_test_or_impl(target_display: &str, candidate_display: &str) -> bool {
    if target_display == candidate_display {
        return false;
    }
    let target = Path::new(target_display);
    let cand = Path::new(candidate_display);
    let Some(target_stem) = target.file_stem().and_then(|s| s.to_str()) else {
        return false;
    };
    let Some(cand_stem) = cand.file_stem().and_then(|s| s.to_str()) else {
        return false;
    };
    let target_ext = target.extension().and_then(|s| s.to_str()).unwrap_or("");
    let cand_ext = cand.extension().and_then(|s| s.to_str()).unwrap_or("");
    let same_family = target_ext.eq_ignore_ascii_case(cand_ext)
        || (matches!(
            target_ext.to_ascii_lowercase().as_str(),
            "ts" | "tsx" | "js" | "jsx" | "mjs" | "cjs"
        ) && matches!(
            cand_ext.to_ascii_lowercase().as_str(),
            "ts" | "tsx" | "js" | "jsx" | "mjs" | "cjs"
        ));
    if !same_family {
        return false;
    }

    let target_lower = target_stem.to_ascii_lowercase();
    let cand_lower = cand_stem.to_ascii_lowercase();

    // Target is a test file -> look for matching implementation stem.
    if let Some(base) = stem_without_test_affix(&target_lower) {
        return cand_lower == base;
    }

    // Target is an implementation file -> look for matching test file.
    if let Some(cand_base) = stem_without_test_affix(&cand_lower)
        && cand_base == target_lower
    {
        return true;
    }
    let cand_in_tests_dir = candidate_display.starts_with("tests/")
        || candidate_display.starts_with("test/")
        || candidate_display.contains("/tests/")
        || candidate_display.contains("/__tests__/");
    cand_in_tests_dir && cand_lower == target_lower
}

fn resolve_related_target(
    ctx: &SearchCtx,
    query: &BatchSearchQuery,
) -> (Option<ReadablePath>, Option<String>) {
    let raw = query.pattern.trim();
    let (file_part, sym_part) = match raw.rsplit_once('#') {
        Some((file, sym)) if !file.is_empty() && !sym.is_empty() => (file, Some(sym.to_owned())),
        _ => (raw, None),
    };
    if let Ok(resolved) = ctx.resolve_read_path(file_part)
        && resolved.path.is_file()
    {
        return (Some(resolved), sym_part);
    }
    if let Some(base) = query.path.as_deref() {
        let joined = Path::new(base).join(file_part);
        if let Some(joined_str) = joined.to_str()
            && let Ok(resolved) = ctx.resolve_read_path(joined_str)
            && resolved.path.is_file()
        {
            return (Some(resolved), sym_part);
        }
    }
    (None, Some(raw.to_owned()))
}

fn run_related(
    ctx: &SearchCtx,
    query: &BatchSearchQuery,
    cancel: &CancellationToken,
) -> ToolResult<(String, usize)> {
    let pattern = query.pattern.trim();
    if pattern.is_empty() {
        return Err(problem(
            "related pattern (file path or symbol) must not be empty",
        ));
    }
    let glob_filter = optional_glob_filter(query.glob.as_deref())?;
    let search_root = ctx.resolve_read_path(query.path.as_deref().unwrap_or("."))?;
    let walk_root = if search_root.path.is_file() {
        search_root
            .path
            .parent()
            .unwrap_or(ctx.sandbox.root())
            .to_path_buf()
    } else {
        search_root.path.clone()
    };
    let noise = NoisePolicy::for_query(query, false);
    let output_mode = query.output_mode.unwrap_or_default();
    let max_results = clamp_max_results(query.max_results, DEFAULT_MAX_RESULTS_RELATED);

    let (target_file, target_symbol) = resolve_related_target(ctx, query);
    let mut redacted = 0usize;

    let mut target_files_for_tests: Vec<String> = Vec::new();
    let mut definitions: Vec<String> = Vec::new();
    let mut def_lines: BTreeSet<(String, usize)> = BTreeSet::new();
    let mut import_regexes: Vec<Regex> = Vec::new();
    let mut ref_regexes: Vec<Regex> = Vec::new();

    if let Some(target) = &target_file {
        target_files_for_tests.push(target.display_path.clone());
        if let Some(stem) = target.path.file_stem().and_then(|s| s.to_str()) {
            let effective_stem = if stem.eq_ignore_ascii_case("mod")
                || stem.eq_ignore_ascii_case("index")
                || stem.eq_ignore_ascii_case("__init__")
            {
                target
                    .path
                    .parent()
                    .and_then(|p| p.file_name())
                    .and_then(|s| s.to_str())
                    .unwrap_or(stem)
            } else {
                stem
            };
            if let Some(re) = build_word_regex(effective_stem, false) {
                import_regexes.push(re);
            }
        }
        if let Some(sym) = &target_symbol {
            if let Some(re) = build_word_regex(sym, query.case_sensitive) {
                ref_regexes.push(re);
            }
        } else if crate::symbols::supported_outline(&target.path)
            && let Ok(raw) = read_text(&target.path)
        {
            let kind = text_kind_for_path(&target.path);
            let (safe, hits) = ctx.redactor.redact_counted(kind, &raw);
            redacted += hits;
            let mut seen_names = BTreeSet::new();
            for sym in extract_file_symbols(&target.path, &safe) {
                let short = unqualified_symbol_name(&sym.name);
                if short.len() >= 3
                    && seen_names.insert(short.to_owned())
                    && let Some(re) = build_word_regex(short, true)
                {
                    ref_regexes.push(re);
                    if ref_regexes.len() >= 8 {
                        break;
                    }
                }
            }
        }
    } else if let Some(sym) = &target_symbol
        && let Some(re) = build_word_regex(sym, query.case_sensitive)
    {
        import_regexes.push(re.clone());
        ref_regexes.push(re);
    }

    let mut paired_tests: Vec<String> = Vec::new();
    let mut importers: Vec<ReferenceHit> = Vec::new();
    let mut references: Vec<ReferenceHit> = Vec::new();
    let mut all_candidates: Vec<ReadablePath> = Vec::new();

    for entry in ctx.build_walker(&walk_root, query.include_ignored).build() {
        if cancel.is_cancelled() {
            return Err(problem("execution was cancelled"));
        }
        let Ok(entry) = entry else {
            continue;
        };
        if !entry.file_type().is_some_and(|kind| kind.is_file()) {
            continue;
        }
        if noise.should_skip(entry.path()) {
            continue;
        }
        let Some(safe_path) = ctx.resolve_walk_entry(entry.path()) else {
            continue;
        };
        if let Some(filter) = &glob_filter
            && !filter.matches(&safe_path.display_path)
        {
            continue;
        }
        all_candidates.push(safe_path);
        if all_candidates.len() >= MAX_SCAN_FILES {
            break;
        }
    }

    // Pass 1: if symbol-only target, find definitions first so we can pair tests.
    if target_file.is_none()
        && let Some(sym) = &target_symbol
    {
        for safe_path in &all_candidates {
            if cancel.is_cancelled() {
                return Err(problem("execution was cancelled"));
            }
            if !crate::symbols::supported_outline(&safe_path.path) {
                continue;
            }
            let Ok(raw) = read_text(&safe_path.path) else {
                continue;
            };
            let kind = text_kind_for_path(&safe_path.path);
            let (safe, hits) = ctx.redactor.redact_counted(kind, &raw);
            redacted += hits;
            for item in extract_file_symbols(&safe_path.path, &safe) {
                if match_symbol_tier(&item.name, sym, query.case_sensitive) == Some(0) {
                    def_lines.insert((safe_path.display_path.clone(), item.lines.0));
                    if !target_files_for_tests.contains(&safe_path.display_path) {
                        target_files_for_tests.push(safe_path.display_path.clone());
                    }
                    definitions.push(format!(
                        "{}:L{} {}",
                        safe_path.display_path,
                        item.lines.0,
                        clip_chars(&item.display, 160)
                    ));
                }
            }
        }
    }

    // Pass 2: paired tests, importers, and references across redacted files.
    let target_display_opt = target_file.as_ref().map(|t| t.display_path.as_str());
    for safe_path in &all_candidates {
        if cancel.is_cancelled() {
            return Err(problem("execution was cancelled"));
        }
        if target_files_for_tests
            .iter()
            .any(|t| is_paired_test_or_impl(t, &safe_path.display_path))
            && !paired_tests.contains(&safe_path.display_path)
        {
            paired_tests.push(safe_path.display_path.clone());
        }

        if target_display_opt == Some(safe_path.display_path.as_str()) {
            continue;
        }
        if importers.len() >= max_results && references.len() >= max_results {
            continue;
        }

        let raw = match read_lossy(&safe_path.path) {
            Ok(Some(text)) => text,
            Ok(None) | Err(_) => continue,
        };
        let kind = text_kind_for_path(&safe_path.path);
        let (safe, hits) = ctx.redactor.redact_counted(kind, &raw);
        redacted += hits;
        let normalized = normalize_crlf(&safe);

        for (idx, line) in normalized.split('\n').enumerate() {
            let line_num = idx + 1;
            if def_lines.contains(&(safe_path.display_path.clone(), line_num)) {
                continue;
            }
            if looks_like_import_line(line)
                && let Some(found) = import_regexes.iter().find_map(|re| re.find(line))
            {
                if importers.len() < max_results {
                    importers.push(ReferenceHit {
                        path: safe_path.display_path.clone(),
                        line_num,
                        text: preview_line(line, Some((found.start(), found.end()))),
                    });
                }
                continue;
            }
            if references.len() < max_results
                && let Some(found) = ref_regexes.iter().find_map(|re| re.find(line))
            {
                references.push(ReferenceHit {
                    path: safe_path.display_path.clone(),
                    line_num,
                    text: preview_line(line, Some((found.start(), found.end()))),
                });
            }
        }
    }

    if paired_tests.is_empty()
        && definitions.is_empty()
        && importers.is_empty()
        && references.is_empty()
    {
        return Ok((
            "(no related files or references found)".to_owned(),
            redacted,
        ));
    }

    let body = match output_mode {
        BatchOutputMode::FilesWithMatches => {
            let mut seen = BTreeSet::new();
            let mut files = Vec::new();
            for p in &paired_tests {
                if seen.insert(p.clone()) {
                    files.push(p.as_str());
                }
            }
            for p in &target_files_for_tests {
                if target_display_opt != Some(p.as_str()) && seen.insert(p.clone()) {
                    files.push(p.as_str());
                }
            }
            for hit in importers.iter().chain(&references) {
                if seen.insert(hit.path.clone()) {
                    files.push(hit.path.as_str());
                }
            }
            files
                .into_iter()
                .take(max_results)
                .collect::<Vec<_>>()
                .join("\n")
        }
        BatchOutputMode::Count => {
            let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
            for p in &paired_tests {
                *counts.entry(p.as_str()).or_insert(0) += 1;
            }
            for hit in importers.iter().chain(&references) {
                *counts.entry(hit.path.as_str()).or_insert(0) += 1;
            }
            counts
                .into_iter()
                .take(max_results)
                .map(|(path, count)| format!("{path}: {count}"))
                .collect::<Vec<_>>()
                .join("\n")
        }
        BatchOutputMode::Content => {
            let mut lines = Vec::new();
            let mut used = 0usize;
            if !paired_tests.is_empty() && used < max_results {
                lines.push("[paired_tests]".to_owned());
                for path in paired_tests.iter().take(max_results - used) {
                    lines.push(path.clone());
                    used += 1;
                }
            }
            if !definitions.is_empty() && used < max_results {
                lines.push("[definitions]".to_owned());
                for def in definitions.iter().take(max_results - used) {
                    lines.push(def.clone());
                    used += 1;
                }
            }
            if !importers.is_empty() && used < max_results {
                lines.push("[importers]".to_owned());
                for hit in importers.iter().take(max_results - used) {
                    lines.push(format!("{}:{}: {}", hit.path, hit.line_num, hit.text));
                    used += 1;
                }
            }
            if !references.is_empty() && used < max_results {
                lines.push("[references]".to_owned());
                for hit in references.iter().take(max_results - used) {
                    lines.push(format!("{}:{}: {}", hit.path, hit.line_num, hit.text));
                }
            }
            lines.join("\n")
        }
    };

    Ok((body, redacted))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fuzzy_scoring_prefers_exact_and_basename_matches() {
        let exact = fuzzy_score_path("auth.rs", "src/auth.rs").unwrap();
        let scattered = fuzzy_score_path("auth.rs", "src/a_long_u_path/t_dir/h_file.rs").unwrap();
        assert!(exact > scattered, "exact={exact}, scattered={scattered}");
        assert!(fuzzy_score_path("zzz", "src/auth.rs").is_none());
    }
}
