//! Patch matching, BOM/EOL preservation, trailing-whitespace fallback,
//! and redacted zero-match diagnostics for `safe_patch`.

use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::{BTreeSet, HashSet};

use crate::redact::{Redactor, TextKind};

const MAX_WS_SCAN_LINES: usize = 50_000;
const MAX_WS_COMPARISONS: usize = 200_000;
const MAX_EXTRA_WS_MATCHES: usize = 50;
const MAX_CLOSEST_EVALUATIONS: usize = 2_000;
const MAX_SNIPPET_LINES: usize = 12;
const MAX_SNIPPET_LINE_CHARS: usize = 160;
const HUGE_FILE_FALLBACK_WINDOW_RADIUS: usize = 2_000;
const MAX_REPORTED_LINES: usize = 20;
const UTF8_BOM: char = '\u{FEFF}';

pub(super) struct MatchEditRequest<'a> {
    pub content: &'a str,
    pub old_str: &'a str,
    pub new_str: &'a str,
    pub expect: usize,
    pub start_line: Option<usize>,
    pub end_line: Option<usize>,
    pub max_file_bytes: u64,
    pub relative: &'a str,
    pub text_kind: TextKind,
    pub redactor: &'a Redactor,
}

pub(super) enum MatchOutcome {
    Applied(String),
    Mismatch {
        message: String,
        redacted_hits: usize,
    },
    TooLarge,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Eol {
    Lf,
    Crlf,
}

struct LineSpan {
    start: usize,
    content_end: usize,
    end: usize,
    has_newline: bool,
}

struct LineIndex {
    lines: Vec<LineSpan>,
}

impl LineIndex {
    fn new(norm: &str) -> Self {
        let mut lines = Vec::new();
        let mut offset = 0usize;
        for segment in norm.split_inclusive('\n') {
            let start = offset;
            let end = offset + segment.len();
            let has_newline = segment.ends_with('\n');
            let content_end = if has_newline { end - 1 } else { end };
            lines.push(LineSpan {
                start,
                content_end,
                end,
                has_newline,
            });
            offset = end;
        }
        Self { lines }
    }

    fn offset_to_line(&self, offset: usize) -> usize {
        if self.lines.is_empty() {
            return 1;
        }
        self.lines
            .partition_point(|line| line.start <= offset)
            .max(1)
    }

    fn line_text<'a>(&self, norm: &'a str, idx: usize) -> &'a str {
        let span = &self.lines[idx];
        &norm[span.start..span.content_end]
    }

    fn window(
        &self,
        start_line: Option<usize>,
        end_line: Option<usize>,
        norm_len: usize,
    ) -> (usize, usize, usize, usize) {
        let total = self.lines.len();
        let s_line = start_line.unwrap_or(1);
        let e_line = end_line.unwrap_or(total);
        if total == 0 || s_line > total {
            return (norm_len, norm_len, total, total);
        }
        let eff_end = e_line.min(total);
        let start_idx = s_line - 1;
        let end_idx_excl = eff_end;
        let window_start = self.lines[start_idx].start;
        let window_end = self.lines[end_idx_excl - 1].end;
        (window_start, window_end, start_idx, end_idx_excl)
    }
}

struct ClosestRegion {
    best_line: usize,
    from: usize,
    to: usize,
}

pub(super) fn apply_edit(req: &MatchEditRequest<'_>) -> MatchOutcome {
    let (has_bom, raw_body) = match req.content.strip_prefix(UTF8_BOM) {
        Some(rest) => (true, rest),
        None => (false, req.content),
    };
    let (norm, norm_to_raw) = normalize_crlf_with_map(raw_body);
    let mut norm_old = normalize_crlf(req.old_str);
    let mut norm_new = normalize_crlf(req.new_str);
    if has_bom
        && let Some(stripped_old) = norm_old.strip_prefix(UTF8_BOM)
        && !stripped_old.is_empty()
    {
        norm_old = Cow::Owned(stripped_old.to_owned());
        if let Some(stripped_new) = norm_new.strip_prefix(UTF8_BOM) {
            norm_new = Cow::Owned(stripped_new.to_owned());
        }
    }

    let index = LineIndex::new(&norm);
    let (window_start, window_end, start_idx, end_idx_excl) =
        index.window(req.start_line, req.end_line, norm.len());

    let mut exact_spans = Vec::new();
    let mut exact_count = 0usize;
    let mut sample_offsets = Vec::with_capacity(MAX_REPORTED_LINES);
    for (rel_offset, _) in norm[window_start..window_end].match_indices(norm_old.as_ref()) {
        let start = window_start + rel_offset;
        if exact_count < MAX_REPORTED_LINES {
            sample_offsets.push(start);
        }
        exact_count += 1;
        if exact_count <= req.expect {
            exact_spans.push((start, start + norm_old.len()));
        }
    }

    let spans = if exact_count == req.expect {
        exact_spans
    } else if exact_count > 0 {
        let lines = sample_offsets
            .iter()
            .map(|&offset| index.offset_to_line(offset).to_string())
            .collect::<Vec<_>>();
        let more = if exact_count > MAX_REPORTED_LINES {
            " (first 20)"
        } else {
            ""
        };
        return MatchOutcome::Mismatch {
            message: format!(
                "{}: expected {} matches, actual {}; lines: [{}]{}; no files changed",
                req.relative,
                req.expect,
                exact_count,
                lines.join(", "),
                more
            ),
            redacted_hits: 0,
        };
    } else {
        let ws_spans = find_trailing_ws_matches(
            &norm,
            &index,
            start_idx,
            end_idx_excl,
            norm_old.as_ref(),
        );
        if ws_spans.len() == req.expect {
            ws_spans
        } else {
            let (message, redacted_hits) =
                build_zero_match_diagnostic(&norm, &index, norm_old.as_ref(), req);
            return MatchOutcome::Mismatch {
                message,
                redacted_hits,
            };
        }
    };

    apply_spans_preserving_eol(
        has_bom,
        raw_body,
        &norm_to_raw,
        &spans,
        norm_new.as_ref(),
        req.max_file_bytes,
    )
}

fn normalize_crlf(text: &str) -> Cow<'_, str> {
    if text.contains("\r\n") {
        Cow::Owned(text.replace("\r\n", "\n"))
    } else {
        Cow::Borrowed(text)
    }
}

fn normalize_crlf_with_map(raw: &str) -> (String, Vec<usize>) {
    let bytes = raw.as_bytes();
    let mut norm = Vec::with_capacity(bytes.len());
    let mut map = Vec::with_capacity(bytes.len() + 1);
    let mut idx = 0usize;
    while idx < bytes.len() {
        if bytes[idx] == b'\r' && idx + 1 < bytes.len() && bytes[idx + 1] == b'\n' {
            map.push(idx);
            norm.push(b'\n');
            idx += 2;
        } else {
            map.push(idx);
            norm.push(bytes[idx]);
            idx += 1;
        }
    }
    map.push(bytes.len());
    let norm_str = String::from_utf8(norm).expect("CRLF normalization preserves UTF-8");
    (norm_str, map)
}

fn detect_default_eol(raw: &str) -> Eol {
    let bytes = raw.as_bytes();
    let mut crlf = 0usize;
    let mut lf_only = 0usize;
    for (idx, &byte) in bytes.iter().enumerate() {
        if byte == b'\n' {
            if idx > 0 && bytes[idx - 1] == b'\r' {
                crlf += 1;
            } else {
                lf_only += 1;
            }
        }
    }
    if crlf > lf_only {
        Eol::Crlf
    } else {
        Eol::Lf
    }
}

fn detect_local_span_eol(raw: &str, raw_start: usize, raw_end: usize, fallback: Eol) -> Eol {
    let bytes = raw.as_bytes();
    let mut crlf_count = 0usize;
    let mut lf_only_count = 0usize;
    for (offset, &byte) in bytes[raw_start..raw_end].iter().enumerate() {
        if byte == b'\n' {
            if offset > 0 && bytes[raw_start + offset - 1] == b'\r' {
                crlf_count += 1;
            } else {
                lf_only_count += 1;
            }
        }
    }
    match crlf_count.cmp(&lf_only_count) {
        Ordering::Greater => return Eol::Crlf,
        Ordering::Less => return Eol::Lf,
        Ordering::Equal => {}
    }

    for (offset, &byte) in bytes[raw_end..].iter().enumerate() {
        if byte == b'\n' {
            let idx = raw_end + offset;
            return if idx > 0 && bytes[idx - 1] == b'\r' {
                Eol::Crlf
            } else {
                Eol::Lf
            };
        }
    }

    for (idx, &byte) in bytes[..raw_start].iter().enumerate().rev() {
        if byte == b'\n' {
            return if idx > 0 && bytes[idx - 1] == b'\r' {
                Eol::Crlf
            } else {
                Eol::Lf
            };
        }
    }

    fallback
}

fn apply_spans_preserving_eol(
    has_bom: bool,
    raw_body: &str,
    norm_to_raw: &[usize],
    spans: &[(usize, usize)],
    norm_new: &str,
    max_file_bytes: u64,
) -> MatchOutcome {
    let fallback_eol = detect_default_eol(raw_body);
    let new_lf_count = norm_new.bytes().filter(|&byte| byte == b'\n').count();
    let mut resolved = Vec::with_capacity(spans.len());
    let bom_len = if has_bom { UTF8_BOM.len_utf8() } else { 0 };
    let mut total_bytes = Some(bom_len + raw_body.len());

    for &(norm_start, norm_end) in spans {
        let raw_start = norm_to_raw[norm_start];
        let raw_end = norm_to_raw[norm_end];
        let local_eol = detect_local_span_eol(raw_body, raw_start, raw_end, fallback_eol);
        let rep_len = match local_eol {
            Eol::Crlf => norm_new.len().checked_add(new_lf_count),
            Eol::Lf => Some(norm_new.len()),
        };
        total_bytes = total_bytes
            .and_then(|acc| acc.checked_sub(raw_end - raw_start))
            .and_then(|acc| rep_len.and_then(|len| acc.checked_add(len)));
        resolved.push((raw_start, raw_end, local_eol));
    }

    let Some(final_len) = total_bytes else {
        return MatchOutcome::TooLarge;
    };
    if final_len as u64 > max_file_bytes {
        return MatchOutcome::TooLarge;
    }

    let mut out = String::with_capacity(final_len);
    if has_bom {
        out.push(UTF8_BOM);
    }
    let mut raw_cursor = 0usize;
    for (raw_start, raw_end, local_eol) in resolved {
        out.push_str(&raw_body[raw_cursor..raw_start]);
        match local_eol {
            Eol::Crlf => {
                for segment in norm_new.split_inclusive('\n') {
                    if let Some(line) = segment.strip_suffix('\n') {
                        out.push_str(line);
                        out.push_str("\r\n");
                    } else {
                        out.push_str(segment);
                    }
                }
            }
            Eol::Lf => out.push_str(norm_new),
        }
        raw_cursor = raw_end;
    }
    out.push_str(&raw_body[raw_cursor..]);
    MatchOutcome::Applied(out)
}

fn trim_trailing_horiz_ws(line: &str) -> &str {
    line.trim_end_matches([' ', '\t'])
}

fn find_trailing_ws_matches(
    norm: &str,
    index: &LineIndex,
    start_idx: usize,
    end_idx_excl: usize,
    norm_old: &str,
) -> Vec<(usize, usize)> {
    if norm_old.trim_matches([' ', '\t', '\n']).is_empty() {
        return Vec::new();
    }
    let old_ends_with_nl = norm_old.ends_with('\n');
    let body = norm_old.strip_suffix('\n').unwrap_or(norm_old);
    let old_lines: Vec<&str> = body.split('\n').map(trim_trailing_horiz_ws).collect();
    let m = old_lines.len();
    if m == 0 || end_idx_excl.saturating_sub(start_idx) < m {
        return Vec::new();
    }
    let anchor_k = pick_anchor_index(&old_lines);
    let anchor_text = old_lines[anchor_k];

    let mut matches = Vec::new();
    let mut i = start_idx;
    while i + m <= end_idx_excl {
        if trim_trailing_horiz_ws(index.line_text(norm, i + anchor_k)) != anchor_text {
            i += 1;
            continue;
        }
        let mut all_match = true;
        for (k, &expected_line) in old_lines.iter().enumerate() {
            if k == anchor_k {
                continue;
            }
            if trim_trailing_horiz_ws(index.line_text(norm, i + k)) != expected_line {
                all_match = false;
                break;
            }
        }
        if !all_match {
            i += 1;
            continue;
        }
        if old_ends_with_nl && !index.lines[i + m - 1].has_newline {
            i += 1;
            continue;
        }
        let span_start = index.lines[i].start;
        let span_end = if old_ends_with_nl {
            index.lines[i + m - 1].end
        } else {
            index.lines[i + m - 1].content_end
        };
        matches.push((span_start, span_end));
        i += m;
    }
    matches
}

fn has_identifier_char(line: &str) -> bool {
    line.chars().any(|ch| {
        ch.is_ascii_alphanumeric()
            || ch == '_'
            || ch == '$'
            || ('\u{4e00}'..='\u{9fff}').contains(&ch)
    })
}

fn pick_anchor_index(lines: &[&str]) -> usize {
    let mut anchor_idx = 0usize;
    let mut best_score = 0usize;
    for (idx, &line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let bonus = usize::from(has_identifier_char(trimmed)) * 1000;
        let score = trimmed.len() + bonus;
        if score > best_score {
            best_score = score;
            anchor_idx = idx;
        }
    }
    anchor_idx
}

fn build_zero_match_diagnostic(
    norm: &str,
    index: &LineIndex,
    norm_old: &str,
    req: &MatchEditRequest<'_>,
) -> (String, usize) {
    let prefix = format!(
        "{}: expected {} matches, actual 0; lines: []; no files changed",
        req.relative, req.expect
    );
    let total_lines = index.lines.len();
    let has_range = req.start_line.is_some() || req.end_line.is_some();

    if has_range {
        let mut outside_lines = Vec::new();
        let mut outside_total = 0usize;
        for (offset, _) in norm.match_indices(norm_old) {
            if outside_lines.len() < MAX_REPORTED_LINES {
                outside_lines.push(index.offset_to_line(offset).to_string());
            }
            outside_total += 1;
            if outside_total > MAX_REPORTED_LINES {
                break;
            }
        }
        if outside_total > 0 {
            let range_start = req.start_line.unwrap_or(1);
            let range_end = req.end_line.unwrap_or(total_lines.max(1));
            let more = if outside_total > MAX_REPORTED_LINES {
                " (first 20)"
            } else {
                ""
            };
            return (
                format!(
                    "{prefix}\n  Exact match found outside requested lines {range_start}-{range_end} at lines: [{}]{more}.",
                    outside_lines.join(", ")
                ),
                0,
            );
        }
    }

    let file_lines: Vec<&str> = index
        .lines
        .iter()
        .map(|span| &norm[span.start..span.content_end])
        .collect();

    let mut notes = Vec::new();
    if let Some(start_line) = req.start_line
        && start_line > total_lines
    {
        let unit = if total_lines == 1 { "line" } else { "lines" };
        notes.push(format!(
            "  start_line {start_line} exceeds file length ({total_lines} {unit})."
        ));
    }

    let eff_start = req.start_line.unwrap_or(1);
    let eff_end = req.end_line.unwrap_or(total_lines).min(total_lines);
    let in_range = (has_range && total_lines > 0 && eff_start <= eff_end)
        .then_some((eff_start, eff_end));
    let out_range = if total_lines > MAX_WS_SCAN_LINES {
        let anchor_start = eff_start.clamp(1, total_lines);
        let anchor_end = eff_end.clamp(anchor_start, total_lines);
        Some((
            anchor_start
                .saturating_sub(HUGE_FILE_FALLBACK_WINDOW_RADIUS)
                .max(1),
            anchor_end
                .saturating_add(HUGE_FILE_FALLBACK_WINDOW_RADIUS)
                .min(total_lines),
        ))
    } else {
        None
    };

    let ws_hint = if has_range {
        in_range
            .and_then(|range| detect_ws_mismatch_hint(&file_lines, norm_old, Some(range), false))
            .or_else(|| detect_ws_mismatch_hint(&file_lines, norm_old, out_range, true))
    } else {
        detect_ws_mismatch_hint(&file_lines, norm_old, None, false)
    };
    if let Some(hint) = ws_hint {
        notes.push(format!("  {hint}"));
    }

    let closest = if has_range {
        in_range
            .and_then(|range| find_closest_region(&file_lines, norm_old, Some(range)))
            .or_else(|| find_closest_region(&file_lines, norm_old, out_range))
    } else {
        find_closest_region(&file_lines, norm_old, None)
    };

    let mut redacted_hits = 0usize;
    if let Some(region) = closest {
        let (snippet, hits) = render_closest_snippet(norm, &file_lines, region, req);
        redacted_hits += hits;
        notes.push(snippet);
    }

    if notes.is_empty() {
        (prefix, redacted_hits)
    } else {
        (format!("{prefix}\n{}", notes.join("\n")), redacted_hits)
    }
}

fn leading_horiz_ws(line: &str) -> &str {
    let end = line
        .bytes()
        .take_while(|&byte| byte == b' ' || byte == b'\t')
        .count();
    &line[..end]
}

fn trailing_horiz_ws(line: &str) -> &str {
    let len = line
        .bytes()
        .rev()
        .take_while(|&byte| byte == b' ' || byte == b'\t')
        .count();
    &line[line.len() - len..]
}

fn classify_ws_mismatch(
    file_lines: &[&str],
    start_idx: usize,
    raw_target_lines: &[&str],
    trimmed_target: &[&str],
) -> Vec<&'static str> {
    let mut file_tabs_target_spaces = false;
    let mut file_spaces_target_tabs = false;
    let mut mixed_tab_space = false;
    let mut indent_width_diff = false;
    let mut trailing_ws_diff = false;

    for (k, (&raw_line, &trimmed)) in raw_target_lines
        .iter()
        .zip(trimmed_target.iter())
        .enumerate()
    {
        let f_line = file_lines[start_idx + k];
        if f_line == raw_line {
            continue;
        }
        if trimmed.is_empty() {
            trailing_ws_diff = true;
            continue;
        }
        let f_lead = leading_horiz_ws(f_line);
        let t_lead = leading_horiz_ws(raw_line);
        let f_trail = trailing_horiz_ws(f_line);
        let t_trail = trailing_horiz_ws(raw_line);

        if f_lead != t_lead {
            let f_tab = f_lead.contains('\t');
            let f_space = f_lead.contains(' ');
            let t_tab = t_lead.contains('\t');
            let t_space = t_lead.contains(' ');
            if (f_tab && f_space) || (t_tab && t_space) {
                mixed_tab_space = true;
            } else if f_tab && !f_space && !t_tab && t_space {
                file_tabs_target_spaces = true;
            } else if !f_tab && f_space && t_tab && !t_space {
                file_spaces_target_tabs = true;
            } else {
                indent_width_diff = true;
            }
        }
        if f_trail != t_trail {
            trailing_ws_diff = true;
        }
    }

    let mut reasons = Vec::new();
    if mixed_tab_space || (file_tabs_target_spaces && file_spaces_target_tabs) {
        reasons.push("mixed tab/space indentation");
    } else if file_tabs_target_spaces {
        reasons.push("file uses tabs (\\t), target used spaces");
    } else if file_spaces_target_tabs {
        reasons.push("file uses spaces, target used tabs (\\t)");
    } else if indent_width_diff {
        reasons.push("indentation width mismatch");
    }
    if trailing_ws_diff {
        reasons.push("trailing horizontal whitespace mismatch");
    }
    reasons
}

fn detect_ws_mismatch_hint(
    file_lines: &[&str],
    norm_old: &str,
    range: Option<(usize, usize)>,
    outside_range: bool,
) -> Option<String> {
    if file_lines.is_empty() || norm_old.is_empty() {
        return None;
    }
    let body = norm_old.strip_suffix('\n').unwrap_or(norm_old);
    let raw_target_lines: Vec<&str> = body.split('\n').collect();
    let trimmed_target: Vec<&str> = raw_target_lines.iter().map(|line| line.trim()).collect();
    let m = raw_target_lines.len();
    if m == 0 || !trimmed_target.iter().any(|line| !line.is_empty()) {
        return None;
    }

    let (scan_start, scan_end) = match range {
        Some((start, end)) => (
            start.saturating_sub(1),
            end.min(file_lines.len()).saturating_sub(1),
        ),
        None => (0, file_lines.len() - 1),
    };
    if scan_start > scan_end {
        return None;
    }
    let scan_len = scan_end - scan_start + 1;
    if scan_len < m || scan_len > MAX_WS_SCAN_LINES {
        return None;
    }

    let trimmed_window: Vec<&str> = file_lines[scan_start..=scan_end]
        .iter()
        .map(|line| line.trim())
        .collect();
    let anchor_idx = pick_anchor_index(&trimmed_target);
    let anchor_text = trimmed_target[anchor_idx];
    let last_rel_start = scan_len - m;

    let mut comparisons = 0usize;
    let mut first_match: Option<(usize, Vec<&'static str>)> = None;
    let mut extra_matches = 0usize;
    let mut capped_extra = false;

    for rel_start in 0..=last_rel_start {
        if comparisons >= MAX_WS_COMPARISONS {
            if first_match.is_some() && extra_matches > 0 {
                capped_extra = true;
            }
            break;
        }
        comparisons += 1;
        if trimmed_window[rel_start + anchor_idx] != anchor_text {
            continue;
        }

        let mut matched = true;
        let mut hit_cap = false;
        for (k, &expected_trimmed) in trimmed_target.iter().enumerate() {
            if k == anchor_idx {
                continue;
            }
            if comparisons >= MAX_WS_COMPARISONS {
                matched = false;
                hit_cap = true;
                break;
            }
            comparisons += 1;
            if trimmed_window[rel_start + k] != expected_trimmed {
                matched = false;
                break;
            }
        }
        if hit_cap {
            if first_match.is_some() && extra_matches > 0 {
                capped_extra = true;
            }
            break;
        }
        if !matched {
            continue;
        }

        let start_idx = scan_start + rel_start;
        if first_match.is_none() {
            let reasons =
                classify_ws_mismatch(file_lines, start_idx, &raw_target_lines, &trimmed_target);
            if !reasons.is_empty() {
                first_match = Some((start_idx, reasons));
            }
        } else {
            let differs = raw_target_lines
                .iter()
                .enumerate()
                .any(|(k, &raw_line)| file_lines[start_idx + k] != raw_line);
            if !differs {
                continue;
            }
            if extra_matches >= MAX_EXTRA_WS_MATCHES {
                capped_extra = true;
                break;
            }
            extra_matches += 1;
        }
    }

    let (start_idx, reasons) = first_match?;
    let start_ln = start_idx + 1;
    let end_ln = start_idx + m;
    let loc = if start_ln == end_ln {
        format!("L{start_ln}")
    } else {
        format!("L{start_ln}-L{end_ln}")
    };
    let more_suffix = if extra_matches > 0 {
        let plus = if capped_extra { "+" } else { "" };
        format!(" (+{extra_matches}{plus} more)")
    } else {
        String::new()
    };
    let scope_prefix = if outside_range { " outside range" } else { "" };
    Some(format!(
        "Whitespace mismatch{scope_prefix} at {loc}{more_suffix}: {}.",
        reasons.join("; ")
    ))
}

fn extract_line_tokens(trimmed: &str) -> Vec<&str> {
    let mut tokens = Vec::new();
    let mut chars = trimmed.char_indices().peekable();
    while let Some((start, ch)) = chars.next() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '$' {
            let mut end = start + ch.len_utf8();
            let mut count = 1usize;
            while let Some(&(idx, next_ch)) = chars.peek() {
                if next_ch.is_ascii_alphanumeric() || next_ch == '_' || next_ch == '$' {
                    end = idx + next_ch.len_utf8();
                    count += 1;
                    chars.next();
                } else {
                    break;
                }
            }
            if count >= 3 {
                tokens.push(&trimmed[start..end]);
            }
        } else if ('\u{4e00}'..='\u{9fff}').contains(&ch) {
            let mut end = start + ch.len_utf8();
            let mut count = 1usize;
            while let Some(&(idx, next_ch)) = chars.peek() {
                if ('\u{4e00}'..='\u{9fff}').contains(&next_ch) {
                    end = idx + next_ch.len_utf8();
                    count += 1;
                    chars.next();
                } else {
                    break;
                }
            }
            if count >= 2 {
                tokens.push(&trimmed[start..end]);
            }
        }
    }
    if !tokens.is_empty() {
        return tokens;
    }
    trimmed
        .split_whitespace()
        .filter(|part| part.chars().count() >= 2)
        .collect()
}

struct HunkAnchor<'a> {
    text: &'a str,
    idx: usize,
    tokens: HashSet<&'a str>,
}

fn find_closest_region(
    file_lines: &[&str],
    norm_old: &str,
    range: Option<(usize, usize)>,
) -> Option<ClosestRegion> {
    if file_lines.is_empty() {
        return None;
    }
    let (scan_start, scan_end) = match range {
        Some((start, end)) => (
            start.saturating_sub(1),
            end.min(file_lines.len()).saturating_sub(1),
        ),
        None => (0, file_lines.len() - 1),
    };
    if scan_start > scan_end {
        return None;
    }
    let scan_len = scan_end - scan_start + 1;
    if scan_len > MAX_WS_SCAN_LINES {
        return None;
    }

    let target_lines: Vec<&str> = norm_old
        .split('\n')
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    if target_lines.is_empty() {
        return None;
    }

    let first_anchor = target_lines
        .iter()
        .position(|line| line.len() >= 6)
        .unwrap_or(0);
    let mut longest_anchor = 0usize;
    for (idx, line) in target_lines.iter().enumerate().skip(1) {
        if line.len() > target_lines[longest_anchor].len() {
            longest_anchor = idx;
        }
    }
    let last_anchor = target_lines.len() - 1;

    let mut anchor_indices = BTreeSet::new();
    anchor_indices.insert(first_anchor);
    anchor_indices.insert(longest_anchor);
    if target_lines[last_anchor].len() >= 8 {
        anchor_indices.insert(last_anchor);
    }

    let anchors: Vec<HunkAnchor<'_>> = anchor_indices
        .iter()
        .map(|&idx| HunkAnchor {
            text: target_lines[idx],
            idx,
            tokens: extract_line_tokens(target_lines[idx]).into_iter().collect(),
        })
        .collect();
    let target_token_sets: Vec<HashSet<&str>> = target_lines
        .iter()
        .map(|line| extract_line_tokens(line).into_iter().collect())
        .collect();

    let window_len = target_lines.len().min(10);
    let mut score_indices: Vec<usize> = (0..window_len).collect();
    for &idx in &anchor_indices {
        if idx >= window_len {
            score_indices.push(idx);
        }
    }

    let trimmed_window: Vec<&str> = file_lines[scan_start..=scan_end]
        .iter()
        .map(|line| line.trim())
        .collect();

    let score_candidate = |cand_start: usize| -> f64 {
        let mut total = 0.0f64;
        for &k in &score_indices {
            let f_idx = cand_start + k;
            if f_idx > scan_end {
                continue;
            }
            let f_line = trimmed_window[f_idx - scan_start];
            let t_line = target_lines[k];
            if f_line.is_empty() || t_line.is_empty() {
                continue;
            }
            let t_tokens = &target_token_sets[k];
            let is_high_entropy = t_line.len() >= 12 && t_tokens.len() >= 2;
            if f_line == t_line {
                total += if is_high_entropy {
                    8.0 + (t_line.len() as f64 / 14.0).min(6.0)
                } else {
                    4.0
                };
            } else if t_line.len() >= 8 && (f_line.contains(t_line) || t_line.contains(f_line)) {
                total += if is_high_entropy { 6.0 } else { 3.5 };
            } else if !t_tokens.is_empty() {
                let line_tokens: HashSet<&str> = extract_line_tokens(f_line).into_iter().collect();
                let hits = line_tokens
                    .iter()
                    .filter(|tok| t_tokens.contains(**tok))
                    .count();
                if hits >= 2 || (hits >= 1 && t_tokens.len() <= 2 && hits == t_tokens.len()) {
                    let weight = if is_high_entropy { 4.5 } else { 3.0 };
                    total += weight * (hits as f64 / t_tokens.len() as f64);
                }
            }
        }
        total
    };

    let mut evaluated_starts = HashSet::new();
    let mut best_start: Option<usize> = None;
    let mut best_score = 0.0f64;

    for (rel_i, &line) in trimmed_window.iter().enumerate() {
        if evaluated_starts.len() >= MAX_CLOSEST_EVALUATIONS {
            break;
        }
        if line.is_empty() {
            continue;
        }
        let abs_i = scan_start + rel_i;
        for anchor in &anchors {
            if !line_matches_anchor(line, anchor) {
                continue;
            }
            let cand_start = abs_i.saturating_sub(anchor.idx).clamp(scan_start, scan_end);
            if !evaluated_starts.insert(cand_start) {
                continue;
            }
            let score = score_candidate(cand_start);
            if score > best_score {
                best_score = score;
                best_start = Some(cand_start);
            }
            if evaluated_starts.len() >= MAX_CLOSEST_EVALUATIONS {
                break;
            }
        }
    }

    let best_idx = best_start.filter(|_| best_score >= 2.5)?;
    let best_line = best_idx + 1;
    let span = target_lines.len().clamp(4, 8);
    let from = best_line.saturating_sub(2).max(1);
    let to = file_lines
        .len()
        .min(from + MAX_SNIPPET_LINES - 1)
        .min(best_line + span + 2);
    Some(ClosestRegion {
        best_line,
        from,
        to,
    })
}

fn line_matches_anchor(line: &str, anchor: &HunkAnchor<'_>) -> bool {
    if line == anchor.text {
        return true;
    }
    if anchor.text.len() >= 8 && (line.contains(anchor.text) || anchor.text.contains(line)) {
        return true;
    }
    if anchor.tokens.is_empty() {
        return false;
    }
    let line_tokens: HashSet<&str> = extract_line_tokens(line).into_iter().collect();
    let hits = line_tokens
        .iter()
        .filter(|tok| anchor.tokens.contains(**tok))
        .count();
    hits >= 2 || (hits >= 1 && anchor.tokens.len() <= 2 && hits == anchor.tokens.len())
}

fn render_closest_snippet(
    norm: &str,
    file_lines: &[&str],
    region: ClosestRegion,
    req: &MatchEditRequest<'_>,
) -> (String, usize) {
    let (redacted_lines, hits): (Vec<String>, usize) = if norm.contains("PRIVATE KEY-----") {
        let (redacted_all, hits) = req.redactor.redact_counted(req.text_kind, norm);
        let lines = redacted_all
            .split('\n')
            .skip(region.from - 1)
            .take(region.to - region.from + 1)
            .map(str::to_owned)
            .collect();
        (lines, hits)
    } else {
        let raw = file_lines[(region.from - 1)..region.to].join("\n");
        let (redacted_raw, hits) = req.redactor.redact_counted(req.text_kind, &raw);
        let lines = redacted_raw.split('\n').map(str::to_owned).collect();
        (lines, hits)
    };

    let mut out = format!(
        "  Closest match near line {} (lines {}-{}):",
        region.best_line, region.from, region.to
    );
    for (offset, line_text) in redacted_lines.iter().enumerate() {
        let ln = region.from + offset;
        let prefix = format!("    {ln}: ");
        let budget = MAX_SNIPPET_LINE_CHARS.saturating_sub(prefix.len());
        let clipped = truncate_line_chars(line_text, budget);
        out.push('\n');
        out.push_str(&prefix);
        out.push_str(&clipped);
    }
    (out, hits)
}

fn truncate_line_chars(line: &str, max_chars: usize) -> Cow<'_, str> {
    if line.char_indices().nth(max_chars).is_none() {
        return Cow::Borrowed(line);
    }
    let keep = max_chars.saturating_sub(3);
    let cut = line
        .char_indices()
        .nth(keep)
        .map_or(line.len(), |(idx, _)| idx);
    Cow::Owned(format!("{}...", &line[..cut]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::redact::RedactionConfig;

    fn test_redactor() -> Redactor {
        Redactor::new(&RedactionConfig::default(), None).unwrap()
    }

    #[test]
    fn mixed_eol_and_bom_preserved_on_exact_match() {
        let redactor = test_redactor();
        let content = "\u{FEFF}first\r\nsecond\nthird\r\n";
        let outcome = apply_edit(&MatchEditRequest {
            content,
            old_str: "first",
            new_str: "one\ntwo",
            expect: 1,
            start_line: None,
            end_line: None,
            max_file_bytes: 1024 * 1024,
            relative: "sample.txt",
            text_kind: TextKind::Source,
            redactor: &redactor,
        });
        let MatchOutcome::Applied(updated) = outcome else {
            panic!("expected match");
        };
        assert_eq!(updated, "\u{FEFF}one\r\ntwo\r\nsecond\nthird\r\n");
    }

    #[test]
    fn huge_file_skips_expensive_ws_and_closest_scans() {
        let redactor = test_redactor();
        let content = "alpha\n".repeat(MAX_WS_SCAN_LINES + 5);
        let outcome = apply_edit(&MatchEditRequest {
            content: &content,
            old_str: "nonexistent_target_line",
            new_str: "replacement",
            expect: 1,
            start_line: None,
            end_line: None,
            max_file_bytes: 8 * 1024 * 1024,
            relative: "big.txt",
            text_kind: TextKind::Source,
            redactor: &redactor,
        });
        let MatchOutcome::Mismatch { message, .. } = outcome else {
            panic!("expected mismatch");
        };
        assert_eq!(
            message,
            "big.txt: expected 1 matches, actual 0; lines: []; no files changed"
        );
    }
}
