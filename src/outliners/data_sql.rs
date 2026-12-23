//! Pure-Rust O(N) outliners for Markdown/MDX, JSON, YAML, and SQL.

use std::sync::LazyLock;

use regex::Regex;

use super::{OutlineEntry, collapse_whitespace};

pub(crate) fn extract_markdown(lines: &[&str]) -> Vec<OutlineEntry> {
    static FENCE_CLOSE_RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^(`{3,}|~{3,})\s*$").expect("md close fence regex"));
    static FENCE_OPEN_RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^(`{3,}|~{3,})(.*)$").expect("md open fence regex"));
    static HEADING_RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^(#{1,6})\s+(.+?)\s*#*$").expect("md heading regex"));

    struct MdHeading {
        level: usize,
        text: String,
        line: usize,
    }

    let mut headings: Vec<MdHeading> = Vec::new();
    let mut active_fence_byte: Option<u8> = None;
    let mut active_fence_len = 0usize;

    for (i, &line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if let Some(fence_byte) = active_fence_byte {
            if let Some(caps) = FENCE_CLOSE_RE.captures(trimmed) {
                let marker = &caps[1];
                if marker.as_bytes()[0] == fence_byte && marker.len() >= active_fence_len {
                    active_fence_byte = None;
                    active_fence_len = 0;
                }
            }
            continue;
        }
        if let Some(caps) = FENCE_OPEN_RE.captures(trimmed) {
            let marker = &caps[1];
            let info = &caps[2];
            if marker.as_bytes()[0] != b'`' || !info.contains('`') {
                active_fence_byte = Some(marker.as_bytes()[0]);
                active_fence_len = marker.len();
                continue;
            }
        }
        if let Some(caps) = HEADING_RE.captures(line) {
            headings.push(MdHeading {
                level: caps[1].len(),
                text: caps[2].trim().to_owned(),
                line: i + 1,
            });
        }
    }

    headings
        .iter()
        .enumerate()
        .map(|(idx, heading)| {
            let mut end_line = lines.len();
            for next in headings.iter().skip(idx + 1) {
                if next.level <= heading.level {
                    end_line = next.line.saturating_sub(1);
                    break;
                }
            }
            OutlineEntry {
                kind: format!("h{}", heading.level),
                name: heading.text.clone(),
                start_line: heading.line,
                end_line: heading.line.max(end_line),
                depth: heading.level.saturating_sub(1).min(2),
                detail: None,
            }
        })
        .collect()
}

pub(crate) fn extract_json(lines: &[&str]) -> Vec<OutlineEntry> {
    let mut symbols: Vec<OutlineEntry> = Vec::new();
    let mut stack: Vec<u8> = Vec::new();
    let mut active_sym_idx: Option<usize> = None;
    let mut in_string = false;
    let mut escape = false;

    for (i, &line) in lines.iter().enumerate() {
        let bytes = line.as_bytes();
        let mut c = 0usize;
        while c < bytes.len() {
            let ch = bytes[c];
            if escape {
                escape = false;
                c += 1;
                continue;
            }
            if in_string {
                if ch == b'\\' {
                    escape = true;
                } else if ch == b'"' {
                    in_string = false;
                }
                c += 1;
                continue;
            }
            if ch == b'/' && bytes.get(c + 1) == Some(&b'/') {
                break;
            }
            if ch == b'"' {
                if stack.len() == 1 && stack[0] == b'{' {
                    let mut end_quote = c + 1;
                    let mut str_esc = false;
                    while end_quote < bytes.len() {
                        let sc = bytes[end_quote];
                        if str_esc {
                            str_esc = false;
                        } else if sc == b'\\' {
                            str_esc = true;
                        } else if sc == b'"' {
                            break;
                        }
                        end_quote += 1;
                    }
                    if end_quote < bytes.len() {
                        let key_name = &line[c + 1..end_quote];
                        let mut colon_idx = end_quote + 1;
                        while colon_idx < bytes.len() && bytes[colon_idx].is_ascii_whitespace() {
                            colon_idx += 1;
                        }
                        if bytes.get(colon_idx) == Some(&b':') {
                            if let Some(prev_idx) = active_sym_idx {
                                let start = symbols[prev_idx].start_line;
                                symbols[prev_idx].end_line = start.max(i);
                            }
                            active_sym_idx = Some(symbols.len());
                            symbols.push(OutlineEntry {
                                kind: "key".to_owned(),
                                name: key_name.to_owned(),
                                start_line: i + 1,
                                end_line: i + 1,
                                depth: 0,
                                detail: None,
                            });
                            c = colon_idx + 1;
                            continue;
                        }
                    }
                }
                in_string = true;
                c += 1;
                continue;
            }
            match ch {
                b'{' | b'[' => {
                    stack.push(ch);
                    if stack.len() == 1 {
                        active_sym_idx = None;
                    }
                }
                b'}' | b']' => {
                    if stack.len() == 1
                        && let Some(prev_idx) = active_sym_idx
                    {
                        let start = symbols[prev_idx].start_line;
                        let target = if i + 1 > start { i } else { i + 1 };
                        symbols[prev_idx].end_line = start.max(target);
                        active_sym_idx = None;
                    }
                    stack.pop();
                }
                b',' if stack.len() == 1 => {
                    if let Some(prev_idx) = active_sym_idx {
                        symbols[prev_idx].end_line = i + 1;
                        active_sym_idx = None;
                    }
                }
                _ => {}
            }
            c += 1;
        }
    }

    if let Some(prev_idx) = active_sym_idx {
        let start = symbols[prev_idx].start_line;
        symbols[prev_idx].end_line = start.max(lines.len());
    }
    symbols
}

fn is_yaml_section_parent(key: &str) -> bool {
    matches!(
        key,
        "jobs"
            | "services"
            | "packages"
            | "paths"
            | "components"
            | "environments"
            | "workflows"
            | "stages"
            | "pipelines"
            | "containers"
            | "volumes"
            | "networks"
            | "resources"
            | "definitions"
            | "schemas"
            | "scripts"
            | "tasks"
            | "targets"
            | "profiles"
            | "spec"
    )
}

fn scan_yaml_flow_from(
    bytes: &[u8],
    start_col: usize,
    initial_can_open: bool,
    flow_depth: &mut usize,
    multi_quote: &mut Option<u8>,
) {
    let mut line_quote: Option<u8> = None;
    let mut can_open = initial_can_open;
    let mut c = start_col;
    while c < bytes.len() {
        let ch = bytes[c];
        if let Some(lq) = line_quote {
            if lq == b'"' && ch == b'\\' {
                c += 2;
                continue;
            }
            if lq == b'\'' && ch == b'\'' && bytes.get(c + 1) == Some(&b'\'') {
                c += 2;
                continue;
            }
            if ch == lq {
                line_quote = None;
                can_open = false;
            }
            c += 1;
            continue;
        }
        if ch == b' ' || ch == b'\t' {
            c += 1;
            continue;
        }
        if ch == b'#' && (c == 0 || bytes[c - 1].is_ascii_whitespace()) {
            break;
        }
        if can_open && (ch == b'"' || ch == b'\'') {
            line_quote = Some(ch);
            can_open = false;
            c += 1;
            continue;
        }
        if can_open && (ch == b'{' || ch == b'[') {
            *flow_depth += 1;
            can_open = true;
            c += 1;
            continue;
        }
        if ch == b'}' || ch == b']' {
            *flow_depth = flow_depth.saturating_sub(1);
            can_open = false;
            if *flow_depth == 0 {
                break;
            }
            c += 1;
            continue;
        }
        if ch == b',' {
            can_open = true;
            c += 1;
            continue;
        }
        if ch == b':' {
            let next = bytes.get(c + 1).copied();
            if next.is_none_or(|b| b.is_ascii_whitespace() || matches!(b, b',' | b'}' | b']')) {
                can_open = true;
                c += 1;
                continue;
            }
        }
        can_open = false;
        c += 1;
    }
    if let Some(lq) = line_quote {
        *multi_quote = Some(lq);
    }
}

fn scan_yaml_value_boundary(
    value_text: &str,
    flow_depth: &mut usize,
    multi_quote: &mut Option<u8>,
) {
    let bytes = value_text.as_bytes();
    let len = bytes.len();
    let mut c = 0usize;
    while c < len {
        while c < len && matches!(bytes[c], b' ' | b'\t') {
            c += 1;
        }
        if c >= len {
            return;
        }
        let ch = bytes[c];
        if ch == b'!' || ch == b'&' {
            while c < len && !matches!(bytes[c], b' ' | b'\t') {
                c += 1;
            }
            continue;
        }
        if ch == b'#' {
            return;
        }
        if ch == b'"' || ch == b'\'' {
            let q = ch;
            c += 1;
            while c < len {
                if q == b'"' && bytes[c] == b'\\' {
                    c += 2;
                    continue;
                }
                if q == b'\'' && bytes[c] == b'\'' && bytes.get(c + 1) == Some(&b'\'') {
                    c += 2;
                    continue;
                }
                if bytes[c] == q {
                    return;
                }
                c += 1;
            }
            *multi_quote = Some(q);
            return;
        }
        if ch == b'{' || ch == b'[' {
            *flow_depth += 1;
            scan_yaml_flow_from(bytes, c + 1, true, flow_depth, multi_quote);
            return;
        }
        return;
    }
}

pub(crate) fn extract_yaml(lines: &[&str]) -> Vec<OutlineEntry> {
    static YAML_KEY_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r#"^(?:"((?:[^"\\]|\\.)+)"|'((?:[^']|'')+)'|([A-Za-z0-9_./{}-]+))\s*:(?:\s*(?:#.*)?$|\s+((?s:.*)))$"#,
        )
        .expect("yaml key regex")
    });
    static BLOCK_SCALAR_TAIL_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^(?:(?:![^\s]+|&[^\s]+)\s+)*[|>](?:[+-]|\d+[+-]?|[+-]\d+)?(?:\s+#.*|\s*)$")
            .expect("yaml block scalar regex")
    });
    static DOC_BOUNDARY_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^(?:---|\.\.\.)(?:\s+#.*|\s*)$").expect("yaml doc boundary regex")
    });

    struct YamlRawEntry {
        line_num: usize,
        indent: usize,
        key_name: String,
        has_inline_scalar_value: bool,
        is_doc_boundary: bool,
    }

    let mut raw_entries: Vec<YamlRawEntry> = Vec::new();
    let mut block_scalar_base_indent: Option<usize> = None;
    let mut flow_depth = 0usize;
    let mut multi_quote: Option<u8> = None;
    let mut seq_item_indent: Option<usize> = None;

    for (i, &line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        let bytes = line.as_bytes();
        let mut indent = 0usize;
        let mut ws_chars = 0usize;
        for &b in bytes {
            match b {
                b' ' => {
                    indent += 1;
                    ws_chars += 1;
                }
                b'\t' => {
                    indent += 2;
                    ws_chars += 1;
                }
                _ => break,
            }
        }

        if let Some(base_indent) = block_scalar_base_indent {
            if trimmed.is_empty() || indent > base_indent {
                continue;
            }
            block_scalar_base_indent = None;
        }

        if let Some(mq) = multi_quote {
            let mut resume_col: Option<usize> = None;
            let mut c = 0usize;
            while c < bytes.len() {
                if mq == b'"' && bytes[c] == b'\\' {
                    c += 2;
                    continue;
                }
                if mq == b'\'' && bytes[c] == b'\'' && bytes.get(c + 1) == Some(&b'\'') {
                    c += 2;
                    continue;
                }
                if bytes[c] == mq {
                    multi_quote = None;
                    resume_col = Some(c + 1);
                    break;
                }
                c += 1;
            }
            if multi_quote.is_none()
                && let Some(col) = resume_col
                && flow_depth > 0
            {
                scan_yaml_flow_from(bytes, col, false, &mut flow_depth, &mut multi_quote);
            }
            continue;
        }

        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        if indent == 0 && DOC_BOUNDARY_RE.is_match(trimmed) {
            raw_entries.push(YamlRawEntry {
                line_num: i + 1,
                indent: 0,
                key_name: String::new(),
                has_inline_scalar_value: false,
                is_doc_boundary: true,
            });
            flow_depth = 0;
            seq_item_indent = None;
            continue;
        }

        let after_indent = &line[ws_chars..];
        if flow_depth > 0 {
            scan_yaml_flow_from(bytes, ws_chars, true, &mut flow_depth, &mut multi_quote);
            continue;
        }

        let is_seq_item = after_indent == "-"
            || after_indent
                .strip_prefix('-')
                .is_some_and(|rest| rest.starts_with([' ', '\t']));
        if is_seq_item {
            if seq_item_indent.is_none_or(|prev| indent < prev) {
                seq_item_indent = Some(indent);
            }
            let seq_rest = after_indent[1..].trim_start();
            if BLOCK_SCALAR_TAIL_RE.is_match(seq_rest) {
                block_scalar_base_indent = Some(indent);
                continue;
            }
            if let Some(caps) = YAML_KEY_RE.captures(seq_rest) {
                let seq_tail = caps.get(4).map_or("", |m| m.as_str()).trim();
                if BLOCK_SCALAR_TAIL_RE.is_match(seq_tail) {
                    block_scalar_base_indent = Some(indent);
                    continue;
                }
                scan_yaml_value_boundary(seq_tail, &mut flow_depth, &mut multi_quote);
            } else {
                scan_yaml_value_boundary(seq_rest, &mut flow_depth, &mut multi_quote);
            }
            continue;
        }

        if seq_item_indent.is_some_and(|si| indent <= si) {
            seq_item_indent = None;
        }
        let inside_seq_item = seq_item_indent.is_some_and(|si| indent > si);

        if let Some(caps) = YAML_KEY_RE.captures(after_indent) {
            let matched_key = caps
                .get(1)
                .or_else(|| caps.get(2))
                .or_else(|| caps.get(3))
                .map_or("", |m| m.as_str());
            let inline_tail = caps.get(4).map_or("", |m| m.as_str()).trim();

            if !matched_key.is_empty() && BLOCK_SCALAR_TAIL_RE.is_match(inline_tail) {
                if !inside_seq_item {
                    raw_entries.push(YamlRawEntry {
                        line_num: i + 1,
                        indent,
                        key_name: matched_key.to_owned(),
                        has_inline_scalar_value: true,
                        is_doc_boundary: false,
                    });
                }
                block_scalar_base_indent = Some(indent);
                continue;
            }

            if !matched_key.is_empty() {
                scan_yaml_value_boundary(inline_tail, &mut flow_depth, &mut multi_quote);
                if !inside_seq_item {
                    raw_entries.push(YamlRawEntry {
                        line_num: i + 1,
                        indent,
                        key_name: matched_key.to_owned(),
                        has_inline_scalar_value: !inline_tail.is_empty()
                            && !inline_tail.starts_with('#'),
                        is_doc_boundary: false,
                    });
                }
            }
        } else {
            scan_yaml_value_boundary(after_indent, &mut flow_depth, &mut multi_quote);
        }
    }

    let trim_trailing_blank = |start_line: usize, raw_end_line: usize| -> usize {
        let mut end = raw_end_line;
        while end > start_line && lines.get(end - 1).is_none_or(|l| l.trim().is_empty()) {
            end -= 1;
        }
        start_line.max(end)
    };

    let top_indices: Vec<usize> = raw_entries
        .iter()
        .enumerate()
        .filter_map(|(idx, e)| (e.indent == 0).then_some(idx))
        .collect();

    let mut symbols = Vec::new();
    for (t, &raw_idx) in top_indices.iter().enumerate() {
        let entry = &raw_entries[raw_idx];
        if entry.is_doc_boundary {
            continue;
        }
        let next_top_raw_idx = top_indices.get(t + 1).copied();
        let raw_bound = next_top_raw_idx
            .map_or(lines.len(), |n| raw_entries[n].line_num.saturating_sub(1));
        let parent_end_line = trim_trailing_blank(entry.line_num, raw_bound);

        symbols.push(OutlineEntry {
            kind: "key".to_owned(),
            name: entry.key_name.clone(),
            start_line: entry.line_num,
            end_line: parent_end_line,
            depth: 0,
            detail: None,
        });

        if !entry.has_inline_scalar_value {
            let slice_end = next_top_raw_idx.unwrap_or(raw_entries.len());
            let mut child_indent = usize::MAX;
            for cand in &raw_entries[raw_idx + 1..slice_end] {
                if cand.indent > 0 && cand.indent < child_indent {
                    child_indent = cand.indent;
                }
            }
            if child_indent < usize::MAX {
                let children: Vec<&YamlRawEntry> = raw_entries[raw_idx + 1..slice_end]
                    .iter()
                    .filter(|c| c.indent == child_indent)
                    .collect();
                let parent_span = parent_end_line.saturating_sub(entry.line_num);
                let should_expand = children.len() >= 2
                    || (children.len() == 1
                        && parent_span >= 3
                        && (is_yaml_section_parent(&entry.key_name) || parent_span >= 6));
                if should_expand {
                    for (c_idx, child) in children.iter().enumerate() {
                        let raw_child_end = children
                            .get(c_idx + 1)
                            .map_or(parent_end_line, |next| next.line_num.saturating_sub(1));
                        symbols.push(OutlineEntry {
                            kind: "section".to_owned(),
                            name: format!("{}.{}", entry.key_name, child.key_name),
                            start_line: child.line_num,
                            end_line: trim_trailing_blank(child.line_num, raw_child_end),
                            depth: 1,
                            detail: None,
                        });
                    }
                }
            }
        }
    }

    symbols
}

const MAX_SQL_HEADER_LINE_CHARS: usize = 512;

fn is_sql_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}

fn is_sql_ident_start_byte(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

fn matches_sql_keyword_at(bytes: &[u8], col: usize, kw_upper: &[u8]) -> bool {
    let len = kw_upper.len();
    if col + len > bytes.len() {
        return false;
    }
    if !bytes[col..col + len].eq_ignore_ascii_case(kw_upper) {
        return false;
    }
    bytes.get(col + len).is_none_or(|&b| !is_sql_ident_byte(b))
}

fn strip_sql_comments_for_header(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0usize;
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        let ch = bytes[i];
        let next = bytes.get(i + 1).copied();
        if let Some(q) = quote {
            if ch == q && next == Some(q) {
                out.push(ch as char);
                out.push(ch as char);
                i += 2;
                continue;
            }
            if ch == q {
                quote = None;
            }
            if ch < 0x80 {
                out.push(ch as char);
                i += 1;
            } else {
                let c = raw[i..].chars().next().unwrap_or(' ');
                out.push(c);
                i += c.len_utf8();
            }
            continue;
        }
        if ch == b'-' && next == Some(b'-') {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            out.push(' ');
            continue;
        }
        if ch == b'/' && next == Some(b'*') {
            i += 2;
            while i < bytes.len() && !(bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/')) {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            out.push(' ');
            continue;
        }
        if matches!(ch, b'\'' | b'"' | b'`') {
            quote = Some(ch);
        }
        if ch < 0x80 {
            out.push(ch as char);
            i += 1;
        } else {
            let c = raw[i..].chars().next().unwrap_or(' ');
            out.push(c);
            i += c.len_utf8();
        }
    }
    out
}

fn extract_sql_qualified_name(rest: &str) -> Option<String> {
    let bytes = rest.as_bytes();
    let len = bytes.len();
    let mut parts: Vec<String> = Vec::new();
    let mut i = 0usize;

    while i < len && parts.len() < 3 {
        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= len {
            break;
        }
        let ch = bytes[i];
        if ch == b'"' || ch == b'`' {
            i += 1;
            let mut buf = String::new();
            while i < len {
                if bytes[i] == ch && bytes.get(i + 1) == Some(&ch) {
                    buf.push(ch as char);
                    i += 2;
                    continue;
                }
                if bytes[i] == ch {
                    i += 1;
                    break;
                }
                if bytes[i] < 0x80 {
                    buf.push(bytes[i] as char);
                    i += 1;
                } else {
                    let c = rest[i..].chars().next()?;
                    buf.push(c);
                    i += c.len_utf8();
                }
            }
            if buf.is_empty() {
                break;
            }
            parts.push(buf);
        } else if ch == b'[' {
            i += 1;
            let start = i;
            while i < len && bytes[i] != b']' {
                i += 1;
            }
            let buf = rest[start..i].trim();
            if bytes.get(i) == Some(&b']') {
                i += 1;
            }
            if buf.is_empty() {
                break;
            }
            parts.push(buf.to_owned());
        } else if is_sql_ident_start_byte(ch) {
            let start = i;
            i += 1;
            while i < len && is_sql_ident_byte(bytes[i]) {
                i += 1;
            }
            parts.push(rest[start..i].to_owned());
        } else {
            break;
        }

        let mut k = i;
        while k < len && bytes[k].is_ascii_whitespace() {
            k += 1;
        }
        if bytes.get(k) == Some(&b'.') {
            i = k + 1;
        } else {
            break;
        }
    }

    (!parts.is_empty()).then(|| parts.join("."))
}

fn parse_sql_ddl_header(raw_header: &str) -> Option<(String, String)> {
    static CREATE_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"(?i)^CREATE\s+(?:(?:OR\s+REPLACE|GLOBAL|LOCAL|TEMP(?:ORARY)?|UNLOGGED|EXTERNAL|VIRTUAL|MATERIALIZED|UNIQUE|FULLTEXT|SPATIAL|CLUSTERED|NONCLUSTERED|TRANSIENT|SECURE)\s+)*(TABLE|VIEW|INDEX|FUNCTION|PROCEDURE|TRIGGER|TYPE|SCHEMA|SEQUENCE)\b\s*(.*)$",
        )
        .expect("sql create regex")
    });
    static ALTER_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)^ALTER\s+(?:FOREIGN\s+)?TABLE\b\s*(.*)$").expect("sql alter regex")
    });
    static CONCURRENTLY_RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?i)^CONCURRENTLY\b\s*").expect("sql concurrently regex"));
    static IF_NOT_EXISTS_RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?i)^IF\s+NOT\s+EXISTS\b\s*").expect("sql if not exists"));
    static AUTHORIZATION_RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?i)^AUTHORIZATION\b\s*").expect("sql authorization"));
    static ON_PREFIX_RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?i)^ON\b\s+").expect("sql on prefix"));
    static IF_EXISTS_RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?i)^IF\s+EXISTS\b\s*").expect("sql if exists"));
    static ONLY_RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?i)^ONLY\b\s*").expect("sql only"));

    let stripped = strip_sql_comments_for_header(raw_header);
    let cleaned = collapse_whitespace(&stripped);

    if let Some(caps) = CREATE_RE.captures(&cleaned) {
        let kind = caps[1].to_ascii_lowercase();
        let mut rest = caps[2].trim_start();
        for _ in 0..3 {
            let prev = rest;
            if let Some(m) = CONCURRENTLY_RE.find(rest) {
                rest = &rest[m.end()..];
            }
            if let Some(m) = IF_NOT_EXISTS_RE.find(rest) {
                rest = &rest[m.end()..];
            }
            if kind == "schema"
                && let Some(m) = AUTHORIZATION_RE.find(rest)
            {
                rest = &rest[m.end()..];
            }
            if rest == prev {
                break;
            }
        }
        if kind == "index"
            && let Some(m) = ON_PREFIX_RE.find(rest)
        {
            return extract_sql_qualified_name(&rest[m.end()..])
                .map(|tbl| (kind, format!("on {tbl}")));
        }
        return extract_sql_qualified_name(rest).map(|name| (kind, name));
    }

    if let Some(caps) = ALTER_RE.captures(&cleaned) {
        let mut rest = caps[1].trim_start();
        for _ in 0..2 {
            let prev = rest;
            if let Some(m) = IF_EXISTS_RE.find(rest) {
                rest = &rest[m.end()..];
            }
            if let Some(m) = ONLY_RE.find(rest) {
                rest = &rest[m.end()..];
            }
            if rest == prev {
                break;
            }
        }
        return extract_sql_qualified_name(rest).map(|name| ("alter".to_owned(), name));
    }

    None
}

fn prefix_by_chars(s: &str, max_chars: usize) -> &str {
    match s.char_indices().nth(max_chars) {
        Some((idx, _)) => &s[..idx],
        None => s,
    }
}

pub(crate) fn extract_sql(lines: &[&str]) -> Vec<OutlineEntry> {
    static GO_TAIL_RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^\s*(?:--.*)?$").expect("sql go tail regex"));
    static DOLLAR_TAG_RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^\$(?:[A-Za-z_][A-Za-z0-9_]*)?\$").expect("sql dollar tag"));
    static BEGIN_TX_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)^\s*(?:TRANSACTION\b|WORK\b)?\s*;").expect("sql begin tx")
    });
    static END_CASE_RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?i)^\s+CASE\b").expect("sql end case"));
    static END_CONTROL_RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?i)^\s+(?:IF|LOOP|WHILE|REPEAT)\b").expect("sql end ctrl"));

    let mut symbols: Vec<OutlineEntry> = Vec::new();
    let mut in_block_comment = false;
    let mut dollar_tag: Option<String> = None;
    let mut in_single_quote = false;
    let mut single_quote_backslash = false;
    let mut in_double_quote = false;
    let mut in_backtick = false;
    let mut paren_depth = 0usize;
    let mut begin_depth = 0usize;
    let mut case_depth = 0usize;
    let mut at_statement_start = true;
    let mut active_sym_idx: Option<usize> = None;
    let mut last_code_line = 1usize;

    for (i, &line) in lines.iter().enumerate() {
        let bytes = line.as_bytes();
        let len = bytes.len();
        let mut col = 0usize;
        let mut seen_code_on_line = false;

        while col < len {
            let ch = bytes[col];
            let next = bytes.get(col + 1).copied();

            if in_block_comment {
                if ch == b'*' && next == Some(b'/') {
                    in_block_comment = false;
                    col += 2;
                } else {
                    col += 1;
                }
                continue;
            }

            if let Some(tag_len) = dollar_tag
                .as_deref()
                .filter(|tag| ch == b'$' && bytes[col..].starts_with(tag.as_bytes()))
                .map(str::len)
            {
                col += tag_len;
                dollar_tag = None;
                last_code_line = i + 1;
                seen_code_on_line = true;
                continue;
            }
            if dollar_tag.is_some() {
                col += 1;
                continue;
            }

            if in_single_quote {
                if single_quote_backslash && ch == b'\\' {
                    col += 2;
                    continue;
                }
                if ch == b'\'' && next == Some(b'\'') {
                    col += 2;
                    continue;
                }
                if ch == b'\'' {
                    in_single_quote = false;
                    single_quote_backslash = false;
                    last_code_line = i + 1;
                }
                col += 1;
                continue;
            }

            if in_double_quote {
                if ch == b'"' && next == Some(b'"') {
                    col += 2;
                    continue;
                }
                if ch == b'"' {
                    in_double_quote = false;
                    last_code_line = i + 1;
                }
                col += 1;
                continue;
            }

            if in_backtick {
                if ch == b'`' && next == Some(b'`') {
                    col += 2;
                    continue;
                }
                if ch == b'`' {
                    in_backtick = false;
                    last_code_line = i + 1;
                }
                col += 1;
                continue;
            }

            if ch.is_ascii_whitespace() {
                col += 1;
                continue;
            }

            if ch == b'-' && next == Some(b'-') {
                break;
            }

            if ch == b'/' && next == Some(b'*') {
                in_block_comment = true;
                col += 2;
                continue;
            }

            if !seen_code_on_line && at_statement_start && ch == b'\\' {
                break;
            }

            if !seen_code_on_line
                && paren_depth == 0
                && begin_depth == 0
                && matches_sql_keyword_at(bytes, col, b"GO")
                && GO_TAIL_RE.is_match(prefix_by_chars(&line[col + 2..], 256))
            {
                if let Some(sym_idx) = active_sym_idx {
                    let start = symbols[sym_idx].start_line;
                    symbols[sym_idx].end_line = start.max(last_code_line);
                    active_sym_idx = None;
                }
                at_statement_start = true;
                break;
            }

            if at_statement_start || (!seen_code_on_line && paren_depth == 0 && begin_depth == 0) {
                let is_ddl_start = matches_sql_keyword_at(bytes, col, b"CREATE")
                    || matches_sql_keyword_at(bytes, col, b"ALTER");
                if is_ddl_start {
                    let header_window = [
                        prefix_by_chars(&line[col..], MAX_SQL_HEADER_LINE_CHARS),
                        prefix_by_chars(
                            lines.get(i + 1).copied().unwrap_or(""),
                            MAX_SQL_HEADER_LINE_CHARS,
                        ),
                        prefix_by_chars(
                            lines.get(i + 2).copied().unwrap_or(""),
                            MAX_SQL_HEADER_LINE_CHARS,
                        ),
                        prefix_by_chars(
                            lines.get(i + 3).copied().unwrap_or(""),
                            MAX_SQL_HEADER_LINE_CHARS,
                        ),
                    ]
                    .join("\n");
                    if let Some((kind, name)) = parse_sql_ddl_header(&header_window) {
                        if let Some(prev_idx) = active_sym_idx {
                            let start = symbols[prev_idx].start_line;
                            symbols[prev_idx].end_line = start.max(last_code_line);
                        }
                        active_sym_idx = Some(symbols.len());
                        symbols.push(OutlineEntry {
                            kind,
                            name,
                            start_line: i + 1,
                            end_line: i + 1,
                            depth: 0,
                            detail: None,
                        });
                        paren_depth = 0;
                        begin_depth = 0;
                        case_depth = 0;
                        at_statement_start = false;
                    } else if at_statement_start {
                        at_statement_start = false;
                    }
                } else if at_statement_start {
                    at_statement_start = false;
                }
            }

            seen_code_on_line = true;
            last_code_line = i + 1;

            if ch == b'$'
                && (col == 0 || !is_sql_ident_byte(bytes[col - 1]))
                && let Some(mat) = DOLLAR_TAG_RE.find(prefix_by_chars(&line[col..], 64))
            {
                let tag = mat.as_str().to_owned();
                col += tag.len();
                dollar_tag = Some(tag);
                continue;
            }

            if matches!(ch, b'E' | b'e')
                && next == Some(b'\'')
                && (col == 0 || !is_sql_ident_byte(bytes[col - 1]))
            {
                in_single_quote = true;
                single_quote_backslash = true;
                col += 2;
                continue;
            }

            if ch == b'\'' {
                in_single_quote = true;
                single_quote_backslash = false;
                col += 1;
                continue;
            }

            if ch == b'"' {
                in_double_quote = true;
                col += 1;
                continue;
            }

            if ch == b'`' {
                in_backtick = true;
                col += 1;
                continue;
            }

            if ch == b'(' {
                paren_depth += 1;
                col += 1;
                continue;
            }
            if ch == b')' {
                paren_depth = paren_depth.saturating_sub(1);
                col += 1;
                continue;
            }

            if let Some(sym_idx) = active_sym_idx
                && paren_depth == 0
                && matches!(
                    symbols[sym_idx].kind.as_str(),
                    "function" | "procedure" | "trigger"
                )
                && is_sql_ident_start_byte(ch)
                && (col == 0 || !is_sql_ident_byte(bytes[col - 1]))
            {
                let mut word_end = col + 1;
                while word_end < len && is_sql_ident_byte(bytes[word_end]) {
                    word_end += 1;
                }
                let word = &bytes[col..word_end];
                if word.eq_ignore_ascii_case(b"BEGIN") {
                    let after_word = prefix_by_chars(&line[word_end..], 32);
                    if !BEGIN_TX_RE.is_match(after_word) {
                        begin_depth += 1;
                    }
                    col = word_end;
                    continue;
                }
                if word.eq_ignore_ascii_case(b"CASE") {
                    case_depth += 1;
                    col = word_end;
                    continue;
                }
                if word.eq_ignore_ascii_case(b"END") {
                    let after_word = prefix_by_chars(&line[word_end..], 32);
                    if let Some(m) = END_CASE_RE.find(after_word) {
                        case_depth = case_depth.saturating_sub(1);
                        col = word_end + m.end();
                        continue;
                    }
                    if !END_CONTROL_RE.is_match(after_word) {
                        if case_depth > 0 {
                            case_depth -= 1;
                        } else {
                            begin_depth = begin_depth.saturating_sub(1);
                        }
                    }
                    col = word_end;
                    continue;
                }
                col = word_end;
                continue;
            }

            if ch == b';' && paren_depth == 0 && begin_depth == 0 {
                if let Some(sym_idx) = active_sym_idx {
                    symbols[sym_idx].end_line = i + 1;
                    active_sym_idx = None;
                }
                case_depth = 0;
                at_statement_start = true;
                col += 1;
                continue;
            }

            col += 1;
        }
    }

    if let Some(sym_idx) = active_sym_idx {
        let start = symbols[sym_idx].start_line;
        symbols[sym_idx].end_line = start.max(last_code_line);
    }

    symbols
}
