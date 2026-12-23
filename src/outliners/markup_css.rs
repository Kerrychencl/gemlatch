//! Pure-Rust O(N) outliners for HTML, Vue/Svelte SFC (with script/style delegation), and CSS/SCSS.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::LazyLock;

use regex::Regex;

use super::brace::{
    BraceLang, LineRegexCache, ScanState, find_brace_block_end, find_closing_regex_slash_on_line,
    is_jsx_self_closing_slash, is_regex_start_context, scan_braces_on_line,
};
use super::js_go::extract_ts_js;
use super::{OutlineEntry, clip_chars, collapse_whitespace};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SfcKind {
    Vue,
    Svelte,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TemplateMode {
    Html,
    Vue,
    Svelte,
}

const MAX_HTML_DEPTH: usize = 2;
const MAX_TAG_HEADER_SCAN: usize = 8192;

fn is_css_token_selector(selector: &str) -> bool {
    if let Some(rest) = selector.strip_prefix(":root") {
        return rest.is_empty() || !rest.as_bytes()[0].is_ascii_alphanumeric();
    }
    if selector.starts_with("[data-theme") {
        return true;
    }
    if let Some(rest) = selector.strip_prefix("body") {
        return rest.is_empty()
            || !(rest.as_bytes()[0].is_ascii_alphanumeric() || rest.as_bytes()[0] == b'_');
    }
    if let Some(rest) = selector.strip_prefix("html") {
        if rest.is_empty() || matches!(rest.as_bytes()[0], b' ' | b'\t' | b',' | b'{') {
            return true;
        }
        if let Some(after_open) = rest.strip_prefix('[')
            && let Some((_, after_close)) = after_open.split_once(']')
        {
            return after_close.is_empty()
                || matches!(after_close.as_bytes()[0], b' ' | b'\t' | b',' | b'{');
        }
        if let Some(after_dot) = rest.strip_prefix('.') {
            let bytes = after_dot.as_bytes();
            if !bytes.is_empty()
                && (bytes[0].is_ascii_alphabetic() || matches!(bytes[0], b'_' | b'-'))
            {
                let mut k = 1usize;
                while k < bytes.len()
                    && (bytes[k].is_ascii_alphanumeric() || matches!(bytes[k], b'_' | b'-'))
                {
                    k += 1;
                }
                return k == bytes.len() || matches!(bytes[k], b' ' | b'\t' | b',' | b'{');
            }
        }
    }
    false
}

pub(crate) fn extract_css(lines: &[&str], compact_only: bool) -> Vec<OutlineEntry> {
    static AT_RULE_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)^@(layer|media|keyframes|supports|container|font-face|theme)\b([^{;]*)")
            .expect("css at-rule regex")
    });
    static SECTION_COMMENT_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^/\*\s*[=\-*#]*\s*([^*/=][^*/]{1,70}?)\s*[=\-*#]*\s*\*/$")
            .expect("css section comment regex")
    });

    let mut symbols = Vec::new();
    let mut state = ScanState::default();
    let mut brace_depth = 0usize;

    for (i, &line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        let was_in_comment = state.in_block_comment;

        if !was_in_comment && brace_depth == 0 && !trimmed.is_empty() {
            if let Some(caps) = SECTION_COMMENT_RE.captures(trimmed) {
                let text = caps[1].trim();
                if text.chars().any(char::is_alphanumeric) {
                    symbols.push(OutlineEntry {
                        kind: "section".to_owned(),
                        name: clip_chars(text, 64),
                        start_line: i + 1,
                        end_line: i + 1,
                        depth: 0,
                        detail: None,
                    });
                }
            } else if let Some(caps) = AT_RULE_RE.captures(trimmed) {
                let rule_name = caps[1].to_ascii_lowercase();
                let end_line = if trimmed.contains('{') {
                    find_brace_block_end(lines, i, BraceLang::Css)
                } else {
                    i + 1
                };
                let rest = clip_chars(&collapse_whitespace(&caps[2]), 56);
                let kind = format!("@{rule_name}");
                symbols.push(OutlineEntry {
                    name: if rest.is_empty() { kind.clone() } else { rest },
                    kind,
                    start_line: i + 1,
                    end_line,
                    depth: 0,
                    detail: None,
                });
            } else if let Some(brace_idx) = trimmed.find('{')
                && !trimmed[..brace_idx].contains(';')
            {
                let header = collapse_whitespace(&trimmed[..brace_idx]);
                if is_css_token_selector(&header) {
                    let end_line = find_brace_block_end(lines, i, BraceLang::Css);
                    symbols.push(OutlineEntry {
                        kind: "tokens".to_owned(),
                        name: clip_chars(&header, 60),
                        start_line: i + 1,
                        end_line,
                        depth: 0,
                        detail: None,
                    });
                }
            }
        }

        let scan = scan_braces_on_line(line, &mut state, BraceLang::Css, false, false);
        brace_depth = brace_depth
            .saturating_add(scan.open)
            .saturating_sub(scan.close);
    }

    if !compact_only && symbols.len() < 10 {
        let mut fallback_state = ScanState::default();
        let mut depth = 0usize;
        let mut last_added_line: Option<usize> = None;
        let seen: HashSet<usize> = symbols.iter().map(|s| s.start_line).collect();

        for (i, &line) in lines.iter().enumerate() {
            if symbols.len() >= 40 {
                break;
            }
            let trimmed = line.trim();
            let was_in_comment = fallback_state.in_block_comment;
            let spaced = last_added_line.is_none_or(|prev| i >= prev + 10);
            if !was_in_comment
                && depth == 0
                && !seen.contains(&(i + 1))
                && spaced
                && trimmed.as_bytes().first().is_some_and(|&b| {
                    b.is_ascii_alphabetic() || matches!(b, b'.' | b'#' | b'[' | b'*' | b':')
                })
                && !trimmed.starts_with('@')
                && let Some(brace_idx) = trimmed.find('{')
            {
                let sel = clip_chars(&collapse_whitespace(&trimmed[..brace_idx]), 60);
                if !sel.is_empty() {
                    let end_line = find_brace_block_end(lines, i, BraceLang::Css);
                    symbols.push(OutlineEntry {
                        kind: "rule".to_owned(),
                        name: sel,
                        start_line: i + 1,
                        end_line,
                        depth: 0,
                        detail: None,
                    });
                    last_added_line = Some(i);
                }
            }
            let scan = scan_braces_on_line(line, &mut fallback_state, BraceLang::Css, false, false);
            depth = depth.saturating_add(scan.open).saturating_sub(scan.close);
        }
        symbols.sort_by_key(|s| s.start_line);
    }

    symbols
}

fn is_void_element(tag: &str) -> bool {
    matches!(
        tag,
        "area"
            | "base"
            | "br"
            | "col"
            | "embed"
            | "hr"
            | "img"
            | "input"
            | "link"
            | "meta"
            | "param"
            | "source"
            | "track"
            | "wbr"
    )
}

fn is_raw_skip_tag(tag: &str) -> bool {
    matches!(tag, "textarea" | "title" | "xmp" | "noembed" | "noframes")
}

fn is_semantic_tag(tag: &str) -> bool {
    matches!(
        tag,
        "head"
            | "body"
            | "header"
            | "nav"
            | "main"
            | "aside"
            | "section"
            | "article"
            | "footer"
            | "form"
            | "dialog"
            | "template"
    )
}

fn is_container_tag(tag: &str) -> bool {
    matches!(tag, "div" | "ul" | "ol" | "table" | "fieldset" | "details")
}

fn leading_whitespace_cols(line: &str) -> usize {
    let mut cols = 0usize;
    for b in line.bytes() {
        match b {
            b' ' => cols += 1,
            b'\t' => cols += 4,
            _ => break,
        }
    }
    cols
}

fn strip_leading_cols(line: &str, cols_to_strip: usize) -> String {
    if cols_to_strip == 0 {
        return line.to_owned();
    }
    let bytes = line.as_bytes();
    let mut cols = 0usize;
    let mut idx = 0usize;
    while idx < bytes.len() && cols < cols_to_strip {
        match bytes[idx] {
            b' ' => {
                cols += 1;
                idx += 1;
            }
            b'\t' => {
                cols += 4;
                idx += 1;
            }
            _ => break,
        }
    }
    if cols > cols_to_strip {
        format!("{}{}", " ".repeat(cols - cols_to_strip), &line[idx..])
    } else {
        line[idx..].to_owned()
    }
}

fn dedent_block_lines(lines: &[String], skip_first_for_indent: bool) -> Vec<String> {
    let start_idx = usize::from(skip_first_for_indent);
    let mut first_non_empty_indent: Option<usize> = None;
    let mut min_pos_cols = usize::MAX;

    for line in lines.iter().skip(start_idx) {
        if line.trim().is_empty() {
            continue;
        }
        let cols = leading_whitespace_cols(line);
        if first_non_empty_indent.is_none() {
            first_non_empty_indent = Some(cols);
        }
        if cols > 0 && cols < min_pos_cols {
            min_pos_cols = cols;
        }
    }

    if first_non_empty_indent.is_none_or(|c| c == 0) || min_pos_cols == usize::MAX {
        return lines.to_vec();
    }

    lines
        .iter()
        .enumerate()
        .map(|(idx, line)| {
            if idx < start_idx || line.trim().is_empty() {
                line.clone()
            } else {
                strip_leading_cols(line, min_pos_cols)
            }
        })
        .collect()
}

fn find_matching_brace(bytes: &[u8], start: usize) -> Option<usize> {
    let limit = bytes.len().min(start + 2000);
    let mut depth = 0usize;
    let mut quote: Option<u8> = None;
    let mut escape = false;
    for (i, &ch) in bytes.iter().enumerate().take(limit).skip(start) {
        if escape {
            escape = false;
            continue;
        }
        if let Some(q) = quote {
            if ch == b'\\' {
                escape = true;
            } else if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            b'"' | b'\'' | b'`' => quote = Some(ch),
            b'{' => depth += 1,
            b'}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
    }
    None
}

fn find_closing_mustache(bytes: &[u8], start: usize) -> Option<usize> {
    let limit = bytes.len().min(start + 2000);
    let mut quote: Option<u8> = None;
    let mut escape = false;
    let mut i = start + 2;
    while i + 1 < limit {
        let ch = bytes[i];
        if escape {
            escape = false;
            i += 1;
            continue;
        }
        if let Some(q) = quote {
            if ch == b'\\' {
                escape = true;
            } else if ch == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if matches!(ch, b'"' | b'\'' | b'`') {
            quote = Some(ch);
        } else if ch == b'}' && bytes[i + 1] == b'}' {
            return Some(i);
        }
        i += 1;
    }
    None
}

struct ParsedAttrs {
    attrs: BTreeMap<String, String>,
    vue_slot: Option<String>,
}

fn parse_html_attrs(attr_text: &str) -> ParsedAttrs {
    let bytes = attr_text.as_bytes();
    let len = bytes.len();
    let mut attrs = BTreeMap::new();
    let mut vue_slot: Option<String> = None;
    let mut i = 0usize;

    while i < len {
        while i < len && (bytes[i].is_ascii_whitespace() || bytes[i] == b'/') {
            i += 1;
        }
        if i >= len {
            break;
        }
        let name_start = i;
        while i < len
            && !bytes[i].is_ascii_whitespace()
            && !matches!(bytes[i], b'=' | b'/' | b'>' | b'"' | b'\'' | b'`')
        {
            i += 1;
        }
        let raw_name = &attr_text[name_start..i];
        if raw_name.is_empty() {
            i += 1;
            continue;
        }
        let lower_name = raw_name.to_ascii_lowercase();
        if vue_slot.is_none() {
            if let Some(slot) = raw_name.strip_prefix('#')
                && !slot.is_empty()
            {
                vue_slot = Some(slot.to_owned());
            } else if lower_name.starts_with("v-slot:") && raw_name.len() > 7 {
                vue_slot = Some(raw_name[7..].to_owned());
            }
        }

        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let mut value = String::new();
        if i < len && bytes[i] == b'=' {
            i += 1;
            while i < len && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < len {
                let ch = bytes[i];
                if ch == b'"' || ch == b'\'' {
                    i += 1;
                    let val_start = i;
                    while i < len && bytes[i] != ch {
                        i += 1;
                    }
                    value = attr_text[val_start..i].to_owned();
                    if i < len {
                        i += 1;
                    }
                } else if ch == b'{' {
                    if let Some(end_brace) = find_matching_brace(bytes, i) {
                        value = attr_text[i..=end_brace].to_owned();
                        i = end_brace + 1;
                    } else {
                        let val_start = i;
                        while i < len
                            && !bytes[i].is_ascii_whitespace()
                            && !matches!(bytes[i], b'/' | b'>')
                        {
                            i += 1;
                        }
                        value = attr_text[val_start..i].to_owned();
                    }
                } else {
                    let val_start = i;
                    while i < len
                        && !bytes[i].is_ascii_whitespace()
                        && !matches!(bytes[i], b'/' | b'>')
                    {
                        i += 1;
                    }
                    value = attr_text[val_start..i].to_owned();
                }
            }
        }

        attrs.entry(lower_name).or_insert(value);
    }

    ParsedAttrs { attrs, vue_slot }
}

fn normalize_inline_attr(value: Option<&str>, max_chars: usize) -> String {
    let Some(val) = value else {
        return String::new();
    };
    let compact = collapse_whitespace(val);
    if compact.is_empty() {
        String::new()
    } else {
        clip_chars(&compact, max_chars)
    }
}

fn format_html_tag_label(
    display_tag: &str,
    lower_tag: &str,
    raw_attrs: &str,
    parsed: &ParsedAttrs,
) -> String {
    if lower_tag == "script" || lower_tag == "style" {
        let compact = normalize_inline_attr(Some(raw_attrs), 40);
        return if compact.is_empty() {
            format!("<{lower_tag}>")
        } else {
            format!("<{lower_tag} {compact}>")
        };
    }
    let id_val = normalize_inline_attr(parsed.attrs.get("id").map(String::as_str), 36);
    if !id_val.is_empty() {
        return format!("<{display_tag} #{id_val}>");
    }
    let test_id = normalize_inline_attr(parsed.attrs.get("data-testid").map(String::as_str), 36);
    if !test_id.is_empty() {
        return format!("<{display_tag} data-testid=\"{test_id}\">");
    }
    let role_val = normalize_inline_attr(parsed.attrs.get("role").map(String::as_str), 36);
    if !role_val.is_empty() {
        return format!("<{display_tag} role=\"{role_val}\">");
    }
    let slot_val = normalize_inline_attr(parsed.vue_slot.as_deref(), 36);
    if lower_tag == "template" && !slot_val.is_empty() {
        return format!("<template #{slot_val}>");
    }
    format!("<{display_tag}>")
}

fn is_js_script_type(type_attr: Option<&str>) -> bool {
    let Some(raw) = type_attr else {
        return true;
    };
    let mime = raw
        .trim()
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    matches!(
        mime.as_str(),
        ""
            | "module"
            | "text/javascript"
            | "application/javascript"
            | "text/ecmascript"
            | "application/ecmascript"
            | "text/typescript"
            | "ts"
            | "tsx"
            | "jsx"
    )
}

fn is_comment_decor_char(ch: char) -> bool {
    matches!(
        ch,
        '=' | '-' | '*' | '#' | '~' | ':' | ' ' | '\t' | '\r' | '\n'
    )
}

fn extract_comment_landmark(inner: &str) -> Option<String> {
    let cleaned = inner.trim_matches(is_comment_decor_char);
    let char_len = cleaned.chars().count();
    if !(2..=60).contains(&char_len) || cleaned.contains(['<', '>']) {
        return None;
    }
    let lower = cleaned.to_ascii_lowercase();
    if ["eslint", "prettier", "istanbul", "c8", "v8", "@ts-"]
        .iter()
        .any(|prefix| lower.starts_with(prefix))
    {
        return None;
    }
    cleaned
        .chars()
        .any(char::is_alphanumeric)
        .then(|| cleaned.to_owned())
}

fn find_close_tag_ascii(bytes: &[u8], start: usize, lower_tag: &str) -> Option<(usize, usize)> {
    let tag_bytes = lower_tag.as_bytes();
    let tag_len = tag_bytes.len();
    let mut pos = start;
    while pos + 2 + tag_len < bytes.len() {
        if bytes[pos] == b'<'
            && bytes[pos + 1] == b'/'
            && bytes[pos + 2..pos + 2 + tag_len].eq_ignore_ascii_case(tag_bytes)
        {
            let mut k = pos + 2 + tag_len;
            while k < bytes.len() && bytes[k].is_ascii_whitespace() {
                k += 1;
            }
            if bytes.get(k) == Some(&b'>') {
                return Some((pos, k + 1));
            }
        }
        pos += 1;
    }
    None
}

fn find_raw_block_close_tag(
    bytes: &[u8],
    content_start: usize,
    lower_tag: &str,
    allow_line_comments: bool,
) -> Option<(usize, usize)> {
    find_close_tag_ascii(bytes, content_start, lower_tag)?;

    let tag_bytes = lower_tag.as_bytes();
    let tag_len = tag_bytes.len();
    let len = bytes.len();
    let mut pos = content_start;
    let mut line_start = content_start;
    while line_start > 0 && bytes[line_start - 1] != b'\n' {
        line_start -= 1;
    }
    let mut line_end: Option<usize> = None;
    let mut regex_cache: Option<LineRegexCache> = None;

    let mut in_block_comment = false;
    let mut quote: Option<u8> = None;
    let mut in_template = false;
    let mut template_brace_stack: Vec<usize> = Vec::new();

    while pos < len {
        let ch = bytes[pos];
        let next = bytes.get(pos + 1).copied();

        if ch == b'\n' {
            line_start = pos + 1;
            line_end = None;
            regex_cache = None;
            quote = None;
            pos += 1;
            continue;
        }

        if in_block_comment {
            if ch == b'*' && next == Some(b'/') {
                in_block_comment = false;
                pos += 2;
            } else {
                pos += 1;
            }
            continue;
        }

        if let Some(q) = quote {
            if ch == b'\\' {
                pos += 2;
                continue;
            }
            if ch == q {
                quote = None;
            }
            pos += 1;
            continue;
        }

        if in_template {
            if ch == b'\\' {
                pos += 2;
                continue;
            }
            if ch == b'`' {
                in_template = false;
                pos += 1;
                continue;
            }
            if ch == b'$' && next == Some(b'{') {
                in_template = false;
                template_brace_stack.push(0);
                pos += 2;
                continue;
            }
            pos += 1;
            continue;
        }

        if ch == b'<'
            && next == Some(b'/')
            && template_brace_stack.is_empty()
            && pos + 2 + tag_len < len
            && bytes[pos + 2..pos + 2 + tag_len].eq_ignore_ascii_case(tag_bytes)
        {
            let mut k = pos + 2 + tag_len;
            while k < len && bytes[k].is_ascii_whitespace() {
                k += 1;
            }
            if bytes.get(k) == Some(&b'>') {
                return Some((pos, k + 1));
            }
        }

        if ch == b'/' && next == Some(b'*') {
            in_block_comment = true;
            pos += 2;
            continue;
        }

        if allow_line_comments
            && ch == b'/'
            && next == Some(b'/')
            && (lower_tag == "script"
                || pos == content_start
                || pos == line_start
                || bytes[pos - 1].is_ascii_whitespace()
                || matches!(bytes[pos - 1], b';' | b'{' | b'}'))
        {
            match bytes[pos + 2..].iter().position(|&b| b == b'\n') {
                Some(offset) => {
                    let nl = pos + 2 + offset;
                    line_start = nl + 1;
                    line_end = None;
                    regex_cache = None;
                    pos = nl + 1;
                    continue;
                }
                None => return None,
            }
        }

        if lower_tag == "script"
            && ch == b'/'
            && next != Some(b'/')
            && next != Some(b'*')
            && (pos == 0 || bytes[pos - 1] != b'<')
            && !is_jsx_self_closing_slash(bytes, pos, line_start)
            && is_regex_start_context(bytes, pos, line_start)
        {
            let le = *line_end.get_or_insert_with(|| {
                bytes[pos..]
                    .iter()
                    .position(|&b| b == b'\n')
                    .map_or(len, |off| pos + off)
            });
            let cache = regex_cache.get_or_insert_with(|| LineRegexCache::new(le));
            if let Some(close_slash) = find_closing_regex_slash_on_line(bytes, pos, le, cache) {
                pos = close_slash + 1;
                continue;
            }
        }

        if ch == b'"' || ch == b'\'' {
            quote = Some(ch);
            pos += 1;
            continue;
        }

        if lower_tag == "script" && ch == b'`' {
            in_template = true;
            pos += 1;
            continue;
        }

        if let Some(top) = template_brace_stack.last_mut() {
            if ch == b'{' {
                *top += 1;
            } else if ch == b'}' {
                if *top == 0 {
                    template_brace_stack.pop();
                    in_template = true;
                } else {
                    *top -= 1;
                }
            }
        }

        pos += 1;
    }

    None
}

struct OpenFrame {
    lower_tag: String,
    start_line: usize,
    emitted: bool,
    symbol_idx: Option<usize>,
}

fn find_byte_from(bytes: &[u8], needle: u8, from: usize) -> Option<usize> {
    bytes
        .get(from..)?
        .iter()
        .position(|&b| b == needle)
        .map(|off| from + off)
}

fn find_subslice_from(bytes: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    bytes
        .get(from..)?
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|off| from + off)
}

fn extract_template_symbols(lines: &[&str], mode: TemplateMode) -> Vec<OutlineEntry> {
    static COMPONENT_LANDMARK_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"^(?:[A-Z][A-Za-z0-9]*\.)?(?:[A-Z][A-Za-z0-9]*)?(?:Modal|Drawer|Dialog|Panel|Tabs?|View|Page|Form)$",
        )
        .expect("component landmark regex")
    });

    if lines.is_empty() {
        return Vec::new();
    }

    let text = lines.join("\n");
    let bytes = text.as_bytes();
    let len = bytes.len();

    let mut line_starts = Vec::with_capacity(lines.len());
    let mut acc = 0usize;
    for &line in lines {
        line_starts.push(acc);
        acc += line.len() + 1;
    }

    let offset_to_line_idx = |pos: usize| -> usize {
        match line_starts.binary_search(&pos) {
            Ok(idx) => idx,
            Err(idx) => idx.saturating_sub(1),
        }
    };

    let mut symbols: Vec<OutlineEntry> = Vec::new();
    let mut stack: Vec<OpenFrame> = Vec::new();
    let mut stack_tag_counts: HashMap<String, usize> = HashMap::new();

    let mut emitted_count = 0usize;
    let mut no_close_single = false;
    let mut no_close_double = false;
    let mut no_close_script = false;
    let mut no_close_style = false;
    let mut no_close_body_brace = false;
    let mut no_close_mustache = false;
    let mut no_close_raw_skip: HashSet<String> = HashSet::new();
    let mut next_right_brace = find_byte_from(bytes, b'}', 0);
    let mut next_close_mustache = if mode == TemplateMode::Vue {
        find_subslice_from(bytes, b"}}", 0)
    } else {
        None
    };

    let mut i = 0usize;
    while i < len {
        let Some(lt) = find_byte_from(bytes, b'<', i) else {
            break;
        };

        if mode == TemplateMode::Svelte
            && !no_close_body_brace
            && let Some(brace_pos) = find_byte_from(bytes, b'{', i)
            && brace_pos < lt
        {
            if next_right_brace.is_some_and(|p| p < brace_pos) {
                next_right_brace = find_byte_from(bytes, b'}', brace_pos);
            }
            match next_right_brace {
                None => no_close_body_brace = true,
                Some(rb) if rb < brace_pos + 2000 => {
                    if let Some(end_brace) = find_matching_brace(bytes, brace_pos) {
                        i = end_brace + 1;
                    } else {
                        i = brace_pos + 1;
                    }
                    continue;
                }
                Some(rb) if rb < lt => {
                    i = rb + 1;
                    continue;
                }
                Some(_) => {}
            }
        } else if mode == TemplateMode::Vue
            && !no_close_mustache
            && let Some(mustache_pos) = find_subslice_from(bytes, b"{{", i)
            && mustache_pos < lt
        {
            if next_close_mustache.is_some_and(|p| p < mustache_pos + 2) {
                next_close_mustache = find_subslice_from(bytes, b"}}", mustache_pos + 2);
            }
            match next_close_mustache {
                None => no_close_mustache = true,
                Some(cm) if cm < mustache_pos + 2000 => {
                    if let Some(end_m) = find_closing_mustache(bytes, mustache_pos) {
                        i = end_m + 2;
                    } else {
                        i = mustache_pos + 2;
                    }
                    continue;
                }
                Some(cm) if cm < lt => {
                    i = cm + 2;
                    continue;
                }
                Some(_) => {}
            }
        }

        i = lt;

        // 1. HTML comments
        if bytes[i..].starts_with(b"<!--") {
            if bytes[i..].starts_with(b"<!-->") {
                i += 5;
                continue;
            }
            if bytes[i..].starts_with(b"<!--->") {
                i += 6;
                continue;
            }
            let start_line_idx = offset_to_line_idx(i);
            let std_close = find_subslice_from(bytes, b"-->", i + 4);
            let bang_close = find_subslice_from(bytes, b"--!>", i + 4);
            let (close_pos, close_len) = match (std_close, bang_close) {
                (Some(s), Some(b)) if s <= b => (s, 3),
                (Some(s), None) => (s, 3),
                (_, Some(b)) => (b, 4),
                (None, None) => break,
            };
            let end_line_idx = offset_to_line_idx(close_pos + close_len - 1);
            if start_line_idx == end_line_idx && close_len == 3 {
                let line_trim = lines[start_line_idx].trim();
                if let Some(after_open) = line_trim.strip_prefix("<!--")
                    && after_open.ends_with("-->")
                    && after_open.find("-->") == after_open.len().checked_sub(3)
                    && let Some(landmark) = extract_comment_landmark(&text[i + 4..close_pos])
                {
                    let ln = start_line_idx + 1;
                    symbols.push(OutlineEntry {
                        kind: "section".to_owned(),
                        name: landmark,
                        start_line: ln,
                        end_line: ln,
                        depth: emitted_count.min(MAX_HTML_DEPTH),
                        detail: None,
                    });
                }
            }
            i = close_pos + close_len;
            continue;
        }

        // 2. CDATA
        if bytes[i..].starts_with(b"<![CDATA[") {
            i = find_subslice_from(bytes, b"]]>", i + 9).map_or(len, |pos| pos + 3);
            continue;
        }

        // 3. Processing instruction or Doctype
        let Some(&next_ch) = bytes.get(i + 1) else {
            break;
        };
        if next_ch == b'?' {
            i = find_subslice_from(bytes, b"?>", i + 2)
                .map(|p| p + 2)
                .or_else(|| find_byte_from(bytes, b'>', i + 2).map(|p| p + 1))
                .unwrap_or(len);
            continue;
        }
        if next_ch == b'!' {
            let mut quote: Option<u8> = None;
            let mut j = i + 2;
            while j < len {
                let c = bytes[j];
                if let Some(q) = quote {
                    if c == q || c == b'\n' {
                        quote = None;
                    }
                } else if c == b'"' || c == b'\'' {
                    quote = Some(c);
                } else if c == b'>' {
                    j += 1;
                    break;
                }
                j += 1;
            }
            i = j;
            continue;
        }

        // 4. Closing tag
        if next_ch == b'/' {
            let name_start = i + 2;
            if bytes
                .get(name_start)
                .is_none_or(|b| !b.is_ascii_alphabetic())
            {
                i += 2;
                continue;
            }
            let mut j = name_start + 1;
            while j < len
                && (bytes[j].is_ascii_alphanumeric()
                    || matches!(bytes[j], b':' | b'.' | b'_' | b'-'))
            {
                j += 1;
            }
            let close_lower_tag = text[name_start..j].to_ascii_lowercase();
            while j < len && bytes[j] != b'>' {
                j += 1;
            }
            if bytes.get(j) == Some(&b'>') {
                j += 1;
            }
            let close_line = offset_to_line_idx(i.max(j.saturating_sub(1))) + 1;

            if stack_tag_counts.get(&close_lower_tag).copied().unwrap_or(0) > 0
                && let Some(match_idx) = stack.iter().rposition(|f| f.lower_tag == close_lower_tag)
            {
                while stack.len() > match_idx + 1 {
                    if let Some(unclosed) = stack.pop() {
                        if let Some(cnt) = stack_tag_counts.get_mut(&unclosed.lower_tag) {
                            *cnt = cnt.saturating_sub(1);
                        }
                        if unclosed.emitted {
                            emitted_count = emitted_count.saturating_sub(1);
                            if let Some(sym_idx) = unclosed.symbol_idx {
                                let target = if close_line > unclosed.start_line {
                                    close_line - 1
                                } else {
                                    unclosed.start_line
                                };
                                symbols[sym_idx].end_line = symbols[sym_idx].end_line.max(target);
                            }
                        }
                    }
                }
                if let Some(matched) = stack.pop() {
                    if let Some(cnt) = stack_tag_counts.get_mut(&matched.lower_tag) {
                        *cnt = cnt.saturating_sub(1);
                    }
                    if matched.emitted {
                        emitted_count = emitted_count.saturating_sub(1);
                        if let Some(sym_idx) = matched.symbol_idx {
                            symbols[sym_idx].end_line = symbols[sym_idx].end_line.max(close_line);
                        }
                    }
                }
            }
            i = j;
            continue;
        }

        // 5. Opening tag
        if !next_ch.is_ascii_alphabetic() {
            i += 1;
            continue;
        }
        let tag_start = i;
        let mut name_end = i + 1;
        while name_end < len
            && (bytes[name_end].is_ascii_alphanumeric()
                || matches!(bytes[name_end], b':' | b'.' | b'_' | b'-'))
        {
            name_end += 1;
        }
        if let Some(&after_ch) = bytes.get(name_end)
            && !after_ch.is_ascii_whitespace()
            && !matches!(after_ch, b'/' | b'>')
        {
            i = name_end;
            continue;
        }

        let raw_tag = &text[i + 1..name_end];
        let lower_tag = raw_tag.to_ascii_lowercase();

        let header_limit = len.min(name_end + MAX_TAG_HEADER_SCAN);
        let mut j = name_end;
        let mut quote: Option<u8> = None;
        let mut brace_depth = 0usize;
        let mut brace_quote: Option<u8> = None;
        let mut brace_escape = false;
        let mut last_unquoted_non_ws = 0u8;
        let mut found_gt = false;

        while j < header_limit {
            let c = bytes[j];
            if brace_depth > 0 {
                if brace_escape {
                    brace_escape = false;
                } else if let Some(bq) = brace_quote {
                    if c == b'\\' {
                        brace_escape = true;
                    } else if c == bq {
                        brace_quote = None;
                    }
                } else if matches!(c, b'"' | b'\'' | b'`') {
                    brace_quote = Some(c);
                } else if c == b'{' {
                    brace_depth += 1;
                } else if c == b'}' {
                    brace_depth -= 1;
                    if brace_depth == 0 {
                        last_unquoted_non_ws = b'}';
                    }
                }
                j += 1;
                continue;
            }
            if let Some(q) = quote {
                if c == q {
                    quote = None;
                }
                j += 1;
                continue;
            }
            if (c == b'"' || c == b'\'') && last_unquoted_non_ws == b'=' {
                if (c == b'"' && !no_close_double) || (c == b'\'' && !no_close_single) {
                    quote = Some(c);
                }
                last_unquoted_non_ws = c;
                j += 1;
                continue;
            }
            if c == b'{' {
                if next_right_brace.is_some_and(|p| p < j) {
                    next_right_brace = find_byte_from(bytes, b'}', j);
                }
                if next_right_brace.is_none_or(|p| p >= header_limit) {
                    found_gt = false;
                    break;
                }
                brace_depth = 1;
                brace_quote = None;
                brace_escape = false;
                j += 1;
                continue;
            }
            if c == b'<'
                || (c == b'&' && bytes.get(j + 1) == Some(&b'&'))
                || (c == b'|' && bytes.get(j + 1) == Some(&b'|'))
                || (c == b'=' && bytes.get(j + 1) == Some(&b'>'))
            {
                found_gt = false;
                break;
            }
            if c == b'>' {
                found_gt = true;
                break;
            }
            if !c.is_ascii_whitespace() {
                last_unquoted_non_ws = c;
            }
            j += 1;
        }

        if !found_gt {
            if j == len {
                if quote == Some(b'"') {
                    no_close_double = true;
                } else if quote == Some(b'\'') {
                    no_close_single = true;
                }
            }
            i = tag_start + 1;
            continue;
        }

        let gt_pos = j;
        let self_closing = last_unquoted_non_ws == b'/';
        let attr_end = if self_closing {
            text[..gt_pos].rfind('/').unwrap_or(gt_pos)
        } else {
            gt_pos
        };
        let raw_attr_slice = text.get(name_end..attr_end).unwrap_or("");
        let start_line_idx = offset_to_line_idx(tag_start);
        let open_end_line_idx = offset_to_line_idx(gt_pos);
        let start_line = start_line_idx + 1;
        let open_end_line = open_end_line_idx + 1;

        if is_raw_skip_tag(&lower_tag) {
            if self_closing || no_close_raw_skip.contains(&lower_tag) {
                i = gt_pos + 1;
                continue;
            }
            if let Some((_, close_end)) = find_close_tag_ascii(bytes, gt_pos + 1, &lower_tag) {
                i = close_end;
            } else {
                no_close_raw_skip.insert(lower_tag);
                i = gt_pos + 1;
            }
            continue;
        }

        // Embedded <script> and <style> blocks with delegation
        if lower_tag == "script" || lower_tag == "style" {
            let parsed = parse_html_attrs(raw_attr_slice);
            let tag_depth = emitted_count.min(MAX_HTML_DEPTH);
            let label = format_html_tag_label(&lower_tag, &lower_tag, raw_attr_slice, &parsed);

            if self_closing {
                symbols.push(OutlineEntry {
                    kind: lower_tag,
                    name: label,
                    start_line,
                    end_line: open_end_line,
                    depth: tag_depth,
                    detail: None,
                });
                i = gt_pos + 1;
                continue;
            }

            let no_close_latch = if lower_tag == "script" {
                no_close_script
            } else {
                no_close_style
            };
            let close_info = if !no_close_latch {
                let style_lang = if lower_tag == "style" {
                    parsed
                        .attrs
                        .get("lang")
                        .map(|s| s.trim().to_ascii_lowercase())
                } else {
                    None
                };
                let allow_line_comments = lower_tag == "script"
                    || matches!(
                        style_lang.as_deref(),
                        Some("scss" | "sass" | "less" | "stylus" | "styl")
                    );
                let found =
                    find_raw_block_close_tag(bytes, gt_pos + 1, &lower_tag, allow_line_comments);
                if found.is_none() {
                    if lower_tag == "script" {
                        no_close_script = true;
                    } else {
                        no_close_style = true;
                    }
                }
                found
            } else {
                None
            };

            let (close_start, end_line, next_pos) = if let Some((idx, close_end_pos)) = close_info {
                (
                    idx,
                    start_line.max(offset_to_line_idx(close_end_pos - 1) + 1),
                    close_end_pos,
                )
            } else if lower_tag == "script" && parsed.attrs.contains_key("src") {
                (gt_pos + 1, open_end_line, gt_pos + 1)
            } else {
                (len, start_line.max(lines.len()), len)
            };

            symbols.push(OutlineEntry {
                kind: lower_tag.clone(),
                name: label,
                start_line,
                end_line,
                depth: tag_depth,
                detail: None,
            });

            let should_recurse = close_start > gt_pos + 1
                && (lower_tag == "style"
                    || (!parsed.attrs.contains_key("src")
                        && is_js_script_type(parsed.attrs.get("type").map(String::as_str))));

            if should_recurse {
                let close_line_idx = offset_to_line_idx(if close_start < len {
                    close_start
                } else {
                    len.saturating_sub(1)
                });
                let mut inner_lines: Vec<String> = Vec::new();
                let mut has_first_rest = false;
                let inner_base_line_idx;

                if open_end_line_idx == close_line_idx {
                    inner_base_line_idx = open_end_line_idx;
                    let single_inner = &text[gt_pos + 1..close_start];
                    if !single_inner.trim().is_empty() {
                        inner_lines.push(single_inner.to_owned());
                    }
                } else {
                    let open_line_end = line_starts
                        .get(open_end_line_idx + 1)
                        .map_or(len, |s| s.saturating_sub(1));
                    let first_rest = &text[gt_pos + 1..open_line_end];
                    if !first_rest.trim().is_empty() {
                        inner_base_line_idx = open_end_line_idx;
                        inner_lines.push(first_rest.trim_start().to_owned());
                        has_first_rest = true;
                    } else {
                        inner_base_line_idx = open_end_line_idx + 1;
                    }
                    for &mid_line in lines
                        .iter()
                        .take(close_line_idx)
                        .skip(open_end_line_idx + 1)
                    {
                        inner_lines.push(mid_line.to_owned());
                    }
                    if close_start < len {
                        let last_prefix = &text[line_starts[close_line_idx]..close_start];
                        if !last_prefix.trim().is_empty() {
                            inner_lines.push(last_prefix.to_owned());
                        }
                    } else if close_line_idx >= open_end_line_idx + 1 {
                        inner_lines.push(lines[close_line_idx].to_owned());
                    }
                }

                if inner_lines.iter().any(|l| !l.trim().is_empty()) {
                    let dedented = dedent_block_lines(&inner_lines, has_first_rest);
                    let dedented_refs: Vec<&str> = dedented.iter().map(String::as_str).collect();
                    let inner_syms = if lower_tag == "script" {
                        extract_ts_js(&dedented_refs)
                    } else {
                        extract_css(&dedented_refs, true)
                    };
                    for sym in inner_syms {
                        let child_start = sym.start_line + inner_base_line_idx;
                        let child_end = child_start.max(sym.end_line + inner_base_line_idx);
                        symbols.push(OutlineEntry {
                            kind: sym.kind,
                            name: sym.name,
                            start_line: child_start,
                            end_line: child_end,
                            depth: (tag_depth + 1 + sym.depth).min(MAX_HTML_DEPTH),
                            detail: sym.detail,
                        });
                    }
                }
            }

            i = next_pos;
            continue;
        }

        let is_void = is_void_element(&lower_tag);
        let is_component = COMPONENT_LANDMARK_RE.is_match(raw_tag);
        let is_semantic = is_semantic_tag(&lower_tag);
        let is_container = is_container_tag(&lower_tag);

        let mut should_emit = false;
        let mut symbol_idx: Option<usize> = None;

        if is_component || is_semantic || is_container {
            let parsed = parse_html_attrs(raw_attr_slice);
            let has_identity_attr = parsed.attrs.get("id").is_some_and(|v| !v.trim().is_empty())
                || parsed
                    .attrs
                    .get("data-testid")
                    .is_some_and(|v| !v.trim().is_empty())
                || parsed
                    .attrs
                    .get("role")
                    .is_some_and(|v| !v.trim().is_empty());
            let keep_template = lower_tag != "template"
                || emitted_count == 0
                || parsed.vue_slot.is_some()
                || has_identity_attr;

            if keep_template && (is_component || is_semantic || (is_container && has_identity_attr))
            {
                should_emit = true;
                let display_tag = if is_component { raw_tag } else { &lower_tag };
                let kind = if lower_tag == "template" {
                    "template"
                } else if is_component {
                    "component"
                } else {
                    "block"
                };
                symbol_idx = Some(symbols.len());
                symbols.push(OutlineEntry {
                    kind: kind.to_owned(),
                    name: format_html_tag_label(display_tag, &lower_tag, raw_attr_slice, &parsed),
                    start_line,
                    end_line: open_end_line,
                    depth: emitted_count.min(MAX_HTML_DEPTH),
                    detail: None,
                });
            }
        }

        if !self_closing && !is_void {
            *stack_tag_counts.entry(lower_tag.clone()).or_insert(0) += 1;
            stack.push(OpenFrame {
                lower_tag,
                start_line,
                emitted: should_emit,
                symbol_idx,
            });
            if should_emit {
                emitted_count += 1;
            }
        }

        i = gt_pos + 1;
    }

    let eof_line = lines.len();
    for frame in stack.into_iter().rev() {
        if frame.emitted
            && let Some(sym_idx) = frame.symbol_idx
        {
            symbols[sym_idx].end_line = symbols[sym_idx].end_line.max(eof_line);
        }
    }

    symbols
}

pub(crate) fn extract_html(lines: &[&str]) -> Vec<OutlineEntry> {
    extract_template_symbols(lines, TemplateMode::Html)
}

pub(crate) fn extract_sfc(lines: &[&str], kind: SfcKind) -> Vec<OutlineEntry> {
    let mode = match kind {
        SfcKind::Vue => TemplateMode::Vue,
        SfcKind::Svelte => TemplateMode::Svelte,
    };
    let symbols = extract_template_symbols(lines, mode);
    if symbols.is_empty() {
        extract_ts_js(lines)
    } else {
        symbols
    }
}
