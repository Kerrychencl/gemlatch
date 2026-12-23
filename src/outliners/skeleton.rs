//! Signature-only code skeleton builder and byte-budget packer.

use std::path::Path;
use std::sync::LazyLock;

use regex::Regex;

use super::brace::{BraceLang, ScanState, scan_braces_on_line};
use super::{OutlineEntry, clip_chars, collapse_whitespace};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SkeletonLang {
    Ts,
    Py,
    Go,
    Rust,
}

impl SkeletonLang {
    fn from_path(path: &Path) -> Option<Self> {
        let ext = path.extension()?.to_str()?.to_ascii_lowercase();
        match ext.as_str() {
            "ts" | "tsx" | "js" | "jsx" | "mjs" | "cjs" => Some(Self::Ts),
            "py" | "pyi" => Some(Self::Py),
            "go" => Some(Self::Go),
            "rs" => Some(Self::Rust),
            _ => None,
        }
    }

    fn brace_lang(self) -> BraceLang {
        match self {
            Self::Ts => BraceLang::Js,
            Self::Go => BraceLang::Go,
            Self::Rust => BraceLang::Rust,
            Self::Py => BraceLang::Rust,
        }
    }

    fn comment_prefix(self) -> &'static str {
        match self {
            Self::Py => "#",
            Self::Ts | Self::Go | Self::Rust => "//",
        }
    }
}

#[derive(Clone, Copy)]
enum UnitLabel {
    Members,
    Lines,
}

impl UnitLabel {
    fn as_str(self) -> &'static str {
        match self {
            Self::Members => "members",
            Self::Lines => "lines",
        }
    }
}

struct SkeletonPartialSpec {
    doc_lines: Vec<String>,
    decl_lines: Vec<String>,
    member_chunks: Vec<String>,
    extra_omitted_count: usize,
    closing_line: Option<String>,
    member_indent: String,
    unit_label: UnitLabel,
}

pub(crate) struct SkeletonBlock {
    text: String,
    partial: Option<SkeletonPartialSpec>,
}

pub(crate) enum BuiltSkeletonSection {
    Skeleton {
        header: String,
        blocks: Vec<SkeletonBlock>,
        full_text: String,
    },
    Outline {
        header: String,
        lines: Vec<String>,
        full_text: String,
    },
    Static {
        full_text: String,
    },
}

fn is_type_kind(kind: &str) -> bool {
    matches!(kind, "interface" | "type" | "enum" | "struct" | "trait")
}

fn is_container_kind(kind: &str) -> bool {
    matches!(kind, "class" | "impl" | "mod")
}

fn leading_ws(line: &str) -> &str {
    let end = line
        .bytes()
        .take_while(|&b| b == b' ' || b == b'\t')
        .count();
    &line[..end]
}

fn cap_skeleton_line(line: &str, max_len: usize) -> String {
    if line.chars().count() <= max_len {
        line.to_owned()
    } else {
        format!("{}...", clip_chars(line, max_len.saturating_sub(3)))
    }
}

fn format_standard_outline_section(
    rel_path: &str,
    line_count: usize,
    entries: &[OutlineEntry],
) -> BuiltSkeletonSection {
    let header = format!("## Outline: {rel_path} ({line_count} lines)");
    if entries.is_empty() {
        return BuiltSkeletonSection::Static {
            full_text: format!("{header}\n(no top-level symbols detected)"),
        };
    }
    let formatted: Vec<String> = entries.iter().map(OutlineEntry::format_indented).collect();
    let full_text = format!("{header}\n{}", formatted.join("\n"));
    BuiltSkeletonSection::Outline {
        header,
        lines: formatted,
        full_text,
    }
}

fn advance_python_triple_quote(
    line: &str,
    mut active: Option<&'static [u8]>,
) -> Option<&'static [u8]> {
    let bytes = line.as_bytes();
    let mut j = 0usize;
    while j < bytes.len() {
        if let Some(delim) = active {
            if bytes[j] == b'\\' {
                j += 2;
                continue;
            }
            if bytes[j..].starts_with(delim) {
                active = None;
                j += 3;
                continue;
            }
            j += 1;
        } else {
            let ch = bytes[j];
            if ch == b'#' {
                break;
            }
            if bytes[j..].starts_with(b"\"\"\"") {
                active = Some(b"\"\"\"");
                j += 3;
                continue;
            }
            if bytes[j..].starts_with(b"'''") {
                active = Some(b"'''");
                j += 3;
                continue;
            }
            if ch == b'"' || ch == b'\'' {
                j += 1;
                while j < bytes.len() && bytes[j] != ch {
                    if bytes[j] == b'\\' {
                        j += 2;
                    } else {
                        j += 1;
                    }
                }
                if j < bytes.len() {
                    j += 1;
                }
                continue;
            }
            j += 1;
        }
    }
    active
}

fn is_static_ts_import(trimmed: &str) -> bool {
    let Some(rest) = trimmed.strip_prefix("import") else {
        return false;
    };
    if rest.is_empty() {
        return false;
    }
    let first = rest.as_bytes()[0];
    if first.is_ascii_alphanumeric() || first == b'_' || first == b'$' {
        return false;
    }
    !rest.trim_start().starts_with('(')
}

fn extract_skeleton_imports(lines: &[&str], lang: SkeletonLang) -> Vec<String> {
    static REQ_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^(?:const|let|var)\s+[^=]+=\s*require\s*\(").expect("ts require regex")
    });
    static FROM_CLAUSE_RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#"\bfrom\s+['"`]"#).expect("ts from clause regex"));
    static PY_IMPORT_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^(?:import\s+\S|from\s+\S+\s+import\b)").expect("py import regex")
    });
    static GO_SINGLE_IMPORT_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"^import\s+(?:[A-Za-z_.][A-Za-z0-9_]*\s+)?""#).expect("go import regex")
    });
    static RUST_USE_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^(?:pub(?:\([^)]*\))?\s+)?(?:use|extern\s+crate)\s+").expect("rust use regex")
    });

    let mut imports: Vec<String> = Vec::new();
    let mut state = ScanState::default();
    let b_lang = lang.brace_lang();
    let mut py_triple: Option<&'static [u8]> = None;

    let mut i = 0usize;
    while i < lines.len() {
        let line = lines[i];
        if lang == SkeletonLang::Py {
            let was_in_triple = py_triple.is_some();
            py_triple = advance_python_triple_quote(line, py_triple);
            if was_in_triple {
                i += 1;
                continue;
            }
        } else {
            let skip =
                state.in_block_comment || state.in_backtick || state.rust_raw_hashes.is_some();
            scan_braces_on_line(line, &mut state, b_lang, false, false);
            if skip {
                i += 1;
                continue;
            }
        }

        let t = line.trim();
        if t.is_empty() {
            i += 1;
            continue;
        }
        let indented = line.starts_with([' ', '\t']);

        match lang {
            SkeletonLang::Ts if !indented => {
                if is_static_ts_import(t) {
                    if t.contains('{') && !t.contains('}') && !t.ends_with(';') {
                        let mut parts = vec![t.to_owned()];
                        let lim = lines.len().min(i + 30);
                        let mut j = i + 1;
                        while j < lim {
                            let s = lines[j].trim();
                            if !s.is_empty() {
                                parts.push(s.to_owned());
                            }
                            if FROM_CLAUSE_RE.is_match(s) || s.ends_with(';') {
                                break;
                            }
                            j += 1;
                        }
                        let joined = collapse_whitespace(&parts.join(" "));
                        imports.push(cap_skeleton_line(&joined, 140));
                        i = j.min(lines.len().saturating_sub(1));
                    } else {
                        imports.push(cap_skeleton_line(t, 140));
                    }
                } else if REQ_RE.is_match(t) {
                    imports.push(cap_skeleton_line(t, 140));
                }
            }
            SkeletonLang::Py if !indented && PY_IMPORT_RE.is_match(t) => {
                if t.contains('(') && !t.contains(')') {
                    let mut parts = vec![t.to_owned()];
                    let lim = lines.len().min(i + 20);
                    let mut j = i + 1;
                    while j < lim {
                        let s = lines[j].trim();
                        if !s.is_empty() && !s.starts_with('#') {
                            parts.push(s.to_owned());
                        }
                        if s.contains(')') {
                            break;
                        }
                        j += 1;
                    }
                    let joined = collapse_whitespace(&parts.join(" "));
                    imports.push(cap_skeleton_line(&joined, 140));
                    i = j.min(lines.len().saturating_sub(1));
                } else {
                    imports.push(cap_skeleton_line(t, 140));
                }
            }
            SkeletonLang::Go => {
                if let Some(rest) = t.strip_prefix("import")
                    && rest.trim_start().starts_with('(')
                {
                    let mut j = i + 1;
                    while j < lines.len() && !lines[j].trim().starts_with(')') {
                        let spec = lines[j].trim().split("//").next().unwrap_or("").trim();
                        if spec.contains('"') {
                            imports.push(cap_skeleton_line(&format!("import {spec}"), 140));
                        }
                        j += 1;
                    }
                    i = j.min(lines.len().saturating_sub(1));
                } else if GO_SINGLE_IMPORT_RE.is_match(t) {
                    imports.push(cap_skeleton_line(t, 140));
                }
            }
            SkeletonLang::Rust if !indented && RUST_USE_RE.is_match(t) => {
                if !t.ends_with(';') {
                    let mut parts = vec![t.to_owned()];
                    let lim = lines.len().min(i + 20);
                    let mut j = i + 1;
                    while j < lim {
                        let s = lines[j].trim();
                        if !s.is_empty() {
                            parts.push(s.to_owned());
                        }
                        if s.ends_with(';') {
                            break;
                        }
                        j += 1;
                    }
                    let joined = collapse_whitespace(&parts.join(" "));
                    imports.push(cap_skeleton_line(&joined, 140));
                    i = j.min(lines.len().saturating_sub(1));
                } else {
                    imports.push(cap_skeleton_line(t, 140));
                }
            }
            _ => {}
        }
        i += 1;
    }

    if imports.len() <= 6 {
        return imports;
    }
    let extra = imports.len() - 6;
    imports.truncate(6);
    imports.push(format!(
        "{} ... (+{extra} more imports)",
        lang.comment_prefix()
    ));
    imports
}

fn is_decor_only(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| matches!(b, b'-' | b'=' | b'*' | b'_'))
}

fn extract_preceding_doc(
    lines: &[&str],
    start_idx: usize,
    min_idx: usize,
    lang: SkeletonLang,
) -> Vec<String> {
    if start_idx == 0 || start_idx <= min_idx {
        return Vec::new();
    }
    let prev_idx = start_idx - 1;
    let prev_trim = lines[prev_idx].trim();
    if prev_trim.is_empty() {
        return Vec::new();
    }

    let line_prefix = lang.comment_prefix();
    if prev_trim.starts_with(line_prefix) {
        let mut block = Vec::new();
        let floor = min_idx.max(prev_idx.saturating_sub(11));
        for k in (floor..=prev_idx).rev() {
            let t = lines[k].trim();
            if !t.starts_with(line_prefix) {
                break;
            }
            let body = if lang == SkeletonLang::Py {
                t.trim_start_matches('#').trim()
            } else {
                t.trim_start_matches('/').trim()
            };
            if !body.is_empty() && !is_decor_only(body) {
                block.push(lines[k].to_owned());
            }
        }
        block.reverse();
        block.truncate(2);
        return block;
    }

    if lang != SkeletonLang::Py && prev_trim.ends_with("*/") {
        let floor = min_idx.max(prev_idx.saturating_sub(19));
        let mut open_idx = prev_idx;
        while open_idx > floor && !lines[open_idx].contains("/*") {
            open_idx -= 1;
        }
        if !lines[open_idx].contains("/*") {
            return Vec::new();
        }
        let open_trim = lines[open_idx].trim();
        if !open_trim.starts_with("/*") {
            return Vec::new();
        }
        if open_idx == prev_idx {
            if open_trim.find("*/") != Some(open_trim.len() - 2) {
                return Vec::new();
            }
        } else if open_trim.contains("*/") {
            return Vec::new();
        }
        if prev_idx - open_idx + 1 <= 2 {
            return lines[open_idx..=prev_idx]
                .iter()
                .map(|&l| l.to_owned())
                .collect();
        }
        let ind = leading_ws(lines[start_idx]);
        let mut summary = Vec::new();
        for &raw in &lines[open_idx..=prev_idx] {
            if summary.len() >= 2 {
                break;
            }
            let cleaned = raw
                .trim()
                .trim_start_matches('/')
                .trim_start_matches('*')
                .trim_end_matches('/')
                .trim_end_matches('*')
                .trim();
            if !cleaned.is_empty() && !cleaned.starts_with('@') && !is_decor_only(cleaned) {
                summary.push(cleaned.to_owned());
            }
        }
        if summary.len() == 1 {
            return vec![format!("{ind}/** {} */", summary[0])];
        }
        if summary.len() == 2 {
            return vec![
                format!("{ind}/** {}", summary[0]),
                format!("{ind} * {} */", summary[1]),
            ];
        }
    }

    Vec::new()
}

fn collapse_brace_callable(
    lines: &[&str],
    start_line: usize,
    end_line: usize,
    lang: SkeletonLang,
    is_container: bool,
) -> (Vec<String>, usize) {
    let start_idx = start_line.saturating_sub(1);
    let end_idx = lines
        .len()
        .saturating_sub(1)
        .min(end_line.saturating_sub(1));
    let b_lang = lang.brace_lang();
    let mut state = ScanState::default();
    let mut sig_lines: Vec<String> = Vec::new();
    let max_idx = end_idx.min(start_idx + 5);

    for (i, &line) in lines.iter().enumerate().take(max_idx + 1).skip(start_idx) {
        let scan = scan_braces_on_line(line, &mut state, b_lang, true, false);
        if scan.open > scan.close
            && let Some(open_idx) = scan.last_top_open_idx
        {
            let before = line[..open_idx].trim_end();
            let suffix = if is_container {
                "{".to_owned()
            } else {
                format!("{{ ... }} // L{start_line}-L{end_line}")
            };
            if !before.trim().is_empty() {
                sig_lines.push(format!("{before} {suffix}"));
            } else if let Some(last) = sig_lines.last_mut() {
                *last = format!("{} {suffix}", last.trim_end());
            } else if is_container {
                sig_lines.push(line.trim_end().to_owned());
            } else {
                sig_lines.push(format!("{}{suffix}", leading_ws(line)));
            }
            return (sig_lines, i + 1);
        }
        sig_lines.push(line.to_owned());
        if i == end_idx
            || (scan.ends_with_semi && state.paren_depth == 0 && scan.open == scan.close)
        {
            return (sig_lines, i + 1);
        }
    }

    if let Some(last) = sig_lines.last_mut() {
        let trimmed = last.trim_end().to_owned();
        if is_container {
            if !trimmed.ends_with('{') {
                *last = format!("{trimmed} ... {{");
            }
        } else if end_line > start_line {
            let tail = if max_idx < end_idx {
                format!(" ... {{ ... }} // L{start_line}-L{end_line}")
            } else {
                format!(" // L{start_line}-L{end_line}")
            };
            *last = format!("{trimmed}{tail}");
        }
    }
    (sig_lines, max_idx + 1)
}

fn collapse_python_callable(
    lines: &[&str],
    start_line: usize,
    end_line: usize,
    is_class: bool,
) -> (Vec<String>, usize) {
    static PY_DECL_RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^[ \t]*(?:async\s+def|def|class)\b").expect("py decl regex"));

    let start_idx = start_line.saturating_sub(1);
    let end_idx = lines
        .len()
        .saturating_sub(1)
        .min(end_line.saturating_sub(1));
    let mut def_idx = start_idx;
    let search_end = end_idx.min(start_idx + 12);
    for (k, &line) in lines
        .iter()
        .enumerate()
        .take(search_end + 1)
        .skip(start_idx)
    {
        if PY_DECL_RE.is_match(line) {
            def_idx = k;
            break;
        }
    }

    let mut out_lines: Vec<String> = Vec::new();
    for &line in lines.iter().take(def_idx).skip(start_idx) {
        if out_lines.len() >= 2 {
            break;
        }
        if line.trim().starts_with('@') {
            out_lines.push(line.to_owned());
        }
    }

    let mut bracket_depth = 0usize;
    let mut quote: Option<&'static [u8]> = None;
    let max_idx = end_idx.min(def_idx + 5);
    for (i, &line) in lines.iter().enumerate().take(max_idx + 1).skip(def_idx) {
        let bytes = line.as_bytes();
        let mut colon_pos: Option<usize> = None;
        let mut j = 0usize;
        while j < bytes.len() {
            if let Some(q) = quote {
                if bytes[j] == b'\\' {
                    j += 2;
                    continue;
                }
                if bytes[j..].starts_with(q) {
                    j += q.len();
                    quote = None;
                    continue;
                }
                j += 1;
            } else {
                let ch = bytes[j];
                if ch == b'#' {
                    break;
                }
                if bytes[j..].starts_with(b"\"\"\"") {
                    quote = Some(b"\"\"\"");
                    j += 3;
                    continue;
                }
                if bytes[j..].starts_with(b"'''") {
                    quote = Some(b"'''");
                    j += 3;
                    continue;
                }
                if ch == b'"' {
                    quote = Some(b"\"");
                    j += 1;
                    continue;
                }
                if ch == b'\'' {
                    quote = Some(b"'");
                    j += 1;
                    continue;
                }
                match ch {
                    b'(' | b'[' | b'{' => bracket_depth += 1,
                    b')' | b']' | b'}' => bracket_depth = bracket_depth.saturating_sub(1),
                    b':' if bracket_depth == 0 => {
                        colon_pos = Some(j);
                        break;
                    }
                    _ => {}
                }
                j += 1;
            }
        }
        if quote.is_some_and(|q| q.len() == 1) {
            quote = None;
        }
        if let Some(cp) = colon_pos {
            let prefix = line[..=cp].trim_end();
            if is_class {
                out_lines.push(prefix.to_owned());
            } else if end_line == start_line && line.chars().count() <= 120 {
                out_lines.push(line.to_owned());
            } else {
                out_lines.push(format!("{prefix} ... # L{start_line}-L{end_line}"));
            }
            return (out_lines, i + 1);
        }
        out_lines.push(line.to_owned());
    }

    if let Some(last) = out_lines.last_mut() {
        let trimmed = last.trim_end().to_owned();
        if is_class {
            *last = format!("{trimmed} ...:");
        } else {
            *last = format!("{trimmed} ... # L{start_line}-L{end_line}");
        }
    }
    (out_lines, max_idx + 1)
}

fn render_type_block(lines: &[&str], sym: &OutlineEntry, lang: SkeletonLang) -> Vec<String> {
    let s = sym.start_line.saturating_sub(1);
    let e = lines
        .len()
        .saturating_sub(1)
        .min(sym.end_line.saturating_sub(1));
    if e < s {
        return Vec::new();
    }
    if e - s + 1 <= 15 {
        return lines[s..=e].iter().map(|&l| l.to_owned()).collect();
    }
    let cmt = lang.comment_prefix();
    let last_trim = lines[e].trim();
    if last_trim == "}" || last_trim == "};" {
        let mut out: Vec<String> = lines[s..s + 13].iter().map(|&l| l.to_owned()).collect();
        out.push(format!(
            "  {cmt} ... (L{}-L{})",
            sym.start_line + 13,
            sym.end_line.saturating_sub(1)
        ));
        out.push(lines[e].to_owned());
        out
    } else {
        let mut out: Vec<String> = lines[s..s + 14].iter().map(|&l| l.to_owned()).collect();
        out.push(format!(
            "  {cmt} ... (L{}-L{})",
            sym.start_line + 14,
            sym.end_line
        ));
        out
    }
}

fn build_type_skeleton_block(
    doc_lines: Vec<String>,
    lines: &[&str],
    sym: &OutlineEntry,
    lang: SkeletonLang,
) -> SkeletonBlock {
    let rendered = render_type_block(lines, sym, lang);
    let mut full_lines = doc_lines.clone();
    full_lines.extend(rendered);
    let full_text = full_lines.join("\n");

    let s = sym.start_line.saturating_sub(1);
    let e = lines
        .len()
        .saturating_sub(1)
        .min(sym.end_line.saturating_sub(1));
    if e <= s {
        return SkeletonBlock {
            text: full_text,
            partial: None,
        };
    }
    let last_trim = lines[e].trim();
    let has_closing = last_trim == "}" || last_trim == "};";
    let interior_end_excl = if has_closing { e } else { e + 1 };
    let total_interior = interior_end_excl.saturating_sub(s + 1);
    if total_interior == 0 {
        return SkeletonBlock {
            text: full_text,
            partial: None,
        };
    }
    let max_stored = if has_closing { 12 } else { 13 };
    let stored_end = interior_end_excl.min(s + 1 + max_stored);
    let member_chunks: Vec<String> = lines[s + 1..stored_end]
        .iter()
        .map(|&l| l.to_owned())
        .collect();
    let extra_omitted_count = total_interior.saturating_sub(member_chunks.len());
    let first_member_indent = member_chunks.first().map_or("", |l| leading_ws(l));
    let base_indent = leading_ws(lines[s]);
    let member_indent = if !first_member_indent.is_empty() {
        first_member_indent.to_owned()
    } else {
        format!("{base_indent}  ")
    };
    let unit_label =
        if has_closing || matches!(sym.kind.as_str(), "interface" | "struct" | "enum" | "trait") {
            UnitLabel::Members
        } else {
            UnitLabel::Lines
        };
    SkeletonBlock {
        text: full_text,
        partial: Some(SkeletonPartialSpec {
            doc_lines,
            decl_lines: vec![lines[s].to_owned()],
            member_chunks,
            extra_omitted_count,
            closing_line: has_closing.then(|| lines[e].to_owned()),
            member_indent,
            unit_label,
        }),
    }
}

fn is_python_class_field_line(t: &str) -> bool {
    static PY_CTRL_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^(?:pass|return|raise|if|for|while|with|try|except|else|elif|assert)\b")
            .expect("py ctrl regex")
    });
    if t.is_empty() || t.len() > 300 || PY_CTRL_RE.is_match(t) {
        return false;
    }
    let bytes = t.as_bytes();
    let mut eq_idx: Option<usize> = None;
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'='
            && (i == 0 || !matches!(bytes[i - 1], b'=' | b'!' | b'<' | b'>'))
            && bytes.get(i + 1) != Some(&b'=')
        {
            eq_idx = Some(i);
            break;
        }
    }
    let lhs = eq_idx.map_or(t, |idx| t[..idx].trim_end());
    if lhs.is_empty() {
        return false;
    }
    let ident = if let Some((left, right)) = lhs.split_once(':') {
        if right.trim().is_empty() {
            return false;
        }
        left.trim_end()
    } else {
        lhs
    };
    let mut chars = ident.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn is_class_field_modifier(word: &str) -> bool {
    matches!(
        word,
        "public"
            | "private"
            | "protected"
            | "internal"
            | "static"
            | "readonly"
            | "final"
            | "volatile"
            | "const"
            | "override"
            | "declare"
            | "abstract"
            | "lateinit"
            | "val"
            | "var"
    )
}

fn is_class_member_field_line(t: &str) -> bool {
    if t.is_empty() || t.len() > 300 {
        return false;
    }
    let core = t.strip_suffix(';').unwrap_or(t).trim_end();
    if core.is_empty() {
        return false;
    }
    let bytes = core.as_bytes();
    let mut eq_idx: Option<usize> = None;
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'='
            && (i == 0 || !matches!(bytes[i - 1], b'=' | b'!' | b'<' | b'>'))
            && !matches!(bytes.get(i + 1), Some(b'=' | b'>'))
        {
            eq_idx = Some(i);
            break;
        }
    }
    let lhs = if let Some(idx) = eq_idx {
        if core[idx + 1..].trim().is_empty() {
            return false;
        }
        let left = core[..idx].trim_end();
        if left.is_empty() {
            return false;
        }
        left
    } else {
        core
    };

    let lhs_bytes = lhs.as_bytes();
    let mut colon_idx: Option<usize> = None;
    for (i, &b) in lhs_bytes.iter().enumerate() {
        if b == b':' && (i == 0 || lhs_bytes[i - 1] != b':') && lhs_bytes.get(i + 1) != Some(&b':')
        {
            colon_idx = Some(i);
            break;
        }
    }
    let decl_head = if let Some(idx) = colon_idx {
        let type_ann = lhs[idx + 1..].trim();
        if type_ann.is_empty() || type_ann.contains('=') {
            return false;
        }
        let head = lhs[..idx].trim_end();
        if head.is_empty() {
            return false;
        }
        head
    } else {
        lhs
    };

    let head_bytes = decl_head.as_bytes();
    let mut pos = 0usize;
    while pos < head_bytes.len() {
        let mut word_end = pos;
        while word_end < head_bytes.len() && head_bytes[word_end].is_ascii_lowercase() {
            word_end += 1;
        }
        if word_end == pos || word_end >= head_bytes.len() {
            break;
        }
        if !matches!(head_bytes[word_end], b' ' | b'\t') {
            break;
        }
        if !is_class_field_modifier(&decl_head[pos..word_end]) {
            break;
        }
        pos = word_end;
        while pos < head_bytes.len() && matches!(head_bytes[pos], b' ' | b'\t') {
            pos += 1;
        }
    }

    let rest = &decl_head[pos..];
    let mut chars = rest.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || matches!(first, '_' | '#' | '$'))
        && chars.all(|c| {
            c.is_ascii_alphanumeric()
                || matches!(
                    c,
                    '_' | ':' | '<' | '>' | ',' | '[' | ']' | '?' | '*' | '&' | ' '
                )
        })
}

fn scan_class_member_fields(
    lines: &[&str],
    header_end_line: usize,
    class_end_line: usize,
    children: &[&OutlineEntry],
    lang: SkeletonLang,
    class_indent: usize,
) -> Vec<(usize, String)> {
    static BRACE_SKIP_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"^(?:if|for|while|switch|case|default|return|throw|try|catch|finally|else|break|continue|super|this\.|\{|\})",
        )
        .expect("brace field skip regex")
    });

    let mut fields = Vec::new();
    let in_child = |ln: usize| {
        children
            .iter()
            .any(|c| ln >= c.start_line && ln <= c.end_line)
    };

    if lang == SkeletonLang::Py {
        let mut member_ind: Option<usize> = None;
        let max_ln = class_end_line.min(lines.len());
        for ln in (header_end_line + 1)..=max_ln {
            if fields.len() >= 12 {
                break;
            }
            if in_child(ln) {
                continue;
            }
            let raw = lines[ln - 1];
            let t = raw.trim();
            if t.is_empty()
                || t.len() > 300
                || t.starts_with('#')
                || t.starts_with("\"\"\"")
                || t.starts_with("'''")
            {
                continue;
            }
            let ind = leading_ws(raw)
                .bytes()
                .map(|b| if b == b'\t' { 4 } else { 1 })
                .sum::<usize>();
            if ind <= class_indent {
                continue;
            }
            let expected = *member_ind.get_or_insert(ind);
            if ind == expected && is_python_class_field_line(t) {
                fields.push((ln, cap_skeleton_line(raw, 140)));
            }
        }
        return fields;
    }

    let mut state = ScanState::default();
    let b_lang = lang.brace_lang();
    let mut depth = 0usize;
    let max_ln = class_end_line.min(lines.len());
    for ln in (header_end_line + 1)..max_ln {
        if fields.len() >= 12 {
            break;
        }
        let raw = lines[ln - 1];
        if in_child(ln) {
            depth = 0;
            state.in_block_comment = false;
            state.in_backtick = false;
            state.rust_raw_hashes = None;
            continue;
        }
        let skip = state.in_block_comment
            || state.in_backtick
            || state.rust_raw_hashes.is_some()
            || depth > 0;
        let scan = scan_braces_on_line(raw, &mut state, b_lang, false, false);
        depth = depth.saturating_add(scan.open).saturating_sub(scan.close);
        if skip || scan.open > scan.close {
            continue;
        }
        let t = raw.trim();
        if t.is_empty()
            || t.len() > 300
            || t.starts_with("//")
            || t.starts_with("/*")
            || t.starts_with('*')
            || t.contains('(')
            || BRACE_SKIP_RE.is_match(t)
        {
            continue;
        }
        if is_class_member_field_line(t) {
            fields.push((ln, cap_skeleton_line(raw, 140)));
        }
    }
    fields
}

fn find_balanced_const_end(lines: &[&str], start_idx: usize) -> usize {
    let mut state = ScanState::default();
    let mut brace_depth: isize = 0;
    let mut bracket_depth: isize = 0;
    let mut paren_depth: isize = 0;
    let max_scan = lines.len().min(start_idx + 2000);

    for (j, &line) in lines.iter().enumerate().take(max_scan).skip(start_idx) {
        let scan = scan_braces_on_line(line, &mut state, BraceLang::Js, false, false);
        brace_depth += scan.open as isize - scan.close as isize;
        bracket_depth += scan.open_bracket as isize - scan.close_bracket as isize;
        paren_depth += scan.open_paren as isize - scan.close_paren as isize;
        if brace_depth <= 0
            && bracket_depth <= 0
            && paren_depth <= 0
            && !state.in_backtick
            && !state.in_block_comment
            && state.template_expr_stack.is_empty()
        {
            if j == start_idx && scan.last_code_byte == b'=' && j + 1 < max_scan {
                continue;
            }
            return j + 1;
        }
    }
    start_idx + 1
}

fn scan_top_level_exported_consts(lines: &[&str], existing: &[OutlineEntry]) -> Vec<OutlineEntry> {
    static EXPORT_CONST_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^export\s+const\s+([A-Za-z_$][A-Za-z0-9_$]*)\b").expect("export const regex")
    });
    static EXPORT_CONST_ENUM_RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^export\s+const\s+enum\b").expect("export const enum regex"));

    let mut extras = Vec::new();
    let mut state = ScanState::default();
    for (i, &line) in lines.iter().enumerate() {
        let skip = state.in_block_comment || state.in_backtick;
        scan_braces_on_line(line, &mut state, BraceLang::Js, false, false);
        if skip || line.starts_with([' ', '\t']) || EXPORT_CONST_ENUM_RE.is_match(line) {
            continue;
        }
        let Some(caps) = EXPORT_CONST_RE.captures(line) else {
            continue;
        };
        let start_line = i + 1;
        if existing
            .iter()
            .any(|s| start_line >= s.start_line && start_line <= s.end_line)
        {
            continue;
        }
        let end_line = find_balanced_const_end(lines, i);
        extras.push(OutlineEntry {
            kind: "const".to_owned(),
            name: caps[1].to_owned(),
            start_line,
            end_line,
            depth: 0,
            detail: None,
        });
    }
    extras
}

fn find_const_rhs_delimiter(line: &str) -> Option<(u8, usize)> {
    let bytes = line.as_bytes();
    let mut angle = 0usize;
    let mut paren = 0usize;
    let mut brace = 0usize;
    let mut bracket = 0usize;
    let mut quote: Option<u8> = None;
    let mut in_block = false;
    let mut seen_eq = false;
    let mut k = 0usize;

    while k < bytes.len() {
        let ch = bytes[k];
        let next = bytes.get(k + 1).copied();
        if in_block {
            if ch == b'*' && next == Some(b'/') {
                in_block = false;
                k += 2;
            } else {
                k += 1;
            }
            continue;
        }
        if let Some(q) = quote {
            if ch == b'\\' {
                k += 2;
                continue;
            }
            if ch == q {
                quote = None;
            }
            k += 1;
            continue;
        }
        if ch == b'/' && next == Some(b'/') {
            break;
        }
        if ch == b'/' && next == Some(b'*') {
            in_block = true;
            k += 2;
            continue;
        }
        if matches!(ch, b'\'' | b'"' | b'`') {
            quote = Some(ch);
            k += 1;
            continue;
        }
        let prev = if k > 0 { bytes[k - 1] } else { 0 };
        if !seen_eq {
            match ch {
                b'(' => paren += 1,
                b')' => paren = paren.saturating_sub(1),
                b'{' => brace += 1,
                b'}' => brace = brace.saturating_sub(1),
                b'[' => bracket += 1,
                b']' => bracket = bracket.saturating_sub(1),
                b'<' => angle += 1,
                b'>' if prev != b'=' && angle > 0 => angle -= 1,
                b'=' if prev != b'='
                    && prev != b'!'
                    && !matches!(next, Some(b'=' | b'>'))
                    && angle == 0
                    && paren == 0
                    && brace == 0
                    && bracket == 0 =>
                {
                    seen_eq = true;
                }
                _ => {}
            }
        } else {
            match ch {
                b'(' => paren += 1,
                b')' => paren = paren.saturating_sub(1),
                b'<' => angle += 1,
                b'>' if prev != b'=' && angle > 0 => angle -= 1,
                b'{' | b'[' if paren == 0 && angle == 0 => return Some((ch, k)),
                _ => {}
            }
        }
        k += 1;
    }
    None
}

pub(crate) fn build_skeleton_section(
    rel_path: &str,
    path: &Path,
    lines: &[&str],
    entries: &[OutlineEntry],
) -> BuiltSkeletonSection {
    let Some(lang) = SkeletonLang::from_path(path) else {
        return format_standard_outline_section(rel_path, lines.len(), entries);
    };

    let extra_consts = if lang == SkeletonLang::Ts {
        scan_top_level_exported_consts(lines, entries)
    } else {
        Vec::new()
    };
    if entries.is_empty() && extra_consts.is_empty() {
        return format_standard_outline_section(rel_path, lines.len(), entries);
    }

    let mut all: Vec<OutlineEntry> = entries.to_vec();
    all.extend(extra_consts);
    all.sort_by(|a, b| {
        a.start_line
            .cmp(&b.start_line)
            .then_with(|| a.depth.cmp(&b.depth))
            .then_with(|| b.end_line.cmp(&a.end_line))
    });

    let mut top_indices: Vec<usize> = Vec::new();
    let mut covered = 0usize;
    for (idx, sym) in all.iter().enumerate() {
        if sym.start_line <= covered {
            continue;
        }
        top_indices.push(idx);
        covered = covered.max(sym.end_line);
    }

    let header = format!("## Skeleton: {rel_path} ({} lines)", lines.len());
    let mut blocks: Vec<SkeletonBlock> = Vec::new();

    let imports = extract_skeleton_imports(lines, lang);
    if !imports.is_empty() {
        let partial = if imports.len() > 1 {
            Some(SkeletonPartialSpec {
                doc_lines: Vec::new(),
                decl_lines: vec![imports[0].clone()],
                member_chunks: imports[1..].to_vec(),
                extra_omitted_count: 0,
                closing_line: None,
                member_indent: String::new(),
                unit_label: UnitLabel::Lines,
            })
        } else {
            None
        };
        blocks.push(SkeletonBlock {
            text: imports.join("\n"),
            partial,
        });
    }

    let mut prev_end = 0usize;
    for &top_idx in &top_indices {
        let sym = &all[top_idx];
        let doc_lines =
            extract_preceding_doc(lines, sym.start_line.saturating_sub(1), prev_end, lang);

        if is_type_kind(&sym.kind) {
            blocks.push(build_type_skeleton_block(doc_lines, lines, sym, lang));
        } else if is_container_kind(&sym.kind) {
            let mut children: Vec<&OutlineEntry> = Vec::new();
            let mut c_end = sym.start_line;
            for (c_idx, cand) in all.iter().enumerate() {
                if c_idx != top_idx
                    && cand.start_line > sym.start_line
                    && cand.end_line <= sym.end_line
                    && cand.start_line > c_end
                {
                    children.push(cand);
                    c_end = c_end.max(cand.end_line);
                }
            }
            let (hdr_lines, header_end_line) = if lang == SkeletonLang::Py {
                collapse_python_callable(lines, sym.start_line, sym.end_line, true)
            } else {
                collapse_brace_callable(lines, sym.start_line, sym.end_line, lang, true)
            };
            let ind = lines
                .get(sym.start_line.saturating_sub(1))
                .map_or("", |l| leading_ws(l));
            let class_indent = ind
                .bytes()
                .map(|b| if b == b'\t' { 4 } else { 1 })
                .sum::<usize>();
            let fields = scan_class_member_fields(
                lines,
                header_end_line,
                sym.end_line,
                &children,
                lang,
                class_indent,
            );

            enum MemberItem<'a> {
                Field(usize, String),
                Child(&'a OutlineEntry),
            }
            let mut members: Vec<MemberItem<'_>> = fields
                .into_iter()
                .map(|(ln, txt)| MemberItem::Field(ln, txt))
                .chain(children.into_iter().map(MemberItem::Child))
                .collect();
            members.sort_by_key(|m| match m {
                MemberItem::Field(ln, _) => *ln,
                MemberItem::Child(c) => c.start_line,
            });

            let has_closing = lang != SkeletonLang::Py && sym.end_line > header_end_line;
            let closing_line = has_closing.then(|| format!("{ind}}}"));

            if members.is_empty() && sym.end_line > header_end_line {
                let mut chunk = doc_lines;
                chunk.extend(hdr_lines);
                if lang == SkeletonLang::Py {
                    chunk.push(format!(
                        "{ind}    ... # L{}-L{}",
                        sym.start_line, sym.end_line
                    ));
                } else {
                    chunk.push(format!(
                        "{ind}  // ... (L{}-L{})",
                        sym.start_line, sym.end_line
                    ));
                    chunk.push(format!("{ind}}}"));
                }
                blocks.push(SkeletonBlock {
                    text: chunk.join("\n"),
                    partial: None,
                });
            } else {
                let mut member_chunks: Vec<String> = Vec::new();
                let mut m_prev = header_end_line;
                for item in members {
                    match item {
                        MemberItem::Field(ln, txt) => {
                            member_chunks.push(txt);
                            m_prev = m_prev.max(ln);
                        }
                        MemberItem::Child(c) => {
                            let mut c_lines = extract_preceding_doc(
                                lines,
                                c.start_line.saturating_sub(1),
                                m_prev,
                                lang,
                            );
                            let c_body = if is_type_kind(&c.kind) {
                                render_type_block(lines, c, lang)
                            } else if lang == SkeletonLang::Py {
                                collapse_python_callable(lines, c.start_line, c.end_line, false).0
                            } else {
                                collapse_brace_callable(
                                    lines,
                                    c.start_line,
                                    c.end_line,
                                    lang,
                                    false,
                                )
                                .0
                            };
                            c_lines.extend(c_body);
                            member_chunks.push(c_lines.join("\n"));
                            m_prev = m_prev.max(c.end_line);
                        }
                    }
                }

                let mut chunk_lines = doc_lines.clone();
                chunk_lines.extend(hdr_lines.clone());
                chunk_lines.extend(member_chunks.clone());
                if let Some(ref close) = closing_line {
                    chunk_lines.push(close.clone());
                }

                let detected_indent = member_chunks
                    .first()
                    .and_then(|c| c.lines().next())
                    .map_or("", leading_ws);
                let member_indent = if detected_indent.len() > ind.len() {
                    detected_indent.to_owned()
                } else if lang == SkeletonLang::Py {
                    format!("{ind}    ")
                } else {
                    format!("{ind}  ")
                };

                let partial = (!member_chunks.is_empty()).then_some(SkeletonPartialSpec {
                    doc_lines,
                    decl_lines: hdr_lines,
                    member_chunks,
                    extra_omitted_count: 0,
                    closing_line,
                    member_indent,
                    unit_label: UnitLabel::Members,
                });
                blocks.push(SkeletonBlock {
                    text: chunk_lines.join("\n"),
                    partial,
                });
            }
        } else if sym.kind == "const" {
            let mut chunk = doc_lines;
            let first = lines
                .get(sym.start_line.saturating_sub(1))
                .copied()
                .unwrap_or("");
            if sym.end_line <= sym.start_line {
                chunk.push(cap_skeleton_line(first, 160));
            } else if let Some((delim, idx)) = find_const_rhs_delimiter(first) {
                let placeholder = if delim == b'{' { "{ ... }" } else { "[ ... ]" };
                chunk.push(format!(
                    "{} {placeholder} // L{}-L{}",
                    first[..idx].trim_end(),
                    sym.start_line,
                    sym.end_line
                ));
            } else {
                chunk.push(format!(
                    "{} ... // L{}-L{}",
                    cap_skeleton_line(first.trim_end(), 120),
                    sym.start_line,
                    sym.end_line
                ));
            }
            blocks.push(SkeletonBlock {
                text: chunk.join("\n"),
                partial: None,
            });
        } else if lang == SkeletonLang::Py {
            let mut chunk = doc_lines;
            chunk.extend(collapse_python_callable(lines, sym.start_line, sym.end_line, false).0);
            blocks.push(SkeletonBlock {
                text: chunk.join("\n"),
                partial: None,
            });
        } else {
            let mut chunk = doc_lines;
            chunk.extend(
                collapse_brace_callable(lines, sym.start_line, sym.end_line, lang, false).0,
            );
            blocks.push(SkeletonBlock {
                text: chunk.join("\n"),
                partial: None,
            });
        }

        prev_end = prev_end.max(sym.end_line);
    }

    let body = blocks
        .iter()
        .map(|b| b.text.as_str())
        .collect::<Vec<_>>()
        .join("\n\n");
    let full_text = if body.is_empty() {
        header.clone()
    } else {
        format!("{header}\n{body}")
    };
    BuiltSkeletonSection::Skeleton {
        header,
        blocks,
        full_text,
    }
}

fn pick_outer_footer(omitted: usize, avail_bytes: usize) -> Option<String> {
    if omitted == 0 {
        return Some(String::new());
    }
    let candidates = [
        format!("\n... (+{omitted} more skeleton items omitted; use batch_read)"),
        format!("\n... (+{omitted} more items omitted)"),
        format!("\n... (+{omitted} omitted)"),
    ];
    candidates
        .into_iter()
        .find(|cand| cand.len() <= avail_bytes)
}

fn pick_member_omission(
    omitted: usize,
    member_indent: &str,
    unit_label: UnitLabel,
    avail_bytes: usize,
) -> Option<String> {
    let unit = unit_label.as_str();
    let candidates = [
        format!("\n{member_indent}... (+{omitted} more {unit} omitted)"),
        format!("\n... (+{omitted} {unit} omitted)"),
        format!("\n... (+{omitted} omitted)"),
    ];
    candidates
        .into_iter()
        .find(|cand| cand.len() <= avail_bytes)
}

fn pack_partial_block(
    block: &SkeletonBlock,
    avail_bytes: usize,
    require_member: bool,
) -> Option<String> {
    if avail_bytes == 0 {
        return None;
    }
    if let Some(ref partial) = block.partial {
        let close_str = partial
            .closing_line
            .as_deref()
            .map_or_else(String::new, |line| format!("\n{line}"));
        let close_bytes = close_str.len();

        let attempt = |header_lines: &[String]| -> Option<(String, usize)> {
            let hdr_text = header_lines.join("\n");
            let hdr_bytes = hdr_text.len();
            if hdr_bytes > avail_bytes {
                return None;
            }
            let mut used_bytes = hdr_bytes;
            let mut picked_members: Vec<&str> = Vec::new();
            let mut chosen_omit = String::new();
            let mut include_close = !close_str.is_empty();

            for (k, chunk) in partial.member_chunks.iter().enumerate() {
                let next_bytes = used_bytes + 1 + chunk.len();
                let rem_omitted =
                    (partial.member_chunks.len() - (k + 1)) + partial.extra_omitted_count;
                if rem_omitted == 0 {
                    if next_bytes + close_bytes <= avail_bytes {
                        picked_members.push(chunk.as_str());
                        chosen_omit.clear();
                        include_close = !close_str.is_empty();
                    }
                    break;
                }
                if next_bytes + close_bytes > avail_bytes {
                    break;
                }
                if let Some(omit) = pick_member_omission(
                    rem_omitted,
                    &partial.member_indent,
                    partial.unit_label,
                    avail_bytes - next_bytes - close_bytes,
                ) {
                    picked_members.push(chunk.as_str());
                    used_bytes = next_bytes;
                    chosen_omit = omit;
                    include_close = !close_str.is_empty();
                } else {
                    break;
                }
            }

            if !picked_members.is_empty() {
                let tail = if include_close {
                    format!("{chosen_omit}{close_str}")
                } else {
                    chosen_omit
                };
                let text = format!("{hdr_text}\n{}{tail}", picked_members.join("\n"));
                if text.len() <= avail_bytes {
                    return Some((text, picked_members.len()));
                }
            }

            if require_member {
                return None;
            }

            let total_omitted = partial.member_chunks.len() + partial.extra_omitted_count;
            if hdr_bytes + close_bytes <= avail_bytes
                && let Some(omit) = pick_member_omission(
                    total_omitted,
                    &partial.member_indent,
                    partial.unit_label,
                    avail_bytes - hdr_bytes - close_bytes,
                )
            {
                return Some((format!("{hdr_text}{omit}{close_str}"), 0));
            }
            if let Some(omit) = pick_member_omission(
                total_omitted,
                &partial.member_indent,
                partial.unit_label,
                avail_bytes - hdr_bytes,
            ) {
                return Some((format!("{hdr_text}{omit}"), 0));
            }
            None
        };

        if !partial.doc_lines.is_empty() {
            let mut with_doc_lines = partial.doc_lines.clone();
            with_doc_lines.extend(partial.decl_lines.clone());
            let with_doc = attempt(&with_doc_lines);
            if with_doc.as_ref().is_some_and(|(_, count)| *count > 0) {
                return with_doc.map(|(text, _)| text);
            }
            let no_doc = attempt(&partial.decl_lines);
            if no_doc
                .as_ref()
                .is_some_and(|(_, count)| *count > 0 || with_doc.is_none())
            {
                return no_doc.map(|(text, _)| text);
            }
            return with_doc.map(|(text, _)| text);
        }
        return attempt(&partial.decl_lines).map(|(text, _)| text);
    }

    if require_member {
        return None;
    }
    let raw_lines: Vec<&str> = block.text.lines().collect();
    if raw_lines.len() <= 1 {
        return None;
    }
    let suffix = "\n... (truncated)";
    if suffix.len() >= avail_bytes {
        return None;
    }
    let mut kept = Vec::new();
    let mut used = 0usize;
    for line in raw_lines {
        let sep = usize::from(!kept.is_empty());
        let next = used + sep + line.len();
        if next + suffix.len() <= avail_bytes {
            kept.push(line);
            used = next;
        } else {
            break;
        }
    }
    (!kept.is_empty()).then(|| format!("{}{suffix}", kept.join("\n")))
}

pub(crate) fn pack_section_to_budget(section: &BuiltSkeletonSection, byte_budget: usize) -> String {
    match section {
        BuiltSkeletonSection::Static { full_text } => full_text.clone(),
        BuiltSkeletonSection::Outline {
            header,
            lines,
            full_text,
        } => {
            if full_text.len() <= byte_budget {
                return full_text.clone();
            }
            let mut out = header.clone();
            let mut count = 0usize;
            for line in lines {
                let remaining = lines.len().saturating_sub(count + 1);
                let footer = if remaining > 0 {
                    format!("\n... (+{remaining} more symbols omitted)")
                } else {
                    String::new()
                };
                if out.len() + 1 + line.len() + footer.len() > byte_budget {
                    let omitted = lines.len().saturating_sub(count);
                    if omitted > 0 {
                        out.push_str(&format!("\n... (+{omitted} more symbols omitted)"));
                    }
                    break;
                }
                out.push('\n');
                out.push_str(line);
                count += 1;
            }
            out
        }
        BuiltSkeletonSection::Skeleton {
            header,
            blocks,
            full_text,
        } => {
            if full_text.len() <= byte_budget {
                return full_text.clone();
            }
            let mut picked: Vec<String> = Vec::new();
            let mut used_bytes = header.len();
            let mut outer_footer = String::new();

            for (i, block) in blocks.iter().enumerate() {
                let sep = if picked.is_empty() { 1 } else { 2 };
                let rem_after = blocks.len() - (i + 1);
                let next_bytes = used_bytes + sep + block.text.len();
                if next_bytes <= byte_budget
                    && let Some(cand_footer) =
                        pick_outer_footer(rem_after, byte_budget - next_bytes)
                {
                    picked.push(block.text.clone());
                    used_bytes = next_bytes;
                    outer_footer = cand_footer;
                    continue;
                }

                let mut chosen_partial: Option<String> = None;
                let mut chosen_footer = String::new();
                if rem_after == 0 {
                    if used_bytes + sep < byte_budget {
                        chosen_partial = pack_partial_block(
                            block,
                            byte_budget - (used_bytes + sep),
                            !picked.is_empty(),
                        );
                    }
                } else {
                    let footer_cands = [
                        format!("\n... (+{rem_after} more skeleton items omitted; use batch_read)"),
                        format!("\n... (+{rem_after} more items omitted)"),
                        format!("\n... (+{rem_after} omitted)"),
                    ];
                    for fc in footer_cands {
                        if used_bytes + sep + fc.len() >= byte_budget {
                            continue;
                        }
                        if let Some(partial) = pack_partial_block(
                            block,
                            byte_budget - (used_bytes + sep + fc.len()),
                            !picked.is_empty(),
                        ) {
                            chosen_partial = Some(partial);
                            chosen_footer = fc;
                            break;
                        }
                    }
                }

                if let Some(partial) = chosen_partial {
                    picked.push(partial);
                    outer_footer = chosen_footer;
                } else if !picked.is_empty()
                    && let Some(recomputed) =
                        pick_outer_footer(blocks.len() - i, byte_budget.saturating_sub(used_bytes))
                {
                    outer_footer = recomputed;
                }
                break;
            }

            if !picked.is_empty() {
                return format!("{header}\n{}{outer_footer}", picked.join("\n\n"));
            }
            if let Some(fallback_footer) =
                pick_outer_footer(blocks.len(), byte_budget.saturating_sub(header.len()))
            {
                format!("{header}{fallback_footer}")
            } else {
                header.clone()
            }
        }
    }
}
