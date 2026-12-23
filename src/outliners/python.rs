//! Pure-Rust O(N) Python outliner (indentation, triple-quotes, f-strings, decorators, PEP 695).

use std::sync::LazyLock;

use regex::Regex;

use super::{OutlineEntry, clip_chars, collapse_whitespace};

#[derive(Clone, Copy, PartialEq, Eq)]
enum PyQuote {
    Single,
    Double,
    TripleSingle,
    TripleDouble,
}

impl PyQuote {
    fn is_triple(self) -> bool {
        matches!(self, Self::TripleSingle | Self::TripleDouble)
    }

    fn as_bytes(self) -> &'static [u8] {
        match self {
            Self::Single => b"'",
            Self::Double => b"\"",
            Self::TripleSingle => b"'''",
            Self::TripleDouble => b"\"\"\"",
        }
    }
}

struct FExprFrame {
    quote: PyQuote,
    brace_depth: usize,
    base_bracket_depth: usize,
}

enum PyLexFrame {
    String {
        quote: PyQuote,
        is_fstring: bool,
    },
    Expr {
        brace_depth: usize,
        paren_depth: usize,
    },
}

struct ParsedDecorator {
    name: String,
    args: Option<String>,
}

struct PyRawEntry {
    indent: usize,
    raw_kind: PyRawKind,
    name: String,
    def_idx: usize,
    is_suite_block: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PyRawKind {
    Class,
    Callable,
    Type,
    Match,
}

struct SuiteFrame {
    kind: &'static str,
    indent: usize,
    end_line: usize,
}

fn indent_of(line: &str) -> usize {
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

fn is_python_fstring_prefix(bytes: &[u8], quote_idx: usize) -> bool {
    let mut k = quote_idx;
    while k > 0 && bytes[k - 1].is_ascii_alphabetic() {
        k -= 1;
    }
    if k > 0 && (bytes[k - 1].is_ascii_digit() || bytes[k - 1] == b'_') {
        return false;
    }
    let prefix = &bytes[k..quote_idx];
    prefix.eq_ignore_ascii_case(b"f")
        || prefix.eq_ignore_ascii_case(b"fr")
        || prefix.eq_ignore_ascii_case(b"rf")
}

fn is_python_pep695_type_alias(lines: &[&str], start_idx: usize) -> Option<String> {
    static TYPE_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^[ \t]*type\s+([A-Za-z_][A-Za-z0-9_]*)\s*(\[|=)").expect("python type regex")
    });
    let first_line = *lines.get(start_idx)?;
    let caps = TYPE_RE.captures(first_line)?;
    let name = caps.get(1)?.as_str();
    let delim = caps.get(2)?.as_str();
    let match_end = caps.get(0)?.end();

    if delim == "=" {
        return (first_line.as_bytes().get(match_end) != Some(&b'=')).then(|| name.to_owned());
    }

    let mut bracket = 0usize;
    let mut quote: Option<u8> = None;
    let max_line = (lines.len() - 1).min(start_idx + 8);
    for (ln, &text) in lines.iter().enumerate().take(max_line + 1).skip(start_idx) {
        let bytes = text.as_bytes();
        let mut c = if ln == start_idx { match_end - 1 } else { 0 };
        while c < bytes.len() {
            let ch = bytes[c];
            if let Some(q) = quote {
                if ch == b'\\' {
                    c += 2;
                    continue;
                }
                if ch == q {
                    quote = None;
                }
                c += 1;
                continue;
            }
            if ch == b'#' {
                break;
            }
            if ch == b'"' || ch == b'\'' {
                quote = Some(ch);
                c += 1;
                continue;
            }
            if ch == b'[' {
                bracket += 1;
            } else if ch == b']' {
                bracket = bracket.saturating_sub(1);
                if bracket == 0 {
                    let tail_end = (lines.len() - 1).min(ln + 2);
                    for (a, &tail_line) in lines.iter().enumerate().take(tail_end + 1).skip(ln) {
                        let tail = if a == ln {
                            &tail_line[c + 1..]
                        } else {
                            tail_line
                        };
                        let stripped = tail.split('#').next().unwrap_or(tail).trim_start();
                        if stripped.is_empty() {
                            continue;
                        }
                        return (stripped.starts_with('=') && !stripped.starts_with("=="))
                            .then(|| name.to_owned());
                    }
                    return None;
                }
            }
            c += 1;
        }
    }
    None
}

fn parse_python_match_subject(
    lines: &[&str],
    start_idx: usize,
    is_continuation: &[bool],
) -> Option<String> {
    let first_line = *lines.get(start_idx)?;
    let trimmed_start = first_line.trim_start_matches([' ', '\t']);
    let rest = trimmed_start.strip_prefix("match")?;
    let next_byte = rest.as_bytes().first().copied()?;
    if !matches!(next_byte, b' ' | b'\t' | b'(' | b'[') {
        return None;
    }

    let mut chunks = vec![rest];
    let mut k = start_idx + 1;
    while k < lines.len() && is_continuation[k] {
        chunks.push(lines[k]);
        k += 1;
    }

    let mut cleaned = String::new();
    let mut bracket = 0usize;
    let mut quote: Option<u8> = None;
    for chunk in chunks {
        let bytes = chunk.as_bytes();
        let mut c = 0usize;
        while c < bytes.len() {
            let ch = bytes[c];
            if let Some(q) = quote {
                if ch == b'\\' {
                    cleaned.push('\\');
                    c += 1;
                    if c < bytes.len() {
                        let escaped_ch = chunk[c..].chars().next().unwrap_or(' ');
                        cleaned.push(escaped_ch);
                        c += escaped_ch.len_utf8();
                    }
                    continue;
                }
                if ch == q {
                    quote = None;
                }
                if ch < 0x80 {
                    cleaned.push(ch as char);
                    c += 1;
                } else {
                    let ch_char = chunk[c..].chars().next().unwrap_or(' ');
                    cleaned.push(ch_char);
                    c += ch_char.len_utf8();
                }
                continue;
            }
            if ch == b'#' {
                break;
            }
            if ch == b'"' || ch == b'\'' {
                quote = Some(ch);
                cleaned.push(ch as char);
                c += 1;
                continue;
            }
            match ch {
                b'(' | b'[' | b'{' => {
                    bracket += 1;
                    cleaned.push(ch as char);
                    c += 1;
                }
                b')' | b']' | b'}' => {
                    bracket = bracket.saturating_sub(1);
                    cleaned.push(ch as char);
                    c += 1;
                }
                b'=' if bracket == 0
                    && !matches!(
                        c.checked_sub(1).and_then(|idx| bytes.get(idx)).copied(),
                        Some(b'=' | b'!' | b'<' | b'>' | b':')
                    )
                    && bytes.get(c + 1) != Some(&b'=') =>
                {
                    return None;
                }
                b if b < 0x80 => {
                    cleaned.push(b as char);
                    c += 1;
                }
                _ => {
                    let ch_char = chunk[c..].chars().next().unwrap_or(' ');
                    cleaned.push(ch_char);
                    c += ch_char.len_utf8();
                }
            }
        }
        cleaned.push(' ');
    }

    let trimmed = cleaned.trim();
    if bracket != 0 {
        return None;
    }
    let without_colon = trimmed.strip_suffix(':')?;
    let subject = collapse_whitespace(without_colon);
    if subject.is_empty() || matches!(subject.as_bytes()[0], b'=' | b':' | b',') {
        return None;
    }
    Some(clip_chars(&subject, 48))
}

fn match_python_string_start(bytes: &[u8], pos: usize) -> Option<(usize, PyQuote, bool)> {
    let ch = *bytes.get(pos)?;
    let (quote_start, is_fstring) = if ch == b'\'' || ch == b'"' {
        (pos, false)
    } else if pos == 0 || !(bytes[pos - 1].is_ascii_alphanumeric() || bytes[pos - 1] == b'_') {
        let b1 = bytes.get(pos + 1).copied();
        let b2 = bytes.get(pos + 2).copied();
        let p2 = b1.map(|second| [ch.to_ascii_lowercase(), second.to_ascii_lowercase()]);
        if matches!(
            p2,
            Some([b'r', b'f'] | [b'f', b'r'] | [b'r', b'b'] | [b'b', b'r'])
        ) && matches!(b2, Some(b'\'' | b'"'))
        {
            (pos + 2, matches!(p2, Some([b'r', b'f'] | [b'f', b'r'])))
        } else if matches!(ch.to_ascii_lowercase(), b'r' | b'u' | b'b' | b'f')
            && matches!(b1, Some(b'\'' | b'"'))
        {
            (pos + 1, ch.eq_ignore_ascii_case(&b'f'))
        } else {
            return None;
        }
    } else {
        return None;
    };

    let q_byte = bytes[quote_start];
    let (single, triple) = if q_byte == b'\'' {
        (PyQuote::Single, PyQuote::TripleSingle)
    } else {
        (PyQuote::Double, PyQuote::TripleDouble)
    };
    if bytes[quote_start..].starts_with(triple.as_bytes()) {
        Some((quote_start + 3, triple, is_fstring))
    } else {
        Some((quote_start + 1, single, is_fstring))
    }
}

fn step_python_lex_frame(bytes: &[u8], pos: usize, stack: &mut Vec<PyLexFrame>) -> usize {
    let ch = bytes[pos];
    let next = bytes.get(pos + 1).copied();
    match stack.last_mut() {
        Some(PyLexFrame::String { quote, is_fstring }) => {
            let quote = *quote;
            let is_fstring = *is_fstring;
            if ch == b'\\' && pos + 1 < bytes.len() {
                return pos + 2;
            }
            if is_fstring && ch == b'{' {
                if next == Some(b'{') {
                    return pos + 2;
                }
                stack.push(PyLexFrame::Expr {
                    brace_depth: 1,
                    paren_depth: 0,
                });
                return pos + 1;
            }
            if is_fstring && ch == b'}' && next == Some(b'}') {
                return pos + 2;
            }
            if quote.is_triple() {
                if bytes[pos..].starts_with(quote.as_bytes()) {
                    stack.pop();
                    return pos + 3;
                }
                return pos + 1;
            }
            if ch == quote.as_bytes()[0] || ch == b'\n' || ch == b'\r' {
                stack.pop();
            }
            pos + 1
        }
        Some(PyLexFrame::Expr {
            brace_depth,
            paren_depth,
        }) => {
            if ch == b'#' {
                let mut cur = pos + 1;
                while cur < bytes.len() && bytes[cur] != b'\n' {
                    cur += 1;
                }
                return cur;
            }
            if let Some((next_idx, quote, is_fstring)) = match_python_string_start(bytes, pos) {
                stack.push(PyLexFrame::String { quote, is_fstring });
                return next_idx;
            }
            if *brace_depth == 1 && *paren_depth == 0 && ch == b':' && next != Some(b'=') {
                let mut spec_depth = 1usize;
                let mut cur = pos + 1;
                while cur < bytes.len() && spec_depth > 0 {
                    if bytes[cur] == b'\\' && cur + 1 < bytes.len() {
                        cur += 2;
                        continue;
                    }
                    if bytes[cur] == b'{' {
                        spec_depth += 1;
                    } else if bytes[cur] == b'}' {
                        spec_depth -= 1;
                    }
                    cur += 1;
                }
                if spec_depth == 0 {
                    stack.pop();
                }
                return cur;
            }
            match ch {
                b'(' | b'[' => *paren_depth += 1,
                b')' | b']' => *paren_depth = paren_depth.saturating_sub(1),
                b'{' => *brace_depth += 1,
                b'}' => {
                    *brace_depth = brace_depth.saturating_sub(1);
                    if *brace_depth == 0 {
                        stack.pop();
                    }
                }
                _ => {}
            }
            pos + 1
        }
        None => pos + 1,
    }
}

fn split_top_level_python_args(args_text: &str) -> Vec<&str> {
    let bytes = args_text.as_bytes();
    let mut parts = Vec::new();
    let mut lex_stack = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    let mut k = 0usize;
    while k < bytes.len() {
        if !lex_stack.is_empty() {
            k = step_python_lex_frame(bytes, k, &mut lex_stack);
            continue;
        }
        if let Some((next_idx, quote, is_fstring)) = match_python_string_start(bytes, k) {
            lex_stack.push(PyLexFrame::String { quote, is_fstring });
            k = next_idx;
            continue;
        }
        match bytes[k] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = depth.saturating_sub(1),
            b',' if depth == 0 => {
                let seg = args_text[start..k].trim();
                if !seg.is_empty() {
                    parts.push(seg);
                }
                start = k + 1;
            }
            _ => {}
        }
        k += 1;
    }
    let tail = args_text[start..].trim();
    if !tail.is_empty() {
        parts.push(tail);
    }
    parts
}

fn extract_python_string_literal(expr: &str) -> Option<String> {
    let s = expr.trim();
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    let mut idx = 0usize;
    if bytes.len() >= 2
        && matches!(bytes[0], b'r' | b'R' | b'u' | b'U')
        && matches!(bytes[1], b'\'' | b'"')
    {
        idx = 1;
    }
    let q = *bytes.get(idx)?;
    if q != b'\'' && q != b'"' {
        return None;
    }
    if bytes.get(idx + 1) == Some(&q) && bytes.get(idx + 2) == Some(&q) {
        return None;
    }
    idx += 1;
    let mut out = String::new();
    while idx < bytes.len() {
        let ch = bytes[idx];
        if ch == b'\\' && idx + 1 < bytes.len() {
            let next = bytes[idx + 1];
            if next == b'\n' || next == b'\r' {
                return None;
            }
            out.push('\\');
            if next < 0x80 {
                out.push(next as char);
                idx += 2;
            } else {
                let c = s[idx + 1..].chars().next()?;
                out.push(c);
                idx += 1 + c.len_utf8();
            }
            continue;
        }
        if ch == q {
            let has_ctrl = out.bytes().any(|b| b < 0x20);
            return (idx == bytes.len() - 1 && !has_ctrl).then_some(out);
        }
        if matches!(ch, b'\n' | b'\r' | b'\t') {
            return None;
        }
        if ch < 0x80 {
            out.push(ch as char);
            idx += 1;
        } else {
            let c = s[idx..].chars().next()?;
            out.push(c);
            idx += c.len_utf8();
        }
    }
    None
}

fn skip_decorator_expression(bytes: &[u8], i: &mut usize, at_line_start: &mut bool) {
    let mut lex_stack = Vec::new();
    let mut expr_depth = 0usize;
    while *i < bytes.len() {
        if !lex_stack.is_empty() {
            *i = step_python_lex_frame(bytes, *i, &mut lex_stack);
            continue;
        }
        let cur = bytes[*i];
        if cur == b'\n' {
            *i += 1;
            if expr_depth == 0 {
                *at_line_start = true;
                return;
            }
            continue;
        }
        if cur == b'\r' {
            *i += 1;
            if bytes.get(*i) == Some(&b'\n') {
                *i += 1;
            }
            if expr_depth == 0 {
                *at_line_start = true;
                return;
            }
            continue;
        }
        if cur == b'#' {
            while *i < bytes.len() && bytes[*i] != b'\n' {
                *i += 1;
            }
            continue;
        }
        if cur == b'\\' {
            if bytes.get(*i + 1) == Some(&b'\n') {
                *i += 2;
                continue;
            }
            if bytes.get(*i + 1) == Some(&b'\r') && bytes.get(*i + 2) == Some(&b'\n') {
                *i += 3;
                continue;
            }
            *i += 1;
            continue;
        }
        if let Some((next_idx, quote, is_fstring)) = match_python_string_start(bytes, *i) {
            lex_stack.push(PyLexFrame::String { quote, is_fstring });
            *i = next_idx;
            continue;
        }
        match cur {
            b'(' | b'[' | b'{' => expr_depth += 1,
            b')' | b']' | b'}' => expr_depth = expr_depth.saturating_sub(1),
            _ => {}
        }
        *i += 1;
    }
    *at_line_start = true;
}

fn is_valid_decorator_name(name: &str) -> bool {
    if name.is_empty() {
        return false;
    }
    name.split('.').all(|part| {
        let mut chars = part.chars();
        let Some(first) = chars.next() else {
            return false;
        };
        (first.is_ascii_alphabetic() || first == '_')
            && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
    })
}

fn parse_python_decorators(raw_block: &str) -> Vec<ParsedDecorator> {
    let bytes = raw_block.as_bytes();
    let mut parsed = Vec::new();
    let mut i = 0usize;
    let mut at_line_start = true;

    while i < bytes.len() {
        let ch = bytes[i];
        if ch == b'\n' || ch == b'\r' {
            i += 1;
            at_line_start = true;
            continue;
        }
        if ch == b' ' || ch == b'\t' {
            i += 1;
            continue;
        }
        if ch == b'#' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            if bytes.get(i) == Some(&b'\n') {
                i += 1;
            }
            at_line_start = true;
            continue;
        }
        if !at_line_start || ch != b'@' {
            at_line_start = false;
            skip_decorator_expression(bytes, &mut i, &mut at_line_start);
            continue;
        }

        i += 1;
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
            i += 1;
        }
        let name_start = i;
        while i < bytes.len()
            && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'_' | b'.' | b' ' | b'\t'))
        {
            i += 1;
        }
        let compact_name: String = raw_block[name_start..i]
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        if !is_valid_decorator_name(&compact_name) {
            skip_decorator_expression(bytes, &mut i, &mut at_line_start);
            continue;
        }

        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
            i += 1;
        }
        let next_ch = bytes.get(i).copied();
        if next_ch != Some(b'(') {
            if matches!(next_ch, None | Some(b'\n' | b'\r' | b'#')) {
                parsed.push(ParsedDecorator {
                    name: compact_name,
                    args: None,
                });
            }
            skip_decorator_expression(bytes, &mut i, &mut at_line_start);
            continue;
        }

        i += 1;
        let mut paren_depth = 1usize;
        let mut lex_stack = Vec::new();
        let mut arg_chunks = String::new();
        let mut seg_start = i;
        let mut closed = false;

        while i < bytes.len() && paren_depth > 0 {
            if !lex_stack.is_empty() {
                i = step_python_lex_frame(bytes, i, &mut lex_stack);
                continue;
            }
            let cur = bytes[i];
            if cur == b'#' {
                arg_chunks.push_str(&raw_block[seg_start..i]);
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                if bytes.get(i) == Some(&b'\n') {
                    arg_chunks.push('\n');
                    i += 1;
                }
                seg_start = i;
                continue;
            }
            if let Some((next_idx, quote, is_fstring)) = match_python_string_start(bytes, i) {
                lex_stack.push(PyLexFrame::String { quote, is_fstring });
                i = next_idx;
                continue;
            }
            if cur == b'(' {
                paren_depth += 1;
            } else if cur == b')' {
                paren_depth -= 1;
                if paren_depth == 0 {
                    arg_chunks.push_str(&raw_block[seg_start..i]);
                    i += 1;
                    closed = true;
                    break;
                }
            }
            i += 1;
        }

        if closed {
            parsed.push(ParsedDecorator {
                name: compact_name,
                args: Some(arg_chunks),
            });
        }
        skip_decorator_expression(bytes, &mut i, &mut at_line_start);
    }

    parsed
}

fn is_route_verb(verb: &str) -> bool {
    matches!(
        verb,
        "route" | "api_route" | "get" | "post" | "put" | "delete" | "patch" | "options" | "head"
    )
}

fn is_non_route_receiver(receiver: &str) -> bool {
    receiver == "cache"
        || receiver
            .split('.')
            .any(|seg| matches!(seg, "mock" | "mocker" | "responses" | "respx" | "httpretty"))
}

fn extract_python_decorator_detail(
    lines: &[&str],
    from_idx: usize,
    to_idx: usize,
) -> Option<String> {
    if from_idx >= to_idx {
        return None;
    }
    let block = lines[from_idx..to_idx].join("\n");
    let decorators = parse_python_decorators(&block);
    if decorators.is_empty() {
        return None;
    }

    static PATH_KW_RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^(?:path|rule)\s*=\s*(?s:(.+))$").expect("path kw regex"));
    static METHODS_KW_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^methods\s*=\s*([\[\(\{](?s:.*)[\]\)\}])$").expect("methods kw regex")
    });
    static ANY_KW_RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^[A-Za-z_][A-Za-z0-9_]*\s*=").expect("any kw regex"));

    let mut tags = Vec::new();
    for dec in &decorators {
        let Some((receiver, verb)) = dec.name.rsplit_once('.') else {
            continue;
        };
        if !is_route_verb(verb) {
            continue;
        }
        let Some(args) = dec.args.as_deref() else {
            continue;
        };
        if is_non_route_receiver(receiver) {
            continue;
        }

        let top_args = split_top_level_python_args(args);
        let mut route_path: Option<String> = None;
        let mut kw_methods_expr: Option<&str> = None;

        for &arg in &top_args {
            if route_path.is_none()
                && let Some(caps) = PATH_KW_RE.captures(arg)
            {
                route_path = extract_python_string_literal(&caps[1]);
            }
            if kw_methods_expr.is_none()
                && let Some(caps) = METHODS_KW_RE.captures(arg)
            {
                kw_methods_expr = caps.get(1).map(|m| m.as_str());
            }
        }
        if route_path.is_none()
            && let Some(&first) = top_args.first()
            && !ANY_KW_RE.is_match(first)
        {
            route_path = extract_python_string_literal(first);
        }
        let Some(route_path) = route_path else {
            continue;
        };
        if !route_path.starts_with('/') {
            continue;
        }

        let display_path = if route_path.chars().count() > 100 {
            format!("{}...", clip_chars(&route_path, 97))
        } else {
            route_path
        };

        let mut method_label = if verb == "route" || verb == "api_route" {
            String::new()
        } else {
            verb.to_ascii_uppercase()
        };
        if method_label.is_empty()
            && let Some(expr) = kw_methods_expr
            && expr.len() >= 2
        {
            let inner = &expr[1..expr.len() - 1];
            let methods: Vec<String> = split_top_level_python_args(inner)
                .into_iter()
                .filter_map(extract_python_string_literal)
                .filter(|val| !val.is_empty() && val.bytes().all(|b| b.is_ascii_alphabetic()))
                .map(|val| val.to_ascii_uppercase())
                .collect();
            if !methods.is_empty() {
                method_label = methods.join("|");
            }
        }
        if method_label.is_empty() {
            tags.push(format!("route {display_path}"));
        } else {
            tags.push(format!("route {method_label} {display_path}"));
        }
        if tags.len() >= 2 {
            break;
        }
    }

    if tags.is_empty() {
        for dec in &decorators {
            if dec.name == "dataclass" || dec.name == "dataclasses.dataclass" {
                tags.push("@dataclass".to_owned());
                break;
            }
            if dec.name == "pytest.fixture" {
                tags.push("@pytest.fixture".to_owned());
                break;
            }
        }
    }

    (!tags.is_empty()).then(|| format!("({})", tags.join("; ")))
}

pub(crate) fn extract(lines: &[&str]) -> Vec<OutlineEntry> {
    static DEF_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^([ \t]*)(async\s+def|def|class)\s+([A-Za-z_][A-Za-z0-9_]*)")
            .expect("python def regex")
    });

    let mut is_continuation = vec![false; lines.len()];
    let mut in_string_continuation = vec![false; lines.len()];
    let mut active_quote: Option<PyQuote> = None;
    let mut active_triple_is_fstring = false;
    let mut active_single_quote: Option<PyQuote> = None;
    let mut active_single_is_fstring = false;
    let mut bracket_depth = 0usize;
    let mut backslash_continued = false;
    let mut f_expr_stack: Vec<FExprFrame> = Vec::new();

    for (i, &line) in lines.iter().enumerate() {
        in_string_continuation[i] =
            active_quote.is_some() || active_single_quote.is_some() || backslash_continued;
        if !in_string_continuation[i]
            && (bracket_depth > 0 || !f_expr_stack.is_empty())
            && DEF_RE.is_match(line)
        {
            bracket_depth = 0;
            f_expr_stack.clear();
            let def_indent = indent_of(line);
            for k in (0..i).rev() {
                if in_string_continuation[k] {
                    break;
                }
                let t = lines[k].trim();
                if t.is_empty() || t.starts_with('#') {
                    is_continuation[k] = false;
                    continue;
                }
                if t.starts_with('@') && indent_of(lines[k]) == def_indent {
                    is_continuation[k] = false;
                    continue;
                }
                break;
            }
        }
        is_continuation[i] =
            in_string_continuation[i] || bracket_depth > 0 || !f_expr_stack.is_empty();
        backslash_continued = false;

        let bytes = line.as_bytes();
        let len = bytes.len();
        let mut j = 0usize;
        while j < len {
            if let Some(aq) = active_quote {
                if bytes[j] == b'\\' {
                    j += 2;
                    continue;
                }
                if active_triple_is_fstring {
                    if bytes[j] == b'{' {
                        if bytes.get(j + 1) == Some(&b'{') {
                            j += 2;
                            continue;
                        }
                        f_expr_stack.push(FExprFrame {
                            quote: aq,
                            brace_depth: 1,
                            base_bracket_depth: bracket_depth,
                        });
                        active_quote = None;
                        active_triple_is_fstring = false;
                        j += 1;
                        continue;
                    }
                    if bytes[j] == b'}' && bytes.get(j + 1) == Some(&b'}') {
                        j += 2;
                        continue;
                    }
                }
                if bytes[j..].starts_with(aq.as_bytes()) {
                    active_quote = None;
                    active_triple_is_fstring = false;
                    j += 3;
                    continue;
                }
                j += 1;
            } else if let Some(sq) = active_single_quote {
                if bytes[j] == b'\\' {
                    if j + 1 == len {
                        backslash_continued = true;
                        break;
                    }
                    j += 2;
                    continue;
                }
                if active_single_is_fstring {
                    if bytes[j] == b'{' {
                        if bytes.get(j + 1) == Some(&b'{') {
                            j += 2;
                            continue;
                        }
                        f_expr_stack.push(FExprFrame {
                            quote: sq,
                            brace_depth: 1,
                            base_bracket_depth: bracket_depth,
                        });
                        active_single_quote = None;
                        active_single_is_fstring = false;
                        j += 1;
                        continue;
                    }
                    if bytes[j] == b'}' && bytes.get(j + 1) == Some(&b'}') {
                        j += 2;
                        continue;
                    }
                }
                if bytes[j] == sq.as_bytes()[0] {
                    active_single_quote = None;
                    active_single_is_fstring = false;
                    j += 1;
                    continue;
                }
                j += 1;
            } else {
                if bytes[j] == b'#' {
                    break;
                }
                if bytes[j..].starts_with(b"\"\"\"") || bytes[j..].starts_with(b"'''") {
                    active_quote = Some(if bytes[j] == b'"' {
                        PyQuote::TripleDouble
                    } else {
                        PyQuote::TripleSingle
                    });
                    active_triple_is_fstring = is_python_fstring_prefix(bytes, j);
                    j += 3;
                    continue;
                }
                if bytes[j] == b'"' || bytes[j] == b'\'' {
                    active_single_quote = Some(if bytes[j] == b'"' {
                        PyQuote::Double
                    } else {
                        PyQuote::Single
                    });
                    active_single_is_fstring = is_python_fstring_prefix(bytes, j);
                    j += 1;
                    continue;
                }
                if let Some(top) = f_expr_stack.last_mut() {
                    if top.brace_depth == 1
                        && bracket_depth == top.base_bracket_depth
                        && bytes[j] == b':'
                        && bytes.get(j + 1) != Some(&b'=')
                    {
                        let mut spec_depth = 1usize;
                        j += 1;
                        while j < len && spec_depth > 0 {
                            if bytes[j] == b'\\' {
                                j += 2;
                                continue;
                            }
                            if bytes[j] == b'{' {
                                spec_depth += 1;
                            } else if bytes[j] == b'}' {
                                spec_depth -= 1;
                            }
                            j += 1;
                        }
                        if spec_depth == 0
                            && let Some(popped) = f_expr_stack.pop()
                        {
                            if popped.quote.is_triple() {
                                active_quote = Some(popped.quote);
                                active_triple_is_fstring = true;
                            } else {
                                active_single_quote = Some(popped.quote);
                                active_single_is_fstring = true;
                            }
                        }
                        continue;
                    }
                    if bytes[j] == b'{' {
                        top.brace_depth += 1;
                        bracket_depth += 1;
                        j += 1;
                        continue;
                    }
                    if bytes[j] == b'}' {
                        if top.brace_depth == 1 {
                            if let Some(popped) = f_expr_stack.pop() {
                                if popped.quote.is_triple() {
                                    active_quote = Some(popped.quote);
                                    active_triple_is_fstring = true;
                                } else {
                                    active_single_quote = Some(popped.quote);
                                    active_single_is_fstring = true;
                                }
                            }
                            j += 1;
                            continue;
                        }
                        top.brace_depth -= 1;
                        bracket_depth = bracket_depth.saturating_sub(1);
                        j += 1;
                        continue;
                    }
                }
                match bytes[j] {
                    b'(' | b'[' | b'{' => bracket_depth += 1,
                    b')' | b']' | b'}' => bracket_depth = bracket_depth.saturating_sub(1),
                    b'\\' if j + 1 == len => backslash_continued = true,
                    _ => {}
                }
                j += 1;
            }
        }
        if active_single_quote.is_some() && !backslash_continued {
            active_single_quote = None;
            active_single_is_fstring = false;
        }
    }

    let mut raw: Vec<PyRawEntry> = Vec::new();
    for (i, &line) in lines.iter().enumerate() {
        if is_continuation[i] {
            continue;
        }
        let indent = indent_of(line);
        if let Some(caps) = DEF_RE.captures(line) {
            raw.push(PyRawEntry {
                indent,
                raw_kind: if &caps[2] == "class" {
                    PyRawKind::Class
                } else {
                    PyRawKind::Callable
                },
                name: caps[3].to_owned(),
                def_idx: i,
                is_suite_block: true,
            });
            continue;
        }
        if let Some(alias_name) = is_python_pep695_type_alias(lines, i) {
            raw.push(PyRawEntry {
                indent,
                raw_kind: PyRawKind::Type,
                name: alias_name,
                def_idx: i,
                is_suite_block: false,
            });
            continue;
        }
        if let Some(subject) = parse_python_match_subject(lines, i, &is_continuation) {
            raw.push(PyRawEntry {
                indent,
                raw_kind: PyRawKind::Match,
                name: subject,
                def_idx: i,
                is_suite_block: true,
            });
        }
    }

    let mut symbols = Vec::new();
    let mut suite_stack: Vec<SuiteFrame> = Vec::new();

    for (idx, item) in raw.iter().enumerate() {
        while let Some(top) = suite_stack.last() {
            if item.def_idx + 1 > top.end_line || item.indent <= top.indent {
                suite_stack.pop();
            } else {
                break;
            }
        }

        let mut start_idx = item.def_idx;
        if matches!(item.raw_kind, PyRawKind::Class | PyRawKind::Callable) {
            let prev_floor = idx.checked_sub(1).map(|prev| raw[prev].def_idx);
            let mut j = item.def_idx;
            while j > 0 {
                j -= 1;
                if prev_floor.is_some_and(|floor| j <= floor) {
                    break;
                }
                if is_continuation[j] || lines[j].trim().is_empty() {
                    continue;
                }
                let trimmed = lines[j].trim_start();
                if trimmed.starts_with('#') {
                    continue;
                }
                if !trimmed.starts_with('@') || indent_of(lines[j]) != item.indent {
                    break;
                }
                start_idx = j;
            }
        }

        let mut end_idx = item.def_idx;
        if !item.is_suite_block {
            while end_idx + 1 < lines.len() && is_continuation[end_idx + 1] {
                end_idx += 1;
            }
        } else {
            end_idx = lines.len().saturating_sub(1);
            for (j, &cand) in lines.iter().enumerate().skip(item.def_idx + 1) {
                if is_continuation[j] {
                    continue;
                }
                let trimmed = cand.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    continue;
                }
                if indent_of(cand) <= item.indent {
                    end_idx = j - 1;
                    break;
                }
            }
            while end_idx > item.def_idx {
                let trimmed = lines[end_idx].trim();
                let is_outer_comment = !is_continuation[end_idx]
                    && trimmed.starts_with('#')
                    && indent_of(lines[end_idx]) <= item.indent;
                if !trimmed.is_empty() && !is_outer_comment {
                    break;
                }
                end_idx -= 1;
            }
        }

        let in_class = suite_stack.iter().any(|frame| frame.kind == "class");
        let final_kind = match item.raw_kind {
            PyRawKind::Class => "class",
            PyRawKind::Callable => {
                if in_class {
                    "method"
                } else {
                    "function"
                }
            }
            PyRawKind::Type => "type",
            PyRawKind::Match => "match",
        };
        let depth = if !suite_stack.is_empty() {
            suite_stack.len().min(2)
        } else if item.indent > 0 {
            1
        } else {
            0
        };

        let detail = if matches!(item.raw_kind, PyRawKind::Class | PyRawKind::Callable) {
            extract_python_decorator_detail(lines, start_idx, item.def_idx)
        } else {
            None
        };
        symbols.push(OutlineEntry {
            kind: final_kind.to_owned(),
            name: item.name.clone(),
            start_line: start_idx + 1,
            end_line: end_idx + 1,
            depth,
            detail,
        });

        if item.is_suite_block {
            suite_stack.push(SuiteFrame {
                kind: final_kind,
                indent: item.indent,
                end_line: end_idx + 1,
            });
        }
    }

    symbols
}
