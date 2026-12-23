//! Linear-time brace, comment, string, template, and regex scanner.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BraceLang {
    Js,
    Go,
    Rust,
    Css,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct ScanState {
    pub(crate) in_block_comment: bool,
    pub(crate) template_expr_stack: Vec<usize>,
    pub(crate) in_backtick: bool,
    pub(crate) paren_depth: usize,
    pub(crate) rust_raw_hashes: Option<usize>,
}

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct BraceScan {
    pub(crate) open: usize,
    pub(crate) close: usize,
    pub(crate) open_paren: usize,
    pub(crate) close_paren: usize,
    pub(crate) open_bracket: usize,
    pub(crate) close_bracket: usize,
    pub(crate) ends_with_semi: bool,
    pub(crate) last_code_byte: u8,
    pub(crate) last_top_open_idx: Option<usize>,
}

/// Per-line memoization for `find_closing_regex_slash_on_line` so adversarial lines
/// with repeated unclosed character classes stay strictly O(N).
#[derive(Clone, Debug)]
pub(crate) struct LineRegexCache {
    failed_classes: Vec<usize>,
    cursor: usize,
    no_close_out_from: usize,
}

impl LineRegexCache {
    pub(crate) fn new(line_end: usize) -> Self {
        Self {
            failed_classes: Vec::new(),
            cursor: 0,
            no_close_out_from: line_end,
        }
    }
}

fn is_ws_byte(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n' | 0x0C | 0x0B)
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}

pub(crate) fn is_regex_start_context(bytes: &[u8], slash_idx: usize, line_start: usize) -> bool {
    let mut j = slash_idx;
    while j > line_start && is_ws_byte(bytes[j - 1]) {
        j -= 1;
    }
    if j <= line_start {
        return true;
    }
    let idx = j - 1;
    let prev = bytes[idx];
    if prev == b'!' {
        let mut b = idx;
        while b > line_start && is_ws_byte(bytes[b - 1]) {
            b -= 1;
        }
        if b > line_start {
            let bc = bytes[b - 1];
            if is_ident_byte(bc) || matches!(bc, b')' | b']' | b'\'' | b'`' | b'"') {
                return false;
            }
        }
        return true;
    }
    if (prev == b'+' || prev == b'-') && idx > line_start && bytes[idx - 1] == prev {
        let mut b = idx - 1;
        while b > line_start && is_ws_byte(bytes[b - 1]) {
            b -= 1;
        }
        if b > line_start {
            let bc = bytes[b - 1];
            if is_ident_byte(bc) || matches!(bc, b')' | b']') {
                return false;
            }
        }
    }
    if b"=(,:![&|?{};~+-*%^<>".contains(&prev) {
        return true;
    }
    let mut k = idx + 1;
    while k > line_start && is_ident_byte(bytes[k - 1]) {
        k -= 1;
    }
    let word = &bytes[k..=idx];
    matches!(
        word,
        b"return" | b"case" | b"throw" | b"in" | b"of" | b"typeof" | b"void" | b"delete" | b"new"
    )
}

pub(crate) fn find_closing_regex_slash_on_line(
    bytes: &[u8],
    open_slash_idx: usize,
    line_end: usize,
    cache: &mut LineRegexCache,
) -> Option<usize> {
    if open_slash_idx + 1 >= cache.no_close_out_from {
        return None;
    }

    let mut enclosing_fail_end: Option<usize> = None;
    if !cache.failed_classes.is_empty() {
        while cache.cursor + 1 < cache.failed_classes.len()
            && cache.failed_classes[cache.cursor + 1] <= open_slash_idx
        {
            cache.cursor += 2;
        }
        if cache.cursor + 1 < cache.failed_classes.len()
            && open_slash_idx >= cache.failed_classes[cache.cursor]
            && open_slash_idx < cache.failed_classes[cache.cursor + 1]
        {
            enclosing_fail_end = Some(cache.failed_classes[cache.cursor + 1]);
        }
    }

    let mut escaped = false;
    let mut in_class = false;
    let mut class_start = 0usize;
    let mut local_classes: Vec<usize> = Vec::new();

    for (i, &ch) in bytes
        .iter()
        .enumerate()
        .take(line_end)
        .skip(open_slash_idx + 1)
    {
        if !in_class && enclosing_fail_end.is_some_and(|end| i >= end) {
            return None;
        }
        if escaped {
            escaped = false;
            continue;
        }
        if ch == b'\\' {
            escaped = true;
            continue;
        }
        if in_class {
            if ch == b']' {
                in_class = false;
                if enclosing_fail_end.is_none() {
                    local_classes.push(class_start);
                    local_classes.push(i);
                }
            }
            continue;
        }
        if ch == b'[' {
            if enclosing_fail_end.is_some() {
                return None;
            }
            in_class = true;
            class_start = i;
            continue;
        }
        if ch == b'/' {
            return Some(i);
        }
    }

    if enclosing_fail_end.is_none() {
        if in_class {
            local_classes.push(class_start);
            local_classes.push(line_end);
        }
        if !local_classes.is_empty() {
            cache.failed_classes.extend(local_classes);
        } else if open_slash_idx + 1 < cache.no_close_out_from {
            cache.no_close_out_from = open_slash_idx + 1;
        }
    }

    None
}

pub(crate) fn is_jsx_self_closing_slash(bytes: &[u8], slash_idx: usize, line_start: usize) -> bool {
    if bytes.get(slash_idx + 1) != Some(&b'>') {
        return false;
    }
    let mut j = slash_idx;
    while j > line_start && is_ws_byte(bytes[j - 1]) {
        j -= 1;
    }
    if j > line_start && bytes[j - 1] != b'}' {
        return false;
    }
    bytes.get(slash_idx + 2) != Some(&b'/')
}

pub(crate) fn scan_braces_on_line(
    line: &str,
    state: &mut ScanState,
    lang: BraceLang,
    ignore_braces_in_parens_before_open: bool,
    already_seen_open: bool,
) -> BraceScan {
    let bytes = line.as_bytes();
    let len = bytes.len();
    let mut scan = BraceScan::default();
    let mut paren_depth = state.paren_depth;
    let mut seen_open = already_seen_open;
    let mut in_single = false;
    let mut in_double = false;
    let mut escape = false;
    let mut regex_cache: Option<LineRegexCache> = None;

    let mut i = 0usize;
    while i < len {
        let ch = bytes[i];
        let next = bytes.get(i + 1).copied();

        if state.in_block_comment {
            if ch == b'*' && next == Some(b'/') {
                state.in_block_comment = false;
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }

        if lang == BraceLang::Rust
            && let Some(needed) = state.rust_raw_hashes
        {
            if ch == b'"'
                && i + 1 + needed <= len
                && bytes[i + 1..i + 1 + needed].iter().all(|&b| b == b'#')
            {
                state.rust_raw_hashes = None;
                scan.last_code_byte = b'"';
                i += 1 + needed;
            } else {
                i += 1;
            }
            continue;
        }

        if escape {
            escape = false;
            i += 1;
            continue;
        }

        if state.in_backtick {
            if ch == b'\\' && lang != BraceLang::Go {
                escape = true;
                i += 1;
            } else if ch == b'`' {
                state.in_backtick = false;
                scan.last_code_byte = b'`';
                i += 1;
            } else if lang == BraceLang::Js && ch == b'$' && next == Some(b'{') {
                state.in_backtick = false;
                state.template_expr_stack.push(0);
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }

        if in_single {
            if ch == b'\\' {
                escape = true;
            } else if ch == b'\'' {
                in_single = false;
                scan.last_code_byte = b'\'';
            }
            i += 1;
            continue;
        }

        if in_double {
            if ch == b'\\' {
                escape = true;
            } else if ch == b'"' {
                in_double = false;
                scan.last_code_byte = b'"';
            }
            i += 1;
            continue;
        }

        // Line and block comments
        if matches!(lang, BraceLang::Js | BraceLang::Go | BraceLang::Rust)
            && ch == b'/'
            && next == Some(b'/')
        {
            break;
        }
        // SCSS `//` comments only start at line start, after whitespace, or after `;`/`{`/`}`
        // so CSS `url(//cdn.example.com/a.png)` and `url(https://...)` are never truncated.
        let css_comment_boundary =
            i == 0 || is_ws_byte(bytes[i - 1]) || matches!(bytes[i - 1], b';' | b'{' | b'}');
        if lang == BraceLang::Css && ch == b'/' && next == Some(b'/') && css_comment_boundary {
            break;
        }
        if ch == b'/' && next == Some(b'*') {
            state.in_block_comment = true;
            i += 2;
            continue;
        }

        // Regex literal (JS/TS only)
        if lang == BraceLang::Js
            && ch == b'/'
            && next != Some(b'/')
            && next != Some(b'*')
            && (i == 0 || bytes[i - 1] != b'<')
            && !is_jsx_self_closing_slash(bytes, i, 0)
            && is_regex_start_context(bytes, i, 0)
        {
            let cache = regex_cache.get_or_insert_with(|| LineRegexCache::new(len));
            if let Some(close_slash) = find_closing_regex_slash_on_line(bytes, i, len, cache) {
                scan.last_code_byte = b'/';
                i = close_slash + 1;
                continue;
            }
        }

        // Rust raw strings: r"...", r#"..."#, br#"..."#, cr#"..."#
        if lang == BraceLang::Rust
            && (ch == b'r' || (matches!(ch, b'b' | b'c') && next == Some(b'r')))
            && (i == 0
                || !(bytes[i - 1].is_ascii_alphanumeric()
                    || bytes[i - 1] == b'_'
                    || bytes[i - 1] == b'\''))
        {
            let r_idx = if ch == b'r' { i } else { i + 1 };
            let mut hash_end = r_idx + 1;
            while hash_end < len && bytes[hash_end] == b'#' {
                hash_end += 1;
            }
            if bytes.get(hash_end) == Some(&b'"') {
                state.rust_raw_hashes = Some(hash_end - (r_idx + 1));
                i = hash_end + 1;
                continue;
            }
        }

        if ch == b'\'' {
            if lang == BraceLang::Rust {
                if next == Some(b'\\') || bytes.get(i + 2) == Some(&b'\'') {
                    in_single = true;
                }
                i += 1;
                continue;
            }
            in_single = true;
            i += 1;
            continue;
        }
        if ch == b'"' {
            in_double = true;
            i += 1;
            continue;
        }
        if ch == b'`' && matches!(lang, BraceLang::Js | BraceLang::Go) {
            state.in_backtick = true;
            i += 1;
            continue;
        }

        match ch {
            b'{' => {
                if let Some(top) = state.template_expr_stack.last_mut() {
                    *top += 1;
                } else if !(ignore_braces_in_parens_before_open && !seen_open && paren_depth > 0) {
                    if scan.open == scan.close && paren_depth == 0 {
                        scan.last_top_open_idx = Some(i);
                    }
                    scan.open += 1;
                    seen_open = true;
                }
                scan.last_code_byte = b'{';
            }
            b'}' => {
                if let Some(top) = state.template_expr_stack.last_mut() {
                    if *top == 0 {
                        state.template_expr_stack.pop();
                        state.in_backtick = true;
                    } else {
                        *top -= 1;
                    }
                } else if !(ignore_braces_in_parens_before_open && !seen_open && paren_depth > 0) {
                    scan.close += 1;
                }
                scan.last_code_byte = b'}';
            }
            b'(' => {
                scan.open_paren += 1;
                paren_depth += 1;
                scan.last_code_byte = b'(';
            }
            b')' => {
                scan.close_paren += 1;
                paren_depth = paren_depth.saturating_sub(1);
                scan.last_code_byte = b')';
            }
            b'[' => {
                scan.open_bracket += 1;
                scan.last_code_byte = b'[';
            }
            b']' => {
                scan.close_bracket += 1;
                scan.last_code_byte = b']';
            }
            b if !is_ws_byte(b) => {
                scan.last_code_byte = if b < 0x80 { b } else { 0xFF };
            }
            _ => {}
        }
        i += 1;
    }

    state.paren_depth = paren_depth;
    scan.ends_with_semi = scan.last_code_byte == b';';
    scan
}

pub(crate) fn find_brace_block_end(lines: &[&str], start_idx: usize, lang: BraceLang) -> usize {
    let mut depth: isize = 0;
    let mut seen_open = false;
    let mut state = ScanState::default();
    let max_scan = lines.len().min(start_idx + 2000);
    let ignore_in_parens = matches!(lang, BraceLang::Js | BraceLang::Go);

    for (i, &line) in lines.iter().enumerate().take(max_scan).skip(start_idx) {
        let scan = scan_braces_on_line(line, &mut state, lang, ignore_in_parens, seen_open);
        if scan.open > 0 {
            seen_open = true;
        }
        depth += scan.open as isize - scan.close as isize;
        if seen_open && depth <= 0 {
            if lang == BraceLang::Js && scan.last_code_byte == b'>' && i <= start_idx + 12 {
                seen_open = false;
                depth = 0;
                continue;
            }
            return i + 1;
        }
        if !seen_open && state.paren_depth == 0 && scan.ends_with_semi {
            return i + 1;
        }
        if !seen_open && i > start_idx + 40 {
            return start_idx + 1;
        }
    }
    if seen_open {
        lines.len().min(max_scan)
    } else {
        start_idx + 1
    }
}
