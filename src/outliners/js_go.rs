//! Pure-Rust O(N) outliners for JS/TS/JSX/MJS/CJS, Go, and Rust.

use std::sync::LazyLock;

use regex::Regex;

use super::brace::{BraceLang, ScanState, find_brace_block_end, scan_braces_on_line};
use super::{OutlineEntry, clip_chars};

struct LineCol {
    line_idx: usize,
    col: usize,
}

fn skip_balanced_type_params(
    lines: &[&str],
    start_line_idx: usize,
    start_col: usize,
    max_lines: usize,
) -> Option<LineCol> {
    let first_line = *lines.get(start_line_idx)?;
    let first_bytes = first_line.as_bytes();
    let mut i = start_col;
    while i < first_bytes.len() && first_bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    if first_bytes.get(i) != Some(&b'<') {
        return Some(LineCol {
            line_idx: start_line_idx,
            col: i,
        });
    }

    let mut angle_depth = 0usize;
    let mut paren_depth = 0usize;
    let mut quote: Option<u8> = None;
    let limit_line = (lines.len() - 1).min(start_line_idx + max_lines);

    for (ln, &text) in lines
        .iter()
        .enumerate()
        .take(limit_line + 1)
        .skip(start_line_idx)
    {
        let bytes = text.as_bytes();
        let mut c = if ln == start_line_idx { i } else { 0 };
        while c < bytes.len() {
            let ch = bytes[c];
            let prev = if c > 0 { bytes[c - 1] } else { 0 };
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
            if matches!(ch, b'\'' | b'"' | b'`') {
                quote = Some(ch);
                c += 1;
                continue;
            }
            if ch == b'/' && bytes.get(c + 1) == Some(&b'/') {
                break;
            }
            match ch {
                b'(' => paren_depth += 1,
                b')' => paren_depth = paren_depth.saturating_sub(1),
                b'<' => angle_depth += 1,
                b'>' if prev != b'=' => {
                    angle_depth = angle_depth.saturating_sub(1);
                    if angle_depth == 0 && paren_depth == 0 {
                        return Some(LineCol {
                            line_idx: ln,
                            col: c + 1,
                        });
                    }
                }
                _ => {}
            }
            c += 1;
        }
    }
    None
}

fn find_type_alias_equals_pos(lines: &[&str], start_idx: usize) -> Option<LineCol> {
    static HEAD_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^(?:export\s+)?(?:declare\s+)?type\s+([A-Za-z_$][A-Za-z0-9_$]*)")
            .expect("ts type head regex")
    });
    let first_line = *lines.get(start_idx)?;
    let mat = HEAD_RE.find(first_line)?;
    let after_generics = skip_balanced_type_params(lines, start_idx, mat.end(), 6)?;

    let limit_line = (lines.len() - 1).min(after_generics.line_idx + 2);
    for (ln, &text) in lines
        .iter()
        .enumerate()
        .take(limit_line + 1)
        .skip(after_generics.line_idx)
    {
        let bytes = text.as_bytes();
        let mut col = if ln == after_generics.line_idx {
            after_generics.col
        } else {
            0
        };
        while col < bytes.len() && bytes[col].is_ascii_whitespace() {
            col += 1;
        }
        if col < bytes.len() {
            if bytes[col] == b'=' && bytes.get(col + 1) != Some(&b'>') {
                return Some(LineCol { line_idx: ln, col });
            }
            return None;
        }
    }
    None
}

fn find_type_alias_end(lines: &[&str], start_idx: usize) -> usize {
    static CONT_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^[ \t]+(?:[|&?:]|[A-Za-z0-9_]+\s*\?*:)")
            .expect("ts type continuation regex")
    });
    let eq_pos = find_type_alias_equals_pos(lines, start_idx);
    let eq_line_idx = eq_pos.as_ref().map_or(start_idx, |pos| pos.line_idx);
    let eq_line = lines.get(eq_line_idx).copied().unwrap_or("");
    let rhs = eq_pos
        .as_ref()
        .map_or(eq_line, |pos| &eq_line[pos.col + 1..]);
    let mut state = ScanState::default();
    let first_scan = scan_braces_on_line(rhs, &mut state, BraceLang::Js, false, false);
    if first_scan.open > first_scan.close {
        return find_brace_block_end(lines, eq_line_idx, BraceLang::Js);
    }
    if first_scan.ends_with_semi && first_scan.open_paren <= first_scan.close_paren {
        return eq_line_idx + 1;
    }

    let mut end_idx = eq_line_idx;
    let mut paren_bal: isize = first_scan.open_paren as isize - first_scan.close_paren as isize;
    let mut prev_last = first_scan.last_code_byte;
    let max_scan = lines.len().saturating_sub(1).min(start_idx + 40);
    while end_idx < max_scan {
        let next_line = lines[end_idx + 1];
        if next_line.trim().is_empty() {
            break;
        }
        let is_cont = paren_bal > 0
            || matches!(prev_last, b'=' | b'|' | b'&' | b'?' | b':')
            || CONT_RE.is_match(next_line);
        if !is_cont {
            break;
        }
        end_idx += 1;
        let scan = scan_braces_on_line(next_line, &mut state, BraceLang::Js, false, false);
        if scan.open > scan.close {
            return find_brace_block_end(lines, end_idx, BraceLang::Js);
        }
        paren_bal += scan.open_paren as isize - scan.close_paren as isize;
        prev_last = scan.last_code_byte;
        if scan.ends_with_semi && paren_bal <= 0 {
            break;
        }
    }
    end_idx + 1
}

fn find_paren_call_end(lines: &[&str], start_idx: usize) -> usize {
    let mut state = ScanState::default();
    let mut seen_paren = false;
    let max_scan = lines.len().min(start_idx + 2000);
    for (i, &line) in lines.iter().enumerate().take(max_scan).skip(start_idx) {
        let scan = scan_braces_on_line(line, &mut state, BraceLang::Js, false, false);
        if scan.open_paren > 0 {
            seen_paren = true;
        }
        if seen_paren && state.paren_depth == 0 {
            return i + 1;
        }
    }
    start_idx + 1
}

fn find_js_balanced_expr_end(lines: &[&str], from_line_idx: usize, from_col: usize) -> usize {
    let mut state = ScanState::default();
    let mut brace_depth: isize = 0;
    let mut paren_depth: isize = 0;
    let mut bracket_depth: isize = 0;
    let mut seen_open = false;
    let max_scan = lines.len().min(from_line_idx + 2000);

    for (i, &line) in lines.iter().enumerate().take(max_scan).skip(from_line_idx) {
        let slice = if i == from_line_idx {
            &line[from_col..]
        } else {
            line
        };
        let scan = scan_braces_on_line(slice, &mut state, BraceLang::Js, false, false);
        if scan.open > 0 || scan.open_paren > 0 || scan.open_bracket > 0 {
            seen_open = true;
        }
        brace_depth += scan.open as isize - scan.close as isize;
        paren_depth += scan.open_paren as isize - scan.close_paren as isize;
        bracket_depth += scan.open_bracket as isize - scan.close_bracket as isize;
        if seen_open && brace_depth <= 0 && paren_depth <= 0 && bracket_depth <= 0 {
            return i + 1;
        }
    }

    if seen_open {
        lines.len().min(max_scan)
    } else {
        from_line_idx + 1
    }
}

fn find_const_assign_eq(line: &str) -> Option<(&str, usize)> {
    static ASSIGN_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\b")
            .expect("js assign regex")
    });
    let caps = ASSIGN_RE.captures(line)?;
    let name = caps.get(1)?.as_str();
    let start = caps.get(0)?.end();
    let bytes = line.as_bytes();
    let mut angle = 0usize;
    let mut paren = 0usize;
    let mut brace = 0usize;
    let mut bracket = 0usize;
    let mut quote: Option<u8> = None;
    let mut k = start;
    while k < bytes.len() {
        let ch = bytes[k];
        let prev = if k > 0 { bytes[k - 1] } else { 0 };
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
        if matches!(ch, b'\'' | b'"' | b'`') {
            quote = Some(ch);
            k += 1;
            continue;
        }
        if ch == b'/' && bytes.get(k + 1) == Some(&b'/') {
            break;
        }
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
                && bytes.get(k + 1) != Some(&b'=')
                && bytes.get(k + 1) != Some(&b'>')
                && angle == 0
                && paren == 0
                && brace == 0
                && bracket == 0 =>
            {
                return Some((name, k));
            }
            _ => {}
        }
        k += 1;
    }
    None
}

fn match_wrapper_call_end(
    lines: &[&str],
    line_idx: usize,
    col_after_wrapper: usize,
) -> Option<usize> {
    let after_gen = skip_balanced_type_params(lines, line_idx, col_after_wrapper, 8)?;
    let limit = (lines.len() - 1).min(after_gen.line_idx + 2);
    for (ln, &text) in lines
        .iter()
        .enumerate()
        .take(limit + 1)
        .skip(after_gen.line_idx)
    {
        let bytes = text.as_bytes();
        let mut c = if ln == after_gen.line_idx {
            after_gen.col
        } else {
            0
        };
        while c < bytes.len() && bytes[c].is_ascii_whitespace() {
            c += 1;
        }
        if c < bytes.len() {
            return (bytes[c] == b'(').then(|| find_js_balanced_expr_end(lines, ln, c));
        }
    }
    None
}

fn has_arrow_or_brace_within(
    lines: &[&str],
    start_idx: usize,
    max_lookahead: usize,
) -> (bool, bool) {
    let mut state = ScanState::default();
    let mut paren_depth: isize = 0;
    let mut seen_paren = false;
    let mut has_arrow = false;
    let end = lines.len().min(start_idx + max_lookahead);
    for &line in lines.iter().take(end).skip(start_idx) {
        let scan = scan_braces_on_line(line, &mut state, BraceLang::Js, false, false);
        if scan.open_paren > 0 {
            seen_paren = true;
        }
        paren_depth += scan.open_paren as isize - scan.close_paren as isize;
        if line.contains("=>") {
            has_arrow = true;
        }
        if scan.open > 0 && (!seen_paren || paren_depth <= 0) {
            return (has_arrow, true);
        }
        if seen_paren && paren_depth <= 0 && scan.ends_with_semi {
            return (has_arrow, false);
        }
    }
    (has_arrow, false)
}

fn is_orphan_jsdoc_line(trimmed: &str) -> bool {
    static GEN_METHOD_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^[#A-Za-z_$][A-Za-z0-9_$]*\s*(?:<|\()").expect("gen method regex")
    });
    let Some(rest) = trimmed.strip_prefix('*') else {
        return false;
    };
    if !rest.starts_with([' ', '\t']) {
        return false;
    }
    !GEN_METHOD_RE.is_match(rest.trim_start())
}

fn is_control_keyword(name: &str) -> bool {
    matches!(
        name,
        "if"
            | "for"
            | "while"
            | "switch"
            | "catch"
            | "else"
            | "try"
            | "return"
            | "new"
            | "throw"
            | "await"
            | "super"
            | "typeof"
            | "delete"
    )
}

pub(crate) fn extract_ts_js(lines: &[&str]) -> Vec<OutlineEntry> {
    static CLASS_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"^(?:export\s+(?:default\s+)?)?(?:declare\s+)?(?:abstract\s+)?class\s+([A-Za-z_$][A-Za-z0-9_$]*)",
        )
        .expect("js class regex")
    });
    static IFACE_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^(?:export\s+)?(?:declare\s+)?interface\s+([A-Za-z_$][A-Za-z0-9_$]*)")
            .expect("js interface regex")
    });
    static ENUM_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^(?:export\s+)?(?:declare\s+)?(?:const\s+)?enum\s+([A-Za-z_$][A-Za-z0-9_$]*)")
            .expect("js enum regex")
    });
    static FN_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"^(?:export\s+(?:default\s+)?)?(?:declare\s+)?(?:async\s+)?function\*?\s+([A-Za-z_$][A-Za-z0-9_$]*)",
        )
        .expect("js fn regex")
    });
    static ARROW_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"^(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::[^=]+)?=\s*(?:async\s+)?(?:function\b|\([^)]*\)\s*(?::[^=]+)?=>|[A-Za-z_$][A-Za-z0-9_$]*\s*=>)",
        )
        .expect("js arrow regex")
    });
    static MULTILINE_ARROW_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"^(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::[^=]+)?=\s*(?:async\s+)?\(",
        )
        .expect("js multiline arrow regex")
    });
    static TYPE_HEADER_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^(?:export\s+)?(?:declare\s+)?type\s+([A-Za-z_$][A-Za-z0-9_$]*)")
            .expect("js type header regex")
    });
    static COMP_WRAPPER_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"^(?:(?:React\s*\.\s*)?(?:memo|forwardRef|lazy)|defineComponent|defineAsyncComponent|observer)\b",
        )
        .expect("js comp wrapper regex")
    });
    static STATE_WRAPPER_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"^(?:(?:React\s*\.\s*)?createContext|defineStore|createStore|defineConfig|createSlice|createAsyncThunk)\b",
        )
        .expect("js state wrapper regex")
    });
    static EXPORT_DEFAULT_PREFIX_RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^export\s+default\s+").expect("js export default regex"));
    static ANON_FN_RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^(?:async\s+)?function\*?\s*\(").expect("anon fn regex"));
    static ANON_CLASS_RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^(?:abstract\s+)?class\b").expect("anon class regex"));
    static ANON_ARROW_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^(?:async\s+)?(?:\([^)]*\)\s*(?::[^=]+)?=>|[A-Za-z_$][A-Za-z0-9_$]*\s*=>)")
            .expect("anon arrow regex")
    });
    static ANON_PAREN_RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^(?:async\s+)?\(").expect("anon paren regex"));
    static CALL_WRAP_RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^([A-Za-z_$][A-Za-z0-9_$.]*)").expect("call wrap regex"));
    static CLASS_MEMBER_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"^([ \t]{1,6})(?:(?:public|private|protected|static|readonly|override|abstract|async|get|set)\s+)*(\*\s*)?(#?[A-Za-z_$][A-Za-z0-9_$]*)",
        )
        .expect("class member regex")
    });
    static ARROW_PROP_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^\s*(?::[^=]+)?=\s*(?:async\s+)?(?:\(|[A-Za-z_$][A-Za-z0-9_$]*\s*=>)")
            .expect("arrow prop regex")
    });
    static ROUTE_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r#"^[ \t]{1,6}(?:app|router|server|fastify)\.(get|post|put|patch|delete|all|route)\s*(?:<[^>]*>)?\s*\(\s*['"`]([^'"`]+)['"`]"#,
        )
        .expect("js route regex")
    });
    static TEST_SUITE_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"^(?:describe|suite)(?:\.(?:only|skip))?\s*\(\s*['"`]([^'"`]+)['"`]"#)
            .expect("js suite regex")
    });
    static TEST_CASE_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"^[ \t]{0,4}(?:it|test)(?:\.(?:only|skip))?\s*\(\s*['"`]([^'"`]+)['"`]"#)
            .expect("js test regex")
    });

    let top_patterns: [(&Regex, &str); 5] = [
        (&CLASS_RE, "class"),
        (&IFACE_RE, "interface"),
        (&ENUM_RE, "enum"),
        (&FN_RE, "function"),
        (&ARROW_RE, "function"),
    ];

    let mut symbols = Vec::new();
    let mut current_class_end = 0usize;
    let mut current_class_indent: Option<usize> = None;
    let mut current_fn_end = 0usize;
    let mut current_suite_end = 0usize;
    let mut comment_state = ScanState::default();

    for (i, &line) in lines.iter().enumerate() {
        let was_in_comment = comment_state.in_block_comment;
        let was_in_backtick = comment_state.in_backtick;
        scan_braces_on_line(line, &mut comment_state, BraceLang::Js, false, false);
        if was_in_comment || was_in_backtick {
            continue;
        }

        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("//")
            || trimmed.starts_with("/*")
            || trimmed == "*"
            || trimmed.starts_with("*/")
            || is_orphan_jsdoc_line(trimmed)
        {
            continue;
        }

        let mut matched_top = false;
        if !line.starts_with([' ', '\t']) {
            for (re, kind) in top_patterns {
                if let Some(caps) = re.captures(line) {
                    let end_line = find_brace_block_end(lines, i, BraceLang::Js);
                    symbols.push(OutlineEntry {
                        kind: kind.to_owned(),
                        name: caps[1].to_owned(),
                        start_line: i + 1,
                        end_line,
                        depth: 0,
                        detail: None,
                    });
                    if kind == "class" {
                        current_class_end = end_line;
                        current_class_indent = None;
                    } else if kind == "function" && end_line.saturating_sub(i + 1) >= 40 {
                        current_fn_end = end_line;
                    }
                    matched_top = true;
                    break;
                }
            }

            if !matched_top
                && let Some(caps) = TYPE_HEADER_RE.captures(line)
                && find_type_alias_equals_pos(lines, i).is_some()
            {
                let end_line = find_type_alias_end(lines, i);
                symbols.push(OutlineEntry {
                    kind: "type".to_owned(),
                    name: caps[1].to_owned(),
                    start_line: i + 1,
                    end_line,
                    depth: 0,
                    detail: None,
                });
                matched_top = true;
            }

            if !matched_top
                && let Some(caps) = MULTILINE_ARROW_RE.captures(line)
                && has_arrow_or_brace_within(lines, i, 12).0
            {
                let end_line = find_brace_block_end(lines, i, BraceLang::Js);
                symbols.push(OutlineEntry {
                    kind: "function".to_owned(),
                    name: caps[1].to_owned(),
                    start_line: i + 1,
                    end_line,
                    depth: 0,
                    detail: None,
                });
                if end_line.saturating_sub(i + 1) >= 40 {
                    current_fn_end = end_line;
                }
                matched_top = true;
            }

            if !matched_top
                && let Some((name, eq_col)) = find_const_assign_eq(line)
            {
                let mut rhs_line_idx = i;
                let mut rhs_col = eq_col + 1;
                let line_bytes = line.as_bytes();
                while rhs_col < line_bytes.len() && line_bytes[rhs_col].is_ascii_whitespace() {
                    rhs_col += 1;
                }
                if rhs_col >= line_bytes.len() && i + 1 < lines.len() {
                    rhs_line_idx = i + 1;
                    let next_bytes = lines[rhs_line_idx].as_bytes();
                    rhs_col = 0;
                    while rhs_col < next_bytes.len() && next_bytes[rhs_col].is_ascii_whitespace() {
                        rhs_col += 1;
                    }
                }
                let rhs_slice = lines
                    .get(rhs_line_idx)
                    .map_or("", |l| l.get(rhs_col..).unwrap_or(""));
                let comp_match = COMP_WRAPPER_RE.find(rhs_slice);
                let state_match = if comp_match.is_none() {
                    STATE_WRAPPER_RE.find(rhs_slice)
                } else {
                    None
                };
                if let Some(wrapper) = comp_match.or(state_match)
                    && let Some(end_line) =
                        match_wrapper_call_end(lines, rhs_line_idx, rhs_col + wrapper.end())
                {
                    symbols.push(OutlineEntry {
                        kind: if comp_match.is_some() {
                            "component"
                        } else {
                            "const"
                        }
                        .to_owned(),
                        name: name.to_owned(),
                        start_line: i + 1,
                        end_line,
                        depth: 0,
                        detail: None,
                    });
                    if end_line.saturating_sub(i + 1) >= 40 {
                        current_fn_end = end_line;
                    }
                    matched_top = true;
                }
            }

            if !matched_top
                && let Some(prefix_match) = EXPORT_DEFAULT_PREFIX_RE.find(line)
            {
                let rest_col = prefix_match.end();
                let rest = &line[rest_col..];
                if ANON_FN_RE.is_match(rest) {
                    let end_line = find_brace_block_end(lines, i, BraceLang::Js);
                    symbols.push(OutlineEntry {
                        kind: "function".to_owned(),
                        name: "default".to_owned(),
                        start_line: i + 1,
                        end_line,
                        depth: 0,
                        detail: None,
                    });
                    matched_top = true;
                } else if ANON_CLASS_RE.is_match(rest) {
                    let end_line = find_brace_block_end(lines, i, BraceLang::Js);
                    symbols.push(OutlineEntry {
                        kind: "class".to_owned(),
                        name: "default".to_owned(),
                        start_line: i + 1,
                        end_line,
                        depth: 0,
                        detail: None,
                    });
                    current_class_end = end_line;
                    current_class_indent = None;
                    matched_top = true;
                } else if ANON_ARROW_RE.is_match(rest)
                    || (ANON_PAREN_RE.is_match(rest) && has_arrow_or_brace_within(lines, i, 12).0)
                {
                    let end_line = find_brace_block_end(lines, i, BraceLang::Js);
                    symbols.push(OutlineEntry {
                        kind: "function".to_owned(),
                        name: "default".to_owned(),
                        start_line: i + 1,
                        end_line,
                        depth: 0,
                        detail: None,
                    });
                    matched_top = true;
                } else if rest.starts_with('{') || rest.starts_with('[') {
                    let end_line = find_js_balanced_expr_end(lines, i, rest_col);
                    symbols.push(OutlineEntry {
                        kind: "export".to_owned(),
                        name: "default".to_owned(),
                        start_line: i + 1,
                        end_line,
                        depth: 0,
                        detail: None,
                    });
                    matched_top = true;
                } else if let Some(comp_wrap) = COMP_WRAPPER_RE.find(rest) {
                    if let Some(end_line) =
                        match_wrapper_call_end(lines, i, rest_col + comp_wrap.end())
                    {
                        symbols.push(OutlineEntry {
                            kind: "component".to_owned(),
                            name: "default".to_owned(),
                            start_line: i + 1,
                            end_line,
                            depth: 0,
                            detail: None,
                        });
                        matched_top = true;
                    }
                } else if let Some(call_wrap) = CALL_WRAP_RE.find(rest)
                    && let Some(end_line) =
                        match_wrapper_call_end(lines, i, rest_col + call_wrap.end())
                {
                    symbols.push(OutlineEntry {
                        kind: "export".to_owned(),
                        name: "default".to_owned(),
                        start_line: i + 1,
                        end_line,
                        depth: 0,
                        detail: None,
                    });
                    matched_top = true;
                }
            }

            if !matched_top
                && let Some(caps) = TEST_SUITE_RE.captures(line)
            {
                let end_line = find_paren_call_end(lines, i);
                symbols.push(OutlineEntry {
                    kind: "suite".to_owned(),
                    name: clip_chars(&caps[1], 64),
                    start_line: i + 1,
                    end_line,
                    depth: 0,
                    detail: None,
                });
                current_suite_end = end_line;
                matched_top = true;
            }
        }

        if !matched_top && i + 1 <= current_class_end {
            if let Some(caps) = CLASS_MEMBER_RE.captures(line) {
                let indent_raw = &caps[1];
                let member_name = &caps[3];
                if !is_control_keyword(member_name) {
                    let match_end = caps.get(0).map_or(0, |m| m.end());
                    let indent_width = indent_raw
                        .bytes()
                        .map(|b| if b == b'\t' { 2 } else { 1 })
                        .sum::<usize>();
                    let after_gen = skip_balanced_type_params(lines, i, match_end, 4);
                    let tail_on_line = after_gen
                        .as_ref()
                        .and_then(|pos| lines.get(pos.line_idx)?.get(pos.col..))
                        .map_or("", str::trim_start);
                    let is_method_call_sig = tail_on_line.starts_with('(');
                    let rest_after_name = &line[match_end..];
                    let is_arrow_prop =
                        caps.get(2).is_none() && ARROW_PROP_RE.is_match(rest_after_name);

                    if is_method_call_sig || is_arrow_prop {
                        let expected_indent = *current_class_indent.get_or_insert(indent_width);
                        if indent_width == expected_indent {
                            let probe_line = after_gen.as_ref().map_or(i, |pos| pos.line_idx);
                            let (has_arrow, has_brace) =
                                has_arrow_or_brace_within(lines, probe_line, 10);
                            if (is_method_call_sig && has_brace)
                                || (!is_method_call_sig && has_arrow)
                            {
                                let end_line = find_brace_block_end(lines, i, BraceLang::Js);
                                symbols.push(OutlineEntry {
                                    kind: "method".to_owned(),
                                    name: member_name.to_owned(),
                                    start_line: i + 1,
                                    end_line,
                                    depth: 1,
                                    detail: None,
                                });
                            }
                        }
                    }
                }
            }
        } else if !matched_top && i + 1 <= current_fn_end {
            if let Some(caps) = ROUTE_RE.captures(line) {
                let end_line = find_paren_call_end(lines, i);
                symbols.push(OutlineEntry {
                    kind: "route".to_owned(),
                    name: format!("{} {}", caps[1].to_ascii_uppercase(), &caps[2]),
                    start_line: i + 1,
                    end_line,
                    depth: 1,
                    detail: None,
                });
            }
        } else if !matched_top
            && let Some(caps) = TEST_CASE_RE.captures(line)
        {
            let end_line = find_paren_call_end(lines, i);
            symbols.push(OutlineEntry {
                kind: "test".to_owned(),
                name: clip_chars(&caps[1], 64),
                start_line: i + 1,
                end_line,
                depth: usize::from(i + 1 <= current_suite_end),
                detail: None,
            });
        }
    }

    symbols
}

fn format_go_receiver_type(raw_recv: &str) -> String {
    let trimmed = raw_recv.trim();
    let without_generics = match trimmed.find('[') {
        Some(idx) if trimmed.ends_with(']') => trimmed[..idx].trim(),
        _ => trimmed,
    };
    let last = without_generics
        .split_whitespace()
        .next_back()
        .unwrap_or(without_generics);
    last.trim_start_matches('*').to_owned()
}

fn find_go_spec_end(lines: &[&str], start_idx: usize) -> usize {
    let mut state = ScanState::default();
    let mut brace_depth: isize = 0;
    let mut paren_depth: isize = 0;
    let max_scan = lines.len().min(start_idx + 2000);
    for (i, &line) in lines.iter().enumerate().take(max_scan).skip(start_idx) {
        let scan = scan_braces_on_line(line, &mut state, BraceLang::Go, false, false);
        brace_depth += scan.open as isize - scan.close as isize;
        paren_depth += scan.open_paren as isize - scan.close_paren as isize;
        if brace_depth <= 0 && paren_depth <= 0 && !state.in_block_comment && !state.in_backtick {
            return i + 1;
        }
    }
    start_idx + 1
}

pub(crate) fn extract_go(lines: &[&str]) -> Vec<OutlineEntry> {
    static FUNC_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^func\s+(?:\(([^)]+)\)\s*)?([A-Za-z_][A-Za-z0-9_]*)").expect("go func regex")
    });
    static TYPE_GROUP_OPEN_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^type\s*\(\s*(?://.*|/\*.*\*/\s*)?$").expect("go type group regex")
    });
    static SINGLE_TYPE_BLOCK_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"^type\s+([A-Za-z_][A-Za-z0-9_]*(?:\[[^\]]*\])?)\s+(?:=\s*)?(struct|interface)\b",
        )
        .expect("go single type block regex")
    });
    static SINGLE_TYPE_OTHER_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^type\s+([A-Za-z_][A-Za-z0-9_]*(?:\[[^\]]*\])?)\s+(?:=\s*)?\S")
            .expect("go single type other regex")
    });
    static GROUPED_TYPE_SPEC_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"^[ \t]*([A-Za-z_][A-Za-z0-9_]*(?:\[[^\]]*\])?)\s+(?:=\s*)?(?:(struct|interface)\b|(\S))",
        )
        .expect("go grouped type regex")
    });

    let mut symbols = Vec::new();
    let mut comment_state = ScanState::default();
    let mut in_type_group = false;
    let mut group_paren_depth = 0usize;
    let mut group_brace_depth = 0usize;

    for (i, &line) in lines.iter().enumerate() {
        let was_in_comment = comment_state.in_block_comment;
        let was_in_backtick = comment_state.in_backtick;
        let paren_before = group_paren_depth;
        let brace_before = group_brace_depth;

        let scan = scan_braces_on_line(line, &mut comment_state, BraceLang::Go, false, false);
        if in_type_group {
            group_brace_depth = group_brace_depth
                .saturating_add(scan.open)
                .saturating_sub(scan.close);
            group_paren_depth = group_paren_depth
                .saturating_add(scan.open_paren)
                .saturating_sub(scan.close_paren);
        }

        if was_in_comment || was_in_backtick {
            if in_type_group && group_paren_depth == 0 {
                in_type_group = false;
            }
            continue;
        }

        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("//") || trimmed.starts_with("/*") {
            if in_type_group && group_paren_depth == 0 {
                in_type_group = false;
            }
            continue;
        }

        if in_type_group {
            if paren_before == 1
                && brace_before == 0
                && !trimmed.starts_with(')')
                && let Some(caps) = GROUPED_TYPE_SPEC_RE.captures(line)
            {
                let block_kind = caps.get(2).map(|m| m.as_str());
                let kind = block_kind.unwrap_or("type");
                let end_line = if block_kind.is_some() {
                    find_brace_block_end(lines, i, BraceLang::Go)
                } else {
                    find_go_spec_end(lines, i)
                };
                symbols.push(OutlineEntry {
                    kind: kind.to_owned(),
                    name: caps[1].to_owned(),
                    start_line: i + 1,
                    end_line,
                    depth: 0,
                    detail: None,
                });
            }
            if group_paren_depth == 0 {
                in_type_group = false;
            }
            continue;
        }

        if TYPE_GROUP_OPEN_RE.is_match(trimmed) {
            in_type_group = true;
            group_paren_depth = scan.open_paren.saturating_sub(scan.close_paren).max(1);
            group_brace_depth = scan.open.saturating_sub(scan.close);
            if scan.open_paren <= scan.close_paren {
                in_type_group = false;
            }
            continue;
        }

        if let Some(caps) = FUNC_RE.captures(line) {
            let recv = caps.get(1).map(|m| m.as_str().trim());
            let fn_name = &caps[2];
            let (kind, name) = match recv {
                Some(r) if !r.is_empty() => {
                    let recv_type = format_go_receiver_type(r);
                    let full = if recv_type.is_empty() {
                        fn_name.to_owned()
                    } else {
                        format!("{recv_type}.{fn_name}")
                    };
                    ("method", full)
                }
                _ => ("function", fn_name.to_owned()),
            };
            symbols.push(OutlineEntry {
                kind: kind.to_owned(),
                name,
                start_line: i + 1,
                end_line: find_brace_block_end(lines, i, BraceLang::Go),
                depth: 0,
                detail: None,
            });
            continue;
        }

        if let Some(caps) = SINGLE_TYPE_BLOCK_RE.captures(line) {
            symbols.push(OutlineEntry {
                kind: caps[2].to_owned(),
                name: caps[1].to_owned(),
                start_line: i + 1,
                end_line: find_brace_block_end(lines, i, BraceLang::Go),
                depth: 0,
                detail: None,
            });
            continue;
        }

        if let Some(caps) = SINGLE_TYPE_OTHER_RE.captures(line) {
            symbols.push(OutlineEntry {
                kind: "type".to_owned(),
                name: caps[1].to_owned(),
                start_line: i + 1,
                end_line: find_go_spec_end(lines, i),
                depth: 0,
                detail: None,
            });
        }
    }

    symbols
}

pub(crate) fn extract_rust(lines: &[&str]) -> Vec<OutlineEntry> {
    static RUST_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r#"^([ \t]*)(?:pub(?:\([^)]*\))?\s+)?(?:(?:async|unsafe|const|extern(?:\s+"[^"]*")?)\s+)*(fn|struct|enum|trait|impl|mod)\b(.*)$"#,
        )
        .expect("rust item regex")
    });

    let mut symbols = Vec::new();
    let mut comment_state = ScanState::default();

    for (i, &line) in lines.iter().enumerate() {
        let was_in_comment = comment_state.in_block_comment;
        let was_in_raw = comment_state.rust_raw_hashes.is_some();
        scan_braces_on_line(line, &mut comment_state, BraceLang::Rust, false, false);
        if was_in_comment || was_in_raw {
            continue;
        }

        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("//") || trimmed.starts_with("/*") {
            continue;
        }
        let Some(caps) = RUST_RE.captures(line) else {
            continue;
        };
        let indent = caps[1].len();
        if indent > 4 {
            continue;
        }
        let kind = &caps[2];
        let tail = &caps[3];
        if !tail.starts_with([' ', '\t', '<']) {
            continue;
        }
        let name = tail
            .trim_start()
            .split(['(', '{', ';'])
            .next()
            .unwrap_or("")
            .trim();
        if name.is_empty() {
            continue;
        }
        symbols.push(OutlineEntry {
            kind: kind.to_owned(),
            name: name.to_owned(),
            start_line: i + 1,
            end_line: find_brace_block_end(lines, i, BraceLang::Rust),
            depth: usize::from(indent > 0),
            detail: None,
        });
    }

    symbols
}
