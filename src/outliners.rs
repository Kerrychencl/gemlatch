//! Pure-Rust O(N) multi-language outline and code skeleton extractors.

pub(crate) mod brace;
pub(crate) mod data_sql;
pub(crate) mod js_go;
pub(crate) mod markup_css;
pub(crate) mod python;
pub(crate) mod skeleton;

use std::path::Path;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct OutlineEntry {
    pub(crate) kind: String,
    pub(crate) name: String,
    pub(crate) start_line: usize,
    pub(crate) end_line: usize,
    pub(crate) depth: usize,
    pub(crate) detail: Option<String>,
}

impl OutlineEntry {
    pub(crate) fn display_label(&self) -> String {
        match &self.detail {
            Some(detail) if !detail.is_empty() => {
                format!("[{}] {} {detail}", self.kind, self.name)
            }
            _ => format!("[{}] {}", self.kind, self.name),
        }
    }

    pub(crate) fn format_inline(&self) -> String {
        let span = if self.end_line > self.start_line {
            format!("L{}-L{}", self.start_line, self.end_line)
        } else {
            format!("L{}", self.start_line)
        };
        let label = self.display_label();
        let mut line = format!("{span} ");
        let mut chars = label.chars();
        line.extend(chars.by_ref().take(499));
        if let Some(last) = chars.next() {
            line.push(if chars.next().is_none() { last } else { '…' });
        }
        line
    }

    pub(crate) fn format_indented(&self) -> String {
        let indent = "  ".repeat(self.depth);
        let span = if self.end_line > self.start_line {
            format!("L{}-L{}", self.start_line, self.end_line)
        } else {
            format!("L{}", self.start_line)
        };
        let label = self.display_label();
        format!("{indent}{span} {label}")
    }
}

pub(crate) fn normalize_lines(source: &str) -> Vec<&str> {
    let trimmed = source.strip_prefix('\u{FEFF}').unwrap_or(source);
    trimmed.lines().collect()
}

pub(crate) fn clip_chars(text: &str, max_chars: usize) -> String {
    let mut chars = text.chars();
    let collected: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        collected
    } else {
        text.to_owned()
    }
}

pub(crate) fn collapse_whitespace(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut prev_ws = false;
    for ch in text.trim().chars() {
        if ch.is_whitespace() {
            if !prev_ws {
                out.push(' ');
                prev_ws = true;
            }
        } else {
            out.push(ch);
            prev_ws = false;
        }
    }
    out
}

pub(crate) fn extract_entries_from_lines(path: &Path, lines: &[&str]) -> Vec<OutlineEntry> {
    let Some(ext) = path.extension().and_then(|ext| ext.to_str()) else {
        return Vec::new();
    };
    match ext.to_ascii_lowercase().as_str() {
        "py" | "pyi" => python::extract(lines),
        "js" | "jsx" | "mjs" | "cjs" | "ts" | "tsx" => js_go::extract_ts_js(lines),
        "go" => js_go::extract_go(lines),
        "rs" => js_go::extract_rust(lines),
        "html" | "htm" => markup_css::extract_html(lines),
        "vue" => markup_css::extract_sfc(lines, markup_css::SfcKind::Vue),
        "svelte" => markup_css::extract_sfc(lines, markup_css::SfcKind::Svelte),
        "css" | "scss" => markup_css::extract_css(lines, false),
        "md" | "mdx" => data_sql::extract_markdown(lines),
        "yaml" | "yml" => data_sql::extract_yaml(lines),
        "json" => data_sql::extract_json(lines),
        "sql" => data_sql::extract_sql(lines),
        _ => Vec::new(),
    }
}

pub(crate) fn extract_entries(path: &Path, source: &str) -> Vec<OutlineEntry> {
    let lines = normalize_lines(source);
    extract_entries_from_lines(path, &lines)
}

pub(crate) fn extract_skeleton_bounded(
    rel_path: &str,
    path: &Path,
    source: &str,
    byte_budget: usize,
) -> String {
    let lines = normalize_lines(source);
    let entries = extract_entries_from_lines(path, &lines);
    let section = skeleton::build_skeleton_section(rel_path, path, &lines, &entries);
    skeleton::pack_section_to_budget(&section, byte_budget)
}
