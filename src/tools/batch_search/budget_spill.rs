use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::guard::truncate_utf8;
use crate::redact::{Redactor, TextKind};
use crate::sandbox::strip_verbatim_prefix;

const SPILL_MAX_FILE_BYTES: usize = 2 * 1024 * 1024;
const SPILL_MAX_FILES: usize = 20;
const SPILL_TTL_SECS: u64 = 24 * 60 * 60;
const SECTION_SEPARATOR: &str = "\n\n";

static SPILL_COUNTER: AtomicU64 = AtomicU64::new(0);

// ---------------------------------------------------------------------------
// Water-fill byte budgeting & optional redacted spill
// ---------------------------------------------------------------------------

fn compute_water_fill_budgets(sizes: &[usize], total_budget: usize) -> Vec<usize> {
    if sizes.is_empty() {
        return Vec::new();
    }
    let mut budgets = vec![0usize; sizes.len()];
    if total_budget == 0 {
        return budgets;
    }

    let mut order: Vec<usize> = (0..sizes.len()).collect();
    order.sort_by_key(|&idx| (sizes[idx], idx));

    let mut remaining_budget = total_budget;
    for (pos, &idx) in order.iter().enumerate() {
        let remaining_count = order.len() - pos;
        let share = remaining_budget / remaining_count;
        if sizes[idx] <= share {
            budgets[idx] = sizes[idx];
            remaining_budget -= sizes[idx];
        } else {
            for (offset, &tail_idx) in order[pos..].iter().enumerate() {
                let rem = remaining_count - offset;
                let alloc = remaining_budget / rem;
                budgets[tail_idx] = alloc;
                remaining_budget -= alloc;
            }
            break;
        }
    }
    budgets
}

fn floor_char_boundary(text: &str, mut index: usize) -> usize {
    if index >= text.len() {
        return text.len();
    }
    while index > 0 && !text.is_char_boundary(index) {
        index -= 1;
    }
    index
}

fn truncate_section_utf8(section: &str, max_bytes: usize) -> String {
    if section.len() <= max_bytes {
        return section.to_owned();
    }
    if max_bytes == 0 {
        return String::new();
    }
    let total = section.len();
    let max_notice = format!("\n... [truncated: showed {total} of {total} bytes]");
    if max_bytes <= max_notice.len() + 16 {
        return truncate_utf8(section, max_bytes, "...");
    }
    let cutoff = max_bytes - max_notice.len();
    let mut end = floor_char_boundary(section, cutoff);
    if let Some(nl) = section[..end].rfind('\n')
        && nl * 5 >= cutoff * 3
    {
        end = nl;
    }
    let shown = end;
    let notice = format!("\n... [truncated: showed {shown} of {total} bytes]");
    let result = format!("{}{notice}", &section[..end]);
    if result.len() <= max_bytes {
        result
    } else {
        truncate_utf8(&result, max_bytes, "")
    }
}

pub(super) fn default_spill_dir() -> PathBuf {
    std::env::temp_dir().join("gemlatch-spills")
}

fn format_byte_size(bytes: usize) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KiB", bytes as f64 / 1024.0)
    } else {
        format!("{:.2} MiB", bytes as f64 / (1024.0 * 1024.0))
    }
}

fn is_spill_filename(name: &str) -> bool {
    let Some(middle) = name
        .strip_prefix("spill-")
        .and_then(|s| s.strip_suffix(".txt"))
    else {
        return false;
    };
    !middle.is_empty() && middle.bytes().all(|b| b.is_ascii_digit() || b == b'-')
}

fn cap_spill_payload(redacted: &str, max_bytes: usize) -> (String, usize) {
    let original = redacted.len();
    if original <= max_bytes {
        return (redacted.to_owned(), original);
    }
    let limit_label = format_byte_size(max_bytes);
    let cap_note = format!("\n... [spill capped at {limit_label}; original {original} bytes]\n");
    if max_bytes <= cap_note.len() {
        let end = floor_char_boundary(redacted, max_bytes);
        return (redacted[..end].to_owned(), end);
    }
    let end = floor_char_boundary(redacted, max_bytes - cap_note.len());
    let payload = format!("{}{cap_note}", &redacted[..end]);
    let len = payload.len();
    (payload, len)
}

fn ensure_safe_spill_dir(dir: &Path) -> Option<PathBuf> {
    if let Ok(meta) = fs::symlink_metadata(dir) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return None;
        }
    } else {
        fs::create_dir_all(dir).ok()?;
        let meta = fs::symlink_metadata(dir).ok()?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return None;
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Fails if another local user pre-created the directory in shared /tmp.
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).ok()?;
        let verified = fs::symlink_metadata(dir).ok()?;
        if verified.file_type().is_symlink()
            || !verified.is_dir()
            || (verified.permissions().mode() & 0o077) != 0
        {
            return None;
        }
    }
    fs::canonicalize(dir).ok().map(strip_verbatim_prefix)
}

fn rotate_spill_files(
    dir: &Path,
    keep_name: &str,
    now: SystemTime,
    max_files: usize,
    ttl: Duration,
) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut survivors: Vec<(String, PathBuf, SystemTime)> = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !is_spill_filename(&name) {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        let modified = meta.modified().unwrap_or(UNIX_EPOCH);
        if name != keep_name && now.duration_since(modified).is_ok_and(|age| age > ttl) {
            let _ = fs::remove_file(&path);
            continue;
        }
        survivors.push((name, path, modified));
    }

    let limit = max_files.max(1);
    if survivors.len() <= limit {
        return;
    }

    survivors.sort_by(|a, b| {
        let a_keep = a.0 == keep_name;
        let b_keep = b.0 == keep_name;
        b_keep
            .cmp(&a_keep)
            .then_with(|| b.2.cmp(&a.2))
            .then_with(|| b.0.cmp(&a.0))
    });

    for (name, path, _) in survivors.into_iter().skip(limit) {
        if name != keep_name {
            let _ = fs::remove_file(path);
        }
    }
}

fn write_spill_in_dir(
    dir: &Path,
    redacted_content: &str,
    now: SystemTime,
    max_file_bytes: usize,
    max_files: usize,
    ttl: Duration,
) -> Option<(PathBuf, usize)> {
    let safe_dir = ensure_safe_spill_dir(dir)?;
    let (payload, written_bytes) = cap_spill_payload(redacted_content, max_file_bytes);
    let ts_ms = now.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis());
    let pid = std::process::id();

    for _ in 0..4 {
        let seq = SPILL_COUNTER.fetch_add(1, Ordering::Relaxed);
        let file_name = format!("spill-{ts_ms}-{pid}-{seq}.txt");
        let target = safe_dir.join(&file_name);
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&target) {
            Ok(mut file) => {
                if file.write_all(payload.as_bytes()).is_err() {
                    let _ = fs::remove_file(&target);
                    return None;
                }
                rotate_spill_files(&safe_dir, &file_name, now, max_files, ttl);
                return Some((target, written_bytes));
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(_) => return None,
        }
    }
    None
}

pub(super) fn assemble_budgeted_output(
    redacted_sections: &[String],
    max_bytes: usize,
    spill: bool,
    allow_spill_write: bool,
    spill_dir: &Path,
    redactor: &Redactor,
) -> String {
    let full = redacted_sections.join(SECTION_SEPARATOR);
    if full.len() <= max_bytes {
        return full;
    }

    let mut spill_footer = String::new();
    let mut inline_budget = max_bytes;
    if spill && allow_spill_write {
        let spill_payload = if full.ends_with('\n') {
            full.clone()
        } else {
            format!("{full}\n")
        };
        // Security invariant: payload is already redacted; pass through redactor
        // again before writing to disk.
        let safe_payload = redactor.redact(TextKind::Source, &spill_payload);
        if let Some((path, bytes)) = write_spill_in_dir(
            spill_dir,
            &safe_payload,
            SystemTime::now(),
            SPILL_MAX_FILE_BYTES,
            SPILL_MAX_FILES,
            Duration::from_secs(SPILL_TTL_SECS),
        ) {
            let display = path.to_string_lossy().replace('\\', "/");
            let candidate_footer = format!(
                "\n... [Full redacted output saved: {display} ({})]",
                format_byte_size(bytes)
            );
            if candidate_footer.len() + 64 <= max_bytes {
                inline_budget = max_bytes - candidate_footer.len();
                spill_footer = candidate_footer;
            }
        }
    } else if spill {
        let candidate_footer = concat!(
            "\n... [Output truncated; spill files require unrestricted_fs",
            " — narrow query path/glob or raise max_bytes]"
        );
        if candidate_footer.len() + 64 <= max_bytes {
            inline_budget = max_bytes - candidate_footer.len();
            spill_footer = candidate_footer.to_owned();
        }
    }

    let sep_total = SECTION_SEPARATOR.len() * redacted_sections.len().saturating_sub(1);
    let content_budget = inline_budget.saturating_sub(sep_total);
    let sizes: Vec<usize> = redacted_sections.iter().map(String::len).collect();
    let budgets = compute_water_fill_budgets(&sizes, content_budget);

    let fitted: Vec<String> = redacted_sections
        .iter()
        .zip(budgets)
        .map(|(section, budget)| truncate_section_utf8(section, budget))
        .collect();
    let mut joined = fitted.join(SECTION_SEPARATOR);
    if joined.len() > inline_budget {
        joined = truncate_utf8(&joined, inline_budget, "...");
    }
    joined.push_str(&spill_footer);
    if joined.len() > max_bytes {
        truncate_utf8(&joined, max_bytes, "...")
    } else {
        joined
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn water_fill_preserves_small_sections_and_splits_remainder_fairly() {
        let budgets = compute_water_fill_budgets(&[100, 10_000, 10_000, 200], 1_300);
        assert_eq!(budgets[0], 100);
        assert_eq!(budgets[3], 200);
        assert_eq!(budgets[1], 500);
        assert_eq!(budgets[2], 500);
        assert_eq!(budgets.iter().sum::<usize>(), 1_300);

        let all_fit = compute_water_fill_budgets(&[50, 80], 500);
        assert_eq!(all_fit, vec![50, 80]);
    }

    #[test]
    fn spill_caps_at_2mib_and_rotates_old_and_excess_files() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("spills");
        let now = SystemTime::now();

        // Cap test with smaller test cap (4 KiB) to verify capping logic.
        let big = "a".repeat(8 * 1024);
        let ttl = Duration::from_secs(60);
        let (path, bytes) = write_spill_in_dir(&dir, &big, now, 4096, 3, ttl).unwrap();
        assert!(bytes <= 4096);
        let on_disk = fs::read_to_string(&path).unwrap();
        assert!(on_disk.len() <= 4096);
        assert!(on_disk.contains("spill capped"));

        // Write 4 more files with max_files = 3; rotation keeps at most 3 spill files.
        let long_ttl = Duration::from_secs(600);
        for step in 1..=4 {
            let later = now + Duration::from_secs(step);
            let _ = write_spill_in_dir(&dir, "small", later, 4096, 3, long_ttl).unwrap();
        }
        let count = fs::read_dir(&dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| is_spill_filename(&e.file_name().to_string_lossy()))
            .count();
        assert_eq!(count, 3);

        // Unrelated file is untouched by rotation.
        let unrelated = dir.join("keep-me.txt");
        fs::write(&unrelated, "do not delete").unwrap();
        let much_later = now + Duration::from_secs(10_000);
        let _ = write_spill_in_dir(&dir, "fresh", much_later, 4096, 3, ttl).unwrap();
        assert!(unrelated.exists());
        let after_ttl = fs::read_dir(&dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| is_spill_filename(&e.file_name().to_string_lossy()))
            .count();
        assert_eq!(after_ttl, 1);
    }
}
