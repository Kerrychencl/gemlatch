use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Instant;

use serde::{Deserialize, Serialize};

use crate::clock::Utc;
use crate::read_output::sha256_hex;

const MAX_UNTRACKED_FILE_BYTES: u64 = 8 * 1024 * 1024;
const MAX_UNTRACKED_TOTAL_BYTES: u64 = 32 * 1024 * 1024;
const MAX_UNTRACKED_FILES: usize = 512;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationReceipt {
    pub workspace_fingerprint: String,
    pub preset: String,
    pub preset_version: String,
    pub toolchain_fingerprint: String,
    pub passed: bool,
    pub duration_ms: u64,
    pub created_at: String,
    pub cache_hit: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_duration_ms: Option<u64>,
}

#[derive(Clone, Debug)]
pub(crate) struct VerificationCacheContext {
    pub(crate) receipt: VerificationReceipt,
    path: PathBuf,
    root: PathBuf,
    cwd: PathBuf,
}

pub(crate) fn enabled() -> bool {
    std::env::var("GEMLATCH_VERIFICATION_CACHE")
        .ok()
        .is_some_and(|value| {
            matches!(
                value.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
}

pub(crate) fn workspace_fingerprint_for_root(root: &Path) -> Option<String> {
    if !enabled() {
        return None;
    }
    let canonical = fs::canonicalize(root).ok()?;
    workspace_fingerprint(&canonical)
}

pub(crate) fn prepare(
    root: &Path,
    cwd_relative: &str,
    preset: &str,
    preset_version: &str,
    preset_definition_fingerprint: &str,
    args: &[String],
) -> Option<VerificationCacheContext> {
    prepare_with_workspace_fingerprint(
        root,
        cwd_relative,
        preset,
        preset_version,
        preset_definition_fingerprint,
        args,
        None,
    )
}

pub(crate) fn prepare_with_workspace_fingerprint(
    root: &Path,
    cwd_relative: &str,
    preset: &str,
    preset_version: &str,
    preset_definition_fingerprint: &str,
    args: &[String],
    precomputed_workspace_fingerprint: Option<&str>,
) -> Option<VerificationCacheContext> {
    if !enabled() {
        return None;
    }
    let root = fs::canonicalize(root).ok()?;
    let cwd = fs::canonicalize(root.join(cwd_relative)).ok()?;
    if !cwd.starts_with(&root) {
        return None;
    }
    let workspace_fingerprint = match precomputed_workspace_fingerprint {
        Some(fp) => fp.to_owned(),
        None => workspace_fingerprint(&root)?,
    };
    let toolchain_fingerprint = toolchain_fingerprint(&cwd)?;
    let key = sha256_hex(
        serde_json::to_string(&serde_json::json!({
            "schema": 2,
            "root": root,
            "workspace_fingerprint": workspace_fingerprint,
            "cwd": cwd_relative,
            "preset": preset,
            "preset_version": preset_version,
            "preset_definition": preset_definition_fingerprint,
            "args": args,
            "toolchain_fingerprint": toolchain_fingerprint,
        }))
        .ok()?
        .as_bytes(),
    );
    let directory = cache_directory();
    fs::create_dir_all(&directory).ok()?;
    let path = directory.join(format!("{key}.json"));
    Some(VerificationCacheContext {
        path,
        root,
        cwd,
        receipt: VerificationReceipt {
            workspace_fingerprint,
            preset: preset.to_owned(),
            preset_version: preset_version.to_owned(),
            toolchain_fingerprint,
            passed: false,
            duration_ms: 0,
            created_at: Utc::now().to_rfc3339(),
            cache_hit: false,
            original_duration_ms: None,
        },
    })
}

impl VerificationCacheContext {
    fn inputs_still_match(&self) -> bool {
        workspace_fingerprint(&self.root).as_ref() == Some(&self.receipt.workspace_fingerprint)
            && toolchain_fingerprint(&self.cwd).as_ref()
                == Some(&self.receipt.toolchain_fingerprint)
    }

    pub(crate) fn lookup(&self) -> Option<VerificationReceipt> {
        let started = Instant::now();
        let bytes = fs::read(&self.path).ok()?;
        if bytes.len() > 64 * 1024 {
            return None;
        }
        let mut receipt: VerificationReceipt = serde_json::from_slice(&bytes).ok()?;
        if !receipt.passed
            || receipt.workspace_fingerprint != self.receipt.workspace_fingerprint
            || receipt.preset != self.receipt.preset
            || receipt.preset_version != self.receipt.preset_version
            || receipt.toolchain_fingerprint != self.receipt.toolchain_fingerprint
            || !self.inputs_still_match()
        {
            return None;
        }
        receipt.original_duration_ms = Some(receipt.duration_ms);
        receipt.duration_ms = started.elapsed().as_millis().max(1) as u64;
        receipt.cache_hit = true;
        Some(receipt)
    }

    pub(crate) fn store(&self, receipt: &VerificationReceipt) -> bool {
        if !receipt.passed || receipt.cache_hit || !self.inputs_still_match() {
            return false;
        }
        let Ok(bytes) = serde_json::to_vec(receipt) else {
            return false;
        };
        let Some(parent) = self.path.parent() else {
            return false;
        };
        let Ok(mut temporary) = tempfile::NamedTempFile::new_in(parent) else {
            return false;
        };
        use std::io::Write;
        temporary.write_all(&bytes).is_ok() && temporary.persist(&self.path).is_ok()
    }

    pub(crate) fn miss_receipt(&self, passed: bool, duration_ms: u64) -> VerificationReceipt {
        let mut receipt = self.receipt.clone();
        receipt.passed = passed;
        receipt.duration_ms = duration_ms;
        receipt.created_at = Utc::now().to_rfc3339();
        receipt
    }
}

fn cache_directory() -> PathBuf {
    if let Some(directory) = std::env::var_os("GEMLATCH_VERIFICATION_CACHE_DIR") {
        let path = PathBuf::from(directory);
        if path.is_absolute() {
            return path;
        }
    }
    if let Some(directory) = std::env::var_os("GEMLATCH_WORKTREE_CACHE") {
        let path = PathBuf::from(directory);
        if path.is_absolute() {
            return path.join("verification-cache");
        }
    }
    std::env::temp_dir().join("gemlatch-verification-cache-v1")
}

fn workspace_fingerprint(root: &Path) -> Option<String> {
    let head = git_output(root, &["rev-parse", "--verify", "HEAD"])?;
    let status = git_bytes(
        root,
        &[
            "status",
            "--porcelain=v1",
            "-z",
            "--untracked-files=all",
            "--",
            ".",
            ":(exclude).mcp-trash",
        ],
    )?;
    let diff = git_bytes(
        root,
        &[
            "diff",
            "--binary",
            "--no-ext-diff",
            "--no-textconv",
            "HEAD",
            "--",
            ".",
            ":(exclude).mcp-trash",
        ],
    )?;
    let ignored = git_bytes(
        root,
        &[
            "ls-files",
            "--others",
            "--ignored",
            "--exclude-standard",
            "-z",
            "--",
            ".",
            ":(exclude).mcp-trash",
            ":(exclude).runtime",
            ":(exclude)target",
            ":(exclude)node_modules",
            ":(exclude).venv",
            ":(exclude)venv",
            ":(exclude)__pycache__",
            ":(exclude).mypy_cache",
            ":(exclude).ruff_cache",
            ":(exclude).pytest_cache",
            ":(exclude)coverage",
            ":(exclude).cache",
            ":(exclude)dist",
            ":(exclude)build",
            ":(exclude).next",
        ],
    )?;
    if status.len() > 2 * 1024 * 1024
        || diff.len() > 16 * 1024 * 1024
        || ignored.len() > 2 * 1024 * 1024
    {
        return None;
    }
    let mut material = Vec::new();
    material.extend_from_slice(b"head\0");
    material.extend_from_slice(head.trim().as_bytes());
    material.extend_from_slice(b"\0status\0");
    material.extend_from_slice(&status);
    material.extend_from_slice(b"\0diff\0");
    material.extend_from_slice(&diff);
    for lockfile in [
        "Cargo.lock",
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "bun.lockb",
        "bun.lock",
        "uv.lock",
        "poetry.lock",
        "go.sum",
    ] {
        let path = root.join(lockfile);
        if path.is_file() {
            material.extend_from_slice(b"\0lock\0");
            material.extend_from_slice(lockfile.as_bytes());
            material.push(0);
            material.extend_from_slice(&read_bounded(&path, MAX_UNTRACKED_FILE_BYTES)?);
        }
    }
    let mut untracked_count = 0usize;
    let mut untracked_bytes = 0u64;
    for entry in status.split(|byte| *byte == 0) {
        if !entry.starts_with(b"?? ") {
            continue;
        }
        let relative = std::str::from_utf8(&entry[3..]).ok()?;
        if relative.is_empty() || relative.contains("..") {
            return None;
        }
        untracked_count += 1;
        if untracked_count > MAX_UNTRACKED_FILES {
            return None;
        }
        let path = root.join(relative);
        let bytes = read_bounded(&path, MAX_UNTRACKED_FILE_BYTES)?;
        untracked_bytes = untracked_bytes.saturating_add(bytes.len() as u64);
        if untracked_bytes > MAX_UNTRACKED_TOTAL_BYTES {
            return None;
        }
        material.extend_from_slice(b"\0untracked\0");
        material.extend_from_slice(relative.as_bytes());
        material.push(0);
        material.extend_from_slice(&bytes);
    }
    for entry in ignored.split(|byte| *byte == 0) {
        if entry.is_empty() {
            continue;
        }
        let relative = std::str::from_utf8(entry).ok()?;
        if relative.contains("..") {
            return None;
        }
        if is_ignored_build_artifact(relative) || !is_ignored_source_or_config(relative) {
            continue;
        }
        untracked_count += 1;
        if untracked_count > MAX_UNTRACKED_FILES {
            return None;
        }
        let path = root.join(relative);
        let bytes = read_bounded(&path, MAX_UNTRACKED_FILE_BYTES)?;
        untracked_bytes = untracked_bytes.saturating_add(bytes.len() as u64);
        if untracked_bytes > MAX_UNTRACKED_TOTAL_BYTES {
            return None;
        }
        material.extend_from_slice(b"\0ignored\0");
        material.extend_from_slice(relative.as_bytes());
        material.push(0);
        material.extend_from_slice(&bytes);
    }
    Some(sha256_hex(&material))
}

fn is_ignored_build_artifact(relative: &str) -> bool {
    relative.split('/').any(|component| {
        matches!(
            component,
            ".git"
                | ".mcp-trash"
                | ".runtime"
                | "target"
                | "node_modules"
                | ".venv"
                | "venv"
                | "__pycache__"
                | ".mypy_cache"
                | ".ruff_cache"
                | ".pytest_cache"
                | ".eslintcache"
                | "coverage"
                | ".cache"
                | ".turbo"
                | ".parcel-cache"
                | "dist"
                | "build"
                | ".next"
                | "out"
        )
    })
}

fn is_ignored_source_or_config(relative: &str) -> bool {
    let path = Path::new(relative);
    if let Some(name) = path.file_name().and_then(|n| n.to_str())
        && matches!(
            name,
            "Cargo.toml"
                | "Cargo.lock"
                | "package.json"
                | "tsconfig.json"
                | "pyproject.toml"
                | "Makefile"
                | "CMakeLists.txt"
                | "go.mod"
                | "go.sum"
                | "Dockerfile"
        )
    {
        return true;
    }
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "rs" | "ts"
            | "tsx"
            | "js"
            | "jsx"
            | "mjs"
            | "cjs"
            | "py"
            | "pyi"
            | "go"
            | "c"
            | "h"
            | "cc"
            | "cpp"
            | "cxx"
            | "hpp"
            | "hh"
            | "java"
            | "kt"
            | "kts"
            | "cs"
            | "rb"
            | "php"
            | "swift"
            | "vue"
            | "svelte"
            | "html"
            | "htm"
            | "css"
            | "scss"
            | "sass"
            | "less"
            | "sql"
            | "json"
            | "toml"
            | "yaml"
            | "yml"
            | "proto"
            | "graphql"
            | "gql"
            | "sh"
            | "ps1"
            | "bat"
            | "cmd"
    )
}

fn read_bounded(path: &Path, limit: u64) -> Option<Vec<u8>> {
    let metadata = fs::metadata(path).ok()?;
    if !metadata.is_file() || metadata.len() > limit {
        return None;
    }
    let mut bytes = Vec::new();
    fs::File::open(path)
        .ok()?
        .take(limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .ok()?;
    (bytes.len() as u64 <= limit).then_some(bytes)
}

fn toolchain_fingerprint(cwd: &Path) -> Option<String> {
    // Status uses the same Git executable / configuration as the actual preset.
    // Inherited Git overrides can make this view differ from the sandbox root.
    // Rather than cache under those overrides, run the actual verifier.
    let mut overrides = std::env::vars_os()
        .filter(|(name, _)| {
            name.to_string_lossy()
                .to_ascii_uppercase()
                .starts_with("GIT_")
        })
        .collect::<Vec<_>>();
    overrides.sort_unstable();
    // Permit launcher-injected safe.directory entries (authorization, not a
    // change to repository inputs). Fail closed for every other override that
    // could alter the repository or config used by the actual verification.
    let auth_entries = match std::env::var("GIT_CONFIG_COUNT") {
        Ok(count) => count.parse::<usize>().ok().filter(|count| *count <= 64)?,
        Err(std::env::VarError::NotPresent) => 0,
        Err(_) => return None,
    };
    if (0..auth_entries).any(|i| {
        !std::env::var(format!("GIT_CONFIG_KEY_{i}"))
            .is_ok_and(|key| key.eq_ignore_ascii_case("safe.directory"))
            || std::env::var_os(format!("GIT_CONFIG_VALUE_{i}")).is_none()
    }) {
        return None;
    }
    if overrides.iter().any(|(name, _)| {
        let name = name.to_string_lossy().to_ascii_uppercase();
        !matches!(
            name.as_str(),
            "GIT_EDITOR"
                | "GIT_PAGER"
                | "GIT_OPTIONAL_LOCKS"
                | "GIT_TERMINAL_PROMPT"
                | "GIT_CONFIG_COUNT"
        ) && !["GIT_CONFIG_KEY_", "GIT_CONFIG_VALUE_"]
            .iter()
            .any(|prefix| {
                name.strip_prefix(prefix)
                    .and_then(|i| i.parse::<usize>().ok())
                    .is_some_and(|i| i < auth_entries)
            })
    }) {
        return None;
    }
    let mut material = git_bytes(cwd, &["--version"])?;
    material.push(0);
    let config = git_bytes(cwd, &["config", "--null", "--list", "--show-origin"])?;
    if config.len() > 1024 * 1024 {
        return None;
    }
    material.extend_from_slice(&config);
    for (name, value) in overrides {
        material.push(0);
        material.extend_from_slice(name.as_encoded_bytes());
        material.push(0);
        material.extend_from_slice(value.as_encoded_bytes());
    }
    for name in [
        "PATH",
        "PATHEXT",
        "HOME",
        "USERPROFILE",
        "XDG_CONFIG_HOME",
        "LC_ALL",
        "LANG",
        "RUSTFLAGS",
        "CARGO_ENCODED_RUSTFLAGS",
        "RUSTC_WRAPPER",
        "CARGO_TARGET_DIR",
        "NODE_ENV",
        "NODE_OPTIONS",
        "PYTHONPATH",
        "VIRTUAL_ENV",
        "GOPATH",
        "GOFLAGS",
        "CGO_ENABLED",
    ] {
        material.push(0);
        material.extend_from_slice(name.as_bytes());
        material.push(0);
        if let Some(value) = std::env::var_os(name) {
            material.extend_from_slice(value.as_encoded_bytes());
        }
    }
    Some(sha256_hex(&material))
}

fn git_bytes(root: &Path, args: &[&str]) -> Option<Vec<u8>> {
    let mut command = crate::process::background_git();
    command
        .current_dir(root)
        .args(["--no-pager", "-c", "core.quotePath=false"])
        .args(args)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_OPTIONAL_LOCKS", "0");
    for name in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_COMMON_DIR",
        "GIT_EXTERNAL_DIFF",
        "GIT_CONFIG_COUNT",
        "GIT_CONFIG_PARAMETERS",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_NAMESPACE",
    ] {
        command.env_remove(name);
    }
    let output = command.output().ok()?;
    output.status.success().then_some(output.stdout)
}

fn git_output(root: &Path, args: &[&str]) -> Option<String> {
    String::from_utf8(git_bytes(root, args)?).ok()
}

#[cfg(test)]
pub(crate) fn run_cache_test_in_child(override_git: bool, cache_dir: Option<&Path>) -> bool {
    let thread = std::thread::current();
    let name = thread.name().expect("named test");
    if std::env::var("GEMLATCH_CACHE_TEST_CHILD").as_deref() == Ok(name) {
        return false;
    }
    let mut child = std::process::Command::new(std::env::current_exe().unwrap());
    for (key, _) in std::env::vars_os() {
        if key
            .to_string_lossy()
            .to_ascii_uppercase()
            .starts_with("GIT_")
        {
            child.env_remove(key);
        }
    }
    if override_git {
        child
            .env("GIT_CONFIG_COUNT", "1")
            .env("GIT_CONFIG_KEY_0", "color.ui")
            .env("GIT_CONFIG_VALUE_0", "false");
    }
    if let Some(dir) = cache_dir {
        child
            .env("GEMLATCH_VERIFICATION_CACHE", "1")
            .env("GEMLATCH_VERIFICATION_CACHE_DIR", dir);
    }
    let out = child
        .env("GEMLATCH_CACHE_TEST_CHILD", name)
        .args(["--exact", name, "--test-threads=1"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && stdout.contains("1 passed"),
        "{stdout} {}",
        String::from_utf8_lossy(&out.stderr)
    );
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receipt_round_trip_keeps_cache_hit_and_original_duration() {
        let receipt = VerificationReceipt {
            workspace_fingerprint: "a".repeat(64),
            preset: "check".into(),
            preset_version: "1".into(),
            toolchain_fingerprint: "b".repeat(64),
            passed: true,
            duration_ms: 5,
            created_at: "2026-12-18T00:00:00Z".into(),
            cache_hit: true,
            original_duration_ms: Some(120),
        };
        let encoded = serde_json::to_string(&receipt).unwrap();
        let decoded: VerificationReceipt = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, receipt);
    }

    #[test]
    fn config_override_disables_cache() {
        if run_cache_test_in_child(true, None) {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        assert!(toolchain_fingerprint(dir.path()).is_none());
    }

    #[test]
    fn cache_reuses_only_passed_receipts_with_identical_fingerprint() {
        if run_cache_test_in_child(false, None) {
            return;
        }
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("repo");
        fs::create_dir(&root).unwrap();
        git_bytes(&root, &["init", "-q"]).unwrap();
        git_bytes(
            &root,
            &[
                "-c",
                "user.email=test@example.com",
                "-c",
                "user.name=Test",
                "commit",
                "--allow-empty",
                "-qm",
                "base",
            ],
        )
        .unwrap();
        let key = workspace_fingerprint(&root).unwrap();
        let context = VerificationCacheContext {
            path: temp.path().join("receipt.json"),
            cwd: root.clone(),
            root: root.clone(),
            receipt: VerificationReceipt {
                workspace_fingerprint: key.clone(),
                preset: "git_readonly".into(),
                preset_version: "2-git-status".into(),
                toolchain_fingerprint: toolchain_fingerprint(&root).unwrap(),
                passed: false,
                duration_ms: 0,
                created_at: "2026-12-18T00:00:00Z".into(),
                cache_hit: false,
                original_duration_ms: None,
            },
        };
        let passed = context.miss_receipt(true, 321);
        assert!(context.store(&passed));
        let hit = context.lookup().expect("cache hit");
        assert!(hit.cache_hit);
        assert_eq!(hit.original_duration_ms, Some(321));
        assert!(hit.duration_ms >= 1);
        fs::write(root.join("changing.txt"), "new input").unwrap();
        assert!(context.lookup().is_none());
        assert!(!context.store(&passed));
        fs::remove_file(root.join("changing.txt")).unwrap();

        let failed = context.miss_receipt(false, 1);
        assert!(!context.store(&failed));
        let mut mismatched = context.receipt.clone();
        mismatched.toolchain_fingerprint = "x".repeat(64);
        let mismatch_context = VerificationCacheContext {
            path: context.path.clone(),
            root: context.root.clone(),
            cwd: context.cwd.clone(),
            receipt: mismatched,
        };
        assert!(mismatch_context.lookup().is_none());
        let mut altered = context.receipt.clone();
        altered.workspace_fingerprint = "w".repeat(64);
        assert!(
            VerificationCacheContext {
                path: context.path.clone(),
                root: context.root.clone(),
                cwd: context.cwd.clone(),
                receipt: altered,
            }
            .lookup()
            .is_none()
        );
    }

    #[test]
    fn ignored_source_file_change_invalidates_fingerprint_while_target_artifacts_do_not() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("repo");
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join(".gitignore"), "/src/generated.rs\n/target/\n").unwrap();
        fs::write(root.join("src/generated.rs"), "pub fn good() {}\n").unwrap();
        git_bytes(&root, &["init", "-q"]).unwrap();
        git_bytes(&root, &["add", ".gitignore"]).unwrap();
        git_bytes(
            &root,
            &[
                "-c",
                "user.email=test@example.com",
                "-c",
                "user.name=Test",
                "commit",
                "-qm",
                "base",
            ],
        )
        .unwrap();

        let before = workspace_fingerprint(&root).unwrap();
        fs::create_dir_all(root.join("target/debug")).unwrap();
        fs::write(root.join("target/debug/out.rlib"), "artifact").unwrap();
        let with_artifact = workspace_fingerprint(&root).unwrap();
        assert_eq!(before, with_artifact);

        fs::write(root.join("src/generated.rs"), "compile_error!(\"bad\");\n").unwrap();
        let after_change = workspace_fingerprint(&root).unwrap();
        assert_ne!(before, after_change);
    }

    #[test]
    fn ignored_large_non_source_files_do_not_disable_fingerprint() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("repo");
        fs::create_dir_all(root.join("src")).unwrap();
        fs::create_dir_all(root.join("logs")).unwrap();
        fs::write(
            root.join(".gitignore"),
            "/src/generated.rs\n/logs/\n*.bin\n",
        )
        .unwrap();
        fs::write(root.join("src/generated.rs"), "pub fn ok() {}\n").unwrap();
        git_bytes(&root, &["init", "-q"]).unwrap();
        git_bytes(&root, &["add", ".gitignore"]).unwrap();
        git_bytes(
            &root,
            &[
                "-c",
                "user.email=test@example.com",
                "-c",
                "user.name=Test",
                "commit",
                "-qm",
                "base",
            ],
        )
        .unwrap();

        let before = workspace_fingerprint(&root).unwrap();
        // Oversized (> 8 MiB) ignored log/binary must not disable caching or alter fingerprint.
        let oversized = vec![b'x'; (MAX_UNTRACKED_FILE_BYTES as usize) + 1024];
        fs::write(root.join("logs/debug.log"), &oversized).unwrap();
        fs::write(root.join("dump.bin"), &oversized).unwrap();
        let with_big_ignored = workspace_fingerprint(&root).unwrap();
        assert_eq!(before, with_big_ignored);

        // Editing an ignored source file must still invalidate the fingerprint.
        fs::write(root.join("src/generated.rs"), "pub fn changed() {}\n").unwrap();
        let after_src = workspace_fingerprint(&root).unwrap();
        assert_ne!(before, after_src);
    }
}
