use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use gemlatch::exec::AllowlistExecutor;
use gemlatch::tools::*;
use tempfile::{TempDir, tempdir};
use tokio_util::sync::CancellationToken;

struct Workspace {
    _temp: TempDir,
    root: PathBuf,
}

impl Workspace {
    fn new(config: &str) -> (Self, AgentTools) {
        let temp = tempdir().unwrap();
        let root = temp.path().join("root");
        fs::create_dir(&root).unwrap();
        let path = temp.path().join("allowlist.toml");
        fs::write(&path, config).unwrap();
        let tools = AgentTools::new(&root, &path).unwrap();
        (Self { _temp: temp, root }, tools)
    }

    fn with_shell() -> (Self, AgentTools) {
        let config = include_str!("../allowlist.toml")
            .replace("allow_shell_exec = false", "allow_shell_exec = true");
        Self::new(&config)
    }
}

fn git(root: &Path, args: &[&str]) -> String {
    let result = gemlatch::process::background_git()
        .args(args)
        .current_dir(root)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    String::from_utf8(result.stdout).unwrap()
}

fn run_test_in_child_with_cache(cache_dir: &Path) -> bool {
    let thread = std::thread::current();
    let name = thread.name().expect("named test");
    if std::env::var("GEMLATCH_EXEC_HARDENING_CHILD").as_deref() == Ok(name) {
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
    let out = child
        .env("GEMLATCH_VERIFICATION_CACHE", "1")
        .env("GEMLATCH_VERIFICATION_CACHE_DIR", cache_dir)
        .env("GEMLATCH_EXEC_HARDENING_CHILD", name)
        .args(["--exact", name, "--test-threads=1"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && stdout.contains("1 passed"),
        "{stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    true
}

#[test]
fn tool_definitions_preserve_additional_properties_and_safe_mode_gating() {
    let safe_defs = tool_definitions(false);
    assert!(safe_defs.iter().any(|t| t.name == "run_checks"));
    assert!(!safe_defs.iter().any(|t| t.name == "shell_task"));

    let full_defs = tool_definitions(true);
    assert!(full_defs.iter().any(|t| t.name == "run_checks"));
    assert!(full_defs.iter().any(|t| t.name == "shell_task"));
    for tool in &full_defs {
        let wire = serde_json::to_value(tool).unwrap();
        assert_eq!(wire["inputSchema"]["additionalProperties"], false);
    }

    let parsed: ShellExecArgs = serde_json::from_value(serde_json::json!({
        "command": "echo hi",
        "compact": true,
        "background_hold_ms": 5000
    }))
    .unwrap();
    assert!(parsed.compact);
    assert_eq!(parsed.background_hold_ms, Some(5000));
}

#[test]
fn expanded_readonly_identities_accept_safe_checks_and_reject_mutating_flags() {
    let allowlist = r#"
max_timeout_ms = 18000
max_response_bytes = 98304

[presets.git_readonly]
read_only = true
program = "git"
default_args = ["status", "--short"]
allowed_subcommands = ["status", "diff", "log", "branch"]

[presets.tsc_check]
read_only = true
program = "tsc"
fixed_args = ["--noEmit"]
allow_extra_args = true

[presets.tsc_node]
read_only = true
program = "node"
fixed_args = ["./node_modules/typescript/bin/tsc", "--noEmit"]
allow_extra_args = false

[presets.tsc_emit]
read_only = true
program = "tsc"
allow_extra_args = true

[presets.eslint_check]
read_only = true
program = "eslint"
default_args = ["."]
allow_extra_args = true

[presets.biome_check]
read_only = true
program = "biome"
fixed_args = ["check"]
default_args = ["."]
allow_extra_args = true

[presets.biome_format]
read_only = true
program = "biome"
fixed_args = ["format"]
default_args = ["."]
allow_extra_args = false

[presets.ruff_check]
read_only = true
program = "ruff"
fixed_args = ["check"]
default_args = ["."]
allow_extra_args = true

[presets.mypy_check]
read_only = true
program = "mypy"
default_args = ["src"]
allow_extra_args = true

[presets.pyright_check]
read_only = true
program = "pyright"
allow_extra_args = true

[presets.cargo_check]
read_only = true
program = "cargo"
fixed_args = ["check", "--message-format=short"]
allow_extra_args = true

[presets.cargo_clippy]
read_only = true
program = "cargo"
fixed_args = ["clippy"]
default_args = ["--", "-D", "warnings"]
allow_extra_args = true

[presets.go_vet]
read_only = true
program = "go"
fixed_args = ["vet", "./..."]
allow_extra_args = true

[presets.cargo_test]
read_only = false
program = "cargo"
fixed_args = ["test"]
allow_extra_args = false
"#;

    let temp = tempdir().unwrap();
    let root = temp.path().join("root");
    fs::create_dir(&root).unwrap();
    let cfg = temp.path().join("allowlist.toml");
    fs::write(&cfg, allowlist).unwrap();
    let executor = AllowlistExecutor::load(&root, &cfg).unwrap();

    for (preset, expected_version) in [
        ("git_readonly", "2-git-status"),
        ("tsc_check", "3-tsc-noemit"),
        ("tsc_node", "3-tsc-noemit"),
        ("eslint_check", "3-eslint"),
        ("biome_check", "3-biome-check"),
        ("ruff_check", "3-ruff-check"),
        ("mypy_check", "3-mypy"),
        ("pyright_check", "3-pyright"),
        ("cargo_check", "3-cargo-check"),
        ("cargo_clippy", "3-cargo-clippy"),
        ("go_vet", "3-go-vet"),
    ] {
        let id = executor
            .readonly_preset_identity(preset, &[])
            .unwrap_or_else(|| panic!("expected readonly identity for {preset}"));
        assert_eq!(id.preset_version, expected_version, "{preset}");
        assert!(
            executor.validate_readonly_check(preset, &[]).is_ok(),
            "expected validate_readonly_check ok for {preset}"
        );
    }

    // Mutating, watch, emit, build, and non-read-only invocations must be rejected.
    assert!(
        executor
            .readonly_preset_identity("cargo_test", &[])
            .is_none()
    );
    assert!(executor.validate_readonly_check("cargo_test", &[]).is_err());

    assert!(executor.readonly_preset_identity("tsc_emit", &[]).is_none());
    assert!(executor.validate_readonly_check("tsc_emit", &[]).is_err());

    assert!(
        executor
            .readonly_preset_identity("biome_format", &[])
            .is_none()
    );
    assert!(
        executor
            .validate_readonly_check("biome_format", &[])
            .is_err()
    );

    for (preset, bad_args) in [
        ("tsc_check", vec!["--watch"]),
        ("tsc_check", vec!["-w"]),
        ("tsc_check", vec!["--build"]),
        ("tsc_check", vec!["-b"]),
        ("tsc_check", vec!["--emit"]),
        ("eslint_check", vec!["--fix"]),
        ("eslint_check", vec!["--output-file=out.txt"]),
        ("eslint_check", vec!["-o", "out.txt"]),
        ("biome_check", vec!["--write"]),
        ("biome_check", vec!["--unsafe"]),
        ("ruff_check", vec!["--fix"]),
        ("ruff_check", vec!["--unsafe-fixes"]),
        ("ruff_check", vec!["--watch"]),
        ("ruff_check", vec!["-w"]),
        ("mypy_check", vec!["--install-types"]),
        ("pyright_check", vec!["--watch"]),
        ("cargo_check", vec!["--fix"]),
        ("cargo_clippy", vec!["--fix"]),
        ("go_vet", vec!["-o", "out"]),
        ("eslint_check", vec!["a;rm"]),
    ] {
        let args: Vec<String> = bad_args.into_iter().map(str::to_owned).collect();
        assert!(
            executor.readonly_preset_identity(preset, &args).is_none(),
            "{preset} {args:?} must not be cacheable"
        );
        assert!(
            executor.validate_readonly_check(preset, &args).is_err(),
            "{preset} {args:?} must be rejected by validate_readonly_check"
        );
    }
}

#[tokio::test]
async fn run_checks_executes_concurrently_in_safe_mode_and_enforces_fail_fast() {
    let config = r#"
max_timeout_ms = 18000
max_response_bytes = 98304
allow_shell_exec = false

[presets.rustc_ver]
read_only = true
program = "rustc"
fixed_args = ["--version"]
allow_extra_args = false

[presets.git_readonly]
read_only = true
program = "git"
default_args = ["status", "--short"]
allowed_subcommands = ["status", "diff", "log", "branch"]

[presets.writable_git]
read_only = false
program = "git"
default_args = ["status", "--short"]
allowed_subcommands = ["status"]
"#;

    let (ws, tools) = Workspace::new(config);
    assert!(!tools.allow_shell_exec());

    // Safe-mode concurrent read-only checks succeed in a git repo.
    git(&ws.root, &["init", "-q"]);
    let ok_out = tools
        .run_checks(
            RunChecksArgs {
                commands: vec![
                    CheckItem {
                        name: Some("compiler".into()),
                        command: "rustc_ver".into(),
                        ..Default::default()
                    },
                    CheckItem {
                        name: Some("repo-status".into()),
                        command: "git_readonly".into(),
                        ..Default::default()
                    },
                ],
                concurrency: Some(2),
                fail_fast: false,
                output_mode: Some(RunChecksOutputMode::Compact),
                max_bytes: None,
            },
            CancellationToken::new(),
        )
        .await;
    assert!(ok_out.contains("[RUN_CHECKS] 2/2 passed"), "{ok_out}");
    assert!(ok_out.contains("compiler"), "{ok_out}");
    assert!(ok_out.contains("rustc"), "{ok_out}");
    assert!(ok_out.contains("repo-status"), "{ok_out}");

    // Rejects non-read-only preset, unknown command, empty list, >12 items, and zero timeout.
    for bad_args in [
        RunChecksArgs {
            commands: vec![],
            ..Default::default()
        },
        RunChecksArgs {
            commands: (0..13)
                .map(|_| CheckItem {
                    command: "rustc_ver".into(),
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        },
        RunChecksArgs {
            commands: vec![CheckItem {
                command: "writable_git".into(),
                ..Default::default()
            }],
            ..Default::default()
        },
        RunChecksArgs {
            commands: vec![CheckItem {
                command: "echo hi".into(),
                ..Default::default()
            }],
            ..Default::default()
        },
        RunChecksArgs {
            commands: vec![CheckItem {
                command: "rustc_ver".into(),
                timeout_secs: Some(0),
                ..Default::default()
            }],
            ..Default::default()
        },
    ] {
        let err = tools.run_checks(bad_args, CancellationToken::new()).await;
        assert!(err.starts_with("[ERROR]"), "expected error: {err}");
    }

    // Deterministic fail_fast test: 4 failing checks in a non-git dir with concurrency=1.
    let (_non_git_ws, non_git_tools) = Workspace::new(config);
    let fail_fast_out = non_git_tools
        .run_checks(
            RunChecksArgs {
                commands: (1..=4)
                    .map(|idx| CheckItem {
                        name: Some(format!("check-{idx}")),
                        command: "git_readonly".into(),
                        ..Default::default()
                    })
                    .collect(),
                concurrency: Some(1),
                fail_fast: true,
                output_mode: Some(RunChecksOutputMode::Compact),
                max_bytes: None,
            },
            CancellationToken::new(),
        )
        .await;
    assert!(
        fail_fast_out.contains("0/4 passed, 1 failed, 0 timed_out, 3 cancelled"),
        "{fail_fast_out}"
    );
}

#[tokio::test]
async fn shell_exec_compact_strips_ansi_and_redacts_secrets_while_default_is_unchanged() {
    let (_ws, tools) = Workspace::with_shell();
    let fake_secret = format!("{}TESTKEY123456789", "AKIA");

    // Default (compact=false) keeps exact existing JSON structure without "compacted" key.
    let raw_resp = tools
        .shell_exec(
            ShellExecArgs {
                command: "echo plain-default-output".into(),
                ..Default::default()
            },
            CancellationToken::new(),
        )
        .await;
    let raw_json: serde_json::Value = serde_json::from_str(&raw_resp).unwrap();
    assert_eq!(raw_json["exit_code"], 0);
    assert!(raw_json.get("compacted").is_none());
    assert!(
        raw_json["stdout"]
            .as_str()
            .unwrap()
            .contains("plain-default-output")
    );

    // Opt-in compact=true strips ANSI, compacts Cargo output, and redacts secrets first.
    #[cfg(windows)]
    let noisy_cmd = format!(
        "$e = [char]27; Write-Output \"${{e}}[32mCompiling a`nCompiling b`nCompiling c`n${{e}}[31merror[E0425]: cannot find {fake_secret}${{e}}[0m`n  --> src/lib.rs:1:1\""
    );
    #[cfg(not(windows))]
    let noisy_cmd = format!(
        "printf '\\033[32mCompiling a\\nCompiling b\\nCompiling c\\n\\033[31merror[E0425]: cannot find {fake_secret}\\033[0m\\n  --> src/lib.rs:1:1\\n'"
    );

    let compact_resp = tools
        .shell_exec(
            ShellExecArgs {
                command: noisy_cmd,
                compact: true,
                ..Default::default()
            },
            CancellationToken::new(),
        )
        .await;
    let compact_json: serde_json::Value = serde_json::from_str(&compact_resp).unwrap();
    assert_eq!(compact_json["compacted"], true);
    assert_eq!(compact_json["compacted_framework"], "cargo");
    assert!(compact_json["redacted_secrets"].as_u64().unwrap_or(0) >= 1);
    let stdout = compact_json["stdout"].as_str().unwrap();
    assert!(!stdout.contains('\x1b'), "ANSI leaked: {stdout:?}");
    assert!(!stdout.contains(&fake_secret), "secret leaked: {stdout:?}");
    assert!(stdout.contains("[REDACTED:AWS_ACCESS_KEY_ID]"), "{stdout}");
    assert!(stdout.contains("error[E0425]"), "{stdout}");
    assert!(
        stdout.contains("cargo build progress lines collapsed"),
        "{stdout}"
    );
}

#[tokio::test]
async fn smart_hold_background_promotion_status_cancel_and_retire() {
    // Safe mode rejects shell_task.
    let (_safe_ws, safe_tools) = Workspace::new(include_str!("../allowlist.toml"));
    let denied = safe_tools
        .shell_task(
            ShellTaskArgs {
                action: ShellTaskAction::List,
                ..Default::default()
            },
            CancellationToken::new(),
        )
        .await;
    assert!(
        denied.contains("shell_task is disabled in safe mode"),
        "{denied}"
    );

    let (_ws, tools) = Workspace::with_shell();

    // 1. Fast command completes within Smart Hold without promoting to background.
    let fast = tools
        .shell_exec(
            ShellExecArgs {
                command: "echo fast-in-hold".into(),
                background_hold_ms: Some(15_000),
                ..Default::default()
            },
            CancellationToken::new(),
        )
        .await;
    let fast_json: serde_json::Value = serde_json::from_str(&fast).unwrap();
    assert!(fast_json.get("backgrounded").is_none(), "{fast}");
    assert_eq!(fast_json["exit_code"], 0, "{fast}");
    assert!(
        fast_json["stdout"]
            .as_str()
            .unwrap()
            .contains("fast-in-hold"),
        "{fast}"
    );

    // 2. Medium command promotes after short hold, releases lock, then finishes via status wait_ms.
    #[cfg(windows)]
    let medium_cmd = "Start-Sleep -Milliseconds 600; Write-Output 'medium-done'";
    #[cfg(not(windows))]
    let medium_cmd = "sleep 1; echo medium-done";

    let promoted = tools
        .shell_exec(
            ShellExecArgs {
                command: medium_cmd.into(),
                background_hold_ms: Some(50),
                ..Default::default()
            },
            CancellationToken::new(),
        )
        .await;
    let promoted_json: serde_json::Value = serde_json::from_str(&promoted).unwrap();
    assert_eq!(promoted_json["backgrounded"], true, "{promoted}");
    assert_eq!(promoted_json["status"], "running", "{promoted}");
    let job_id = promoted_json["job_id"].as_str().unwrap().to_owned();

    // Mutation lock must be released while background job runs.
    assert!(tools.mutation_lock().try_lock().is_ok());

    let listed = tools
        .shell_task(
            ShellTaskArgs {
                action: ShellTaskAction::List,
                ..Default::default()
            },
            CancellationToken::new(),
        )
        .await;
    assert!(listed.contains(&job_id), "{listed}");

    let status = tools
        .shell_task(
            ShellTaskArgs {
                action: ShellTaskAction::Status,
                job_id: Some(job_id.clone()),
                wait_ms: Some(10_000),
                compact: true,
            },
            CancellationToken::new(),
        )
        .await;
    let status_json: serde_json::Value = serde_json::from_str(&status).unwrap();
    assert_eq!(status_json["status"], "completed", "{status}");
    assert_eq!(status_json["exit_code"], 0, "{status}");
    assert_eq!(status_json["compacted"], true, "{status}");
    assert!(
        status_json["stdout"]
            .as_str()
            .unwrap()
            .contains("medium-done"),
        "{status}"
    );

    // 3. Slow command is cancelled cleanly via shell_task(Cancel).
    #[cfg(windows)]
    let slow_cmd = "Start-Sleep -Seconds 20";
    #[cfg(not(windows))]
    let slow_cmd = "sleep 20";

    let slow_started = tools
        .shell_exec(
            ShellExecArgs {
                command: slow_cmd.into(),
                background_hold_ms: Some(50),
                ..Default::default()
            },
            CancellationToken::new(),
        )
        .await;
    let slow_json: serde_json::Value = serde_json::from_str(&slow_started).unwrap();
    assert_eq!(slow_json["backgrounded"], true, "{slow_started}");
    let slow_job_id = slow_json["job_id"].as_str().unwrap().to_owned();

    let cancel_start = Instant::now();
    let cancelled = tools
        .shell_task(
            ShellTaskArgs {
                action: ShellTaskAction::Cancel,
                job_id: Some(slow_job_id),
                ..Default::default()
            },
            CancellationToken::new(),
        )
        .await;
    let cancel_json: serde_json::Value = serde_json::from_str(&cancelled).unwrap();
    assert_eq!(cancel_json["cancelled"], true, "{cancelled}");
    assert_eq!(cancel_json["status"], "cancelled", "{cancelled}");
    assert!(
        cancel_start.elapsed() < Duration::from_secs(6),
        "cancel took too long: {:?}",
        cancel_start.elapsed()
    );

    // 4. retire() shuts down any still-running background job cleanly.
    let retire_job = tools
        .shell_exec(
            ShellExecArgs {
                command: slow_cmd.into(),
                background_hold_ms: Some(50),
                ..Default::default()
            },
            CancellationToken::new(),
        )
        .await;
    let retire_json: serde_json::Value = serde_json::from_str(&retire_job).unwrap();
    assert_eq!(retire_json["backgrounded"], true, "{retire_job}");

    tools.retire();
    let after_retire = tools
        .shell_task(
            ShellTaskArgs {
                action: ShellTaskAction::List,
                ..Default::default()
            },
            CancellationToken::new(),
        )
        .await;
    assert!(
        after_retire.contains("workspace changed before the tool started"),
        "{after_retire}"
    );
}

#[tokio::test]
async fn run_checks_uses_opt_in_verification_cache_for_expanded_cargo_check() {
    let cache_dir = tempdir().unwrap();
    if run_test_in_child_with_cache(cache_dir.path()) {
        return;
    }

    let (ws, tools) = Workspace::new(include_str!("../allowlist.toml"));
    fs::create_dir_all(ws.root.join("src")).unwrap();
    fs::write(ws.root.join(".gitignore"), "/target/\n").unwrap();
    fs::write(
        ws.root.join("Cargo.toml"),
        "[package]\nname = \"tiny_cache_test\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(ws.root.join("src/lib.rs"), "pub fn val() -> u32 { 1 }\n").unwrap();
    let lock_status = std::process::Command::new("cargo")
        .args(["generate-lockfile", "--offline"])
        .current_dir(&ws.root)
        .status()
        .unwrap();
    assert!(lock_status.success());
    git(&ws.root, &["init", "-q"]);
    git(&ws.root, &["add", "."]);
    git(
        &ws.root,
        &[
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.com",
            "commit",
            "-q",
            "-m",
            "init",
        ],
    );

    let run_once = || {
        tools.run_checks(
            RunChecksArgs {
                commands: vec![CheckItem {
                    name: Some("check".into()),
                    command: "cargo_check".into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
            CancellationToken::new(),
        )
    };

    let first = run_once().await;
    assert!(first.contains("[RUN_CHECKS] 1/1 passed"), "{first}");
    assert!(!first.contains("PASS (cached)"), "{first}");

    let second = run_once().await;
    assert!(second.contains("PASS (cached)"), "{second}");
    assert!(second.contains("verification cache hit"), "{second}");

    fs::write(ws.root.join("src/lib.rs"), "pub fn val() -> u32 { 2 }\n").unwrap();
    let third = run_once().await;
    assert!(third.contains("[RUN_CHECKS] 1/1 passed"), "{third}");
    assert!(!third.contains("PASS (cached)"), "{third}");
}
