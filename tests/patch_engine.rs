use std::fs;
use std::path::{Path, PathBuf};

use gemlatch::state::WorkspaceLedger;
use gemlatch::tools::{
    AgentTools, BatchReadArgs, PatchEdit, ReadItem, RollbackLastArgs, SafePatchArgs,
};
use tempfile::{TempDir, tempdir};
use tokio_util::sync::CancellationToken;

struct Workspace {
    _temp: TempDir,
    root: PathBuf,
}

impl Workspace {
    fn new(config: Option<&str>) -> (Self, AgentTools) {
        let temp = tempdir().unwrap();
        let root = temp.path().join("root");
        fs::create_dir(&root).unwrap();
        let allowlist = temp.path().join("allowlist.toml");
        fs::write(
            &allowlist,
            config.unwrap_or(include_str!("../allowlist.toml")),
        )
        .unwrap();
        let tools = AgentTools::new(&root, &allowlist).unwrap();
        (Self { _temp: temp, root }, tools)
    }

    fn path(&self) -> &Path {
        &self.root
    }
}

fn edit(path: &str, old_str: &str, new_str: &str) -> PatchEdit {
    PatchEdit {
        path: path.into(),
        old_str: old_str.into(),
        new_str: new_str.into(),
        ..Default::default()
    }
}

#[tokio::test]
async fn crlf_and_bom_preserved_with_raw_expected_sha256() {
    let (ws, tools) = Workspace::new(None);
    fs::create_dir_all(ws.path().join("src")).unwrap();
    let target = ws.path().join("src/win.rs");
    let original = b"\xEF\xBB\xBFfirst\r\nsecond\r\nthird\r\n";
    fs::write(&target, original).unwrap();

    let read = tools.batch_read(BatchReadArgs {
        items: vec![ReadItem {
            path: "src/win.rs".into(),
            start_line: None,
            end_line: None,
        }],
    });
    let sha = read.split_once("sha256:").unwrap().1[..16].to_owned();

    let patched = tools
        .safe_patch(
            SafePatchArgs {
                edits: vec![PatchEdit {
                    path: "src/win.rs".into(),
                    old_str: "first\nsecond".into(),
                    new_str: "one\ntwo".into(),
                    expected_sha256: Some(sha.clone()),
                    ..Default::default()
                }],
                ..Default::default()
            },
            CancellationToken::new(),
        )
        .await;
    assert!(patched.starts_with("[SNAPSHOT] "), "{patched}");
    assert_eq!(
        fs::read(&target).unwrap(),
        b"\xEF\xBB\xBFone\r\ntwo\r\nthird\r\n"
    );

    let stale = tools
        .safe_patch(
            SafePatchArgs {
                edits: vec![PatchEdit {
                    path: "src/win.rs".into(),
                    old_str: "one".into(),
                    new_str: "stale".into(),
                    expected_sha256: Some(sha),
                    ..Default::default()
                }],
                ..Default::default()
            },
            CancellationToken::new(),
        )
        .await;
    assert!(stale.contains("[CONFLICT]"), "{stale}");
    assert_eq!(
        fs::read(&target).unwrap(),
        b"\xEF\xBB\xBFone\r\ntwo\r\nthird\r\n"
    );

    let restored = tools.rollback_last(RollbackLastArgs::default()).await;
    assert!(restored.starts_with("[RESTORED] "), "{restored}");
    assert_eq!(fs::read(&target).unwrap(), original);
}

#[tokio::test]
async fn mixed_eol_preserves_untouched_lines_and_local_span_eol() {
    let (ws, tools) = Workspace::new(None);
    let target = ws.path().join("mixed.txt");
    fs::write(&target, b"alpha\r\nbeta\ngamma\r\ndelta\n").unwrap();

    let result = tools
        .safe_patch(
            SafePatchArgs {
                edits: vec![
                    edit("mixed.txt", "alpha", "alpha1\nalpha2"),
                    edit("mixed.txt", "beta", "beta1\nbeta2"),
                ],
                ..Default::default()
            },
            CancellationToken::new(),
        )
        .await;
    assert!(result.starts_with("[SNAPSHOT] "), "{result}");
    assert_eq!(
        fs::read(&target).unwrap(),
        b"alpha1\r\nalpha2\r\nbeta1\nbeta2\ngamma\r\ndelta\n"
    );
}

#[tokio::test]
async fn trailing_ws_fallback_tolerates_trailing_ws_but_keeps_leading_indent_strict() {
    let (ws, tools) = Workspace::new(None);
    let py = ws.path().join("app.py");
    fs::write(
        &py,
        "def run():\n    x = 1   \n    y = 2\t\n        z = 3\n",
    )
    .unwrap();

    let ok = tools
        .safe_patch(
            SafePatchArgs {
                edits: vec![edit(
                    "app.py",
                    "    x = 1\n    y = 2",
                    "    x = 10\n    y = 20",
                )],
                ..Default::default()
            },
            CancellationToken::new(),
        )
        .await;
    assert!(ok.starts_with("[SNAPSHOT] "), "{ok}");
    assert_eq!(
        fs::read_to_string(&py).unwrap(),
        "def run():\n    x = 10\n    y = 20\n        z = 3\n"
    );

    let bad_indent = tools
        .safe_patch(
            SafePatchArgs {
                edits: vec![edit(
                    "app.py",
                    "    y = 20\n    z = 3",
                    "    y = 20\n    z = 99",
                )],
                ..Default::default()
            },
            CancellationToken::new(),
        )
        .await;
    assert!(
        bad_indent.contains("app.py: expected 1 matches, actual 0; lines: []; no files changed"),
        "{bad_indent}"
    );
    assert!(
        bad_indent.contains("indentation width mismatch"),
        "{bad_indent}"
    );
    assert_eq!(
        fs::read_to_string(&py).unwrap(),
        "def run():\n    x = 10\n    y = 20\n        z = 3\n"
    );

    // Trailing-WS fallback must never override an exact-match expect mismatch (count > 0).
    let dup = ws.path().join("dup.txt");
    fs::write(&dup, "item\nitem\nitem  \n").unwrap();
    let out = tools
        .safe_patch(
            SafePatchArgs {
                edits: vec![edit("dup.txt", "item\n", "ITEM\n")],
                ..Default::default()
            },
            CancellationToken::new(),
        )
        .await;
    assert!(
        out.contains("dup.txt: expected 1 matches, actual 2; lines: [1, 2]; no files changed"),
        "{out}"
    );
    assert_eq!(fs::read_to_string(&dup).unwrap(), "item\nitem\nitem  \n");

    // Trailing-WS fallback requires match count == expect.
    let ambig = ws.path().join("ambig.txt");
    fs::write(&ambig, "val = 1  \nval = 1 \n").unwrap();
    let rejected = tools
        .safe_patch(
            SafePatchArgs {
                edits: vec![edit("ambig.txt", "val = 1\n", "val = 2\n")],
                ..Default::default()
            },
            CancellationToken::new(),
        )
        .await;
    assert!(
        rejected.contains("ambig.txt: expected 1 matches, actual 0; lines: []; no files changed"),
        "{rejected}"
    );
    assert_eq!(fs::read_to_string(&ambig).unwrap(), "val = 1  \nval = 1 \n");

    let accepted = tools
        .safe_patch(
            SafePatchArgs {
                edits: vec![PatchEdit {
                    path: "ambig.txt".into(),
                    old_str: "val = 1\n".into(),
                    new_str: "val = 2\n".into(),
                    expect: Some(2),
                    ..Default::default()
                }],
                ..Default::default()
            },
            CancellationToken::new(),
        )
        .await;
    assert!(accepted.starts_with("[SNAPSHOT] "), "{accepted}");
    assert_eq!(fs::read_to_string(&ambig).unwrap(), "val = 2\nval = 2\n");
}

#[tokio::test]
async fn line_bounds_disambiguate_validate_and_report_outside_range_hits() {
    let (ws, tools) = Workspace::new(None);
    let target = ws.path().join("lines.txt");
    fs::write(&target, "dup\nkeep\ndup\nkeep\ndup\n").unwrap();

    // Invalid bounds are rejected with zero disk/snapshot side effects.
    for invalid in [
        PatchEdit {
            path: "lines.txt".into(),
            old_str: "dup".into(),
            new_str: "X".into(),
            start_line: Some(0),
            ..Default::default()
        },
        PatchEdit {
            path: "lines.txt".into(),
            old_str: "dup".into(),
            new_str: "X".into(),
            end_line: Some(0),
            ..Default::default()
        },
        PatchEdit {
            path: "lines.txt".into(),
            old_str: "dup".into(),
            new_str: "X".into(),
            start_line: Some(4),
            end_line: Some(2),
            ..Default::default()
        },
        PatchEdit {
            path: "brand_new.txt".into(),
            old_str: String::new(),
            new_str: "hello\n".into(),
            create: true,
            start_line: Some(1),
            ..Default::default()
        },
    ] {
        let err = tools
            .safe_patch(
                SafePatchArgs {
                    edits: vec![invalid],
                    ..Default::default()
                },
                CancellationToken::new(),
            )
            .await;
        assert!(err.starts_with("[ERROR]"), "{err}");
    }
    assert!(!ws.path().join(".mcp-trash").exists());
    assert!(!ws.path().join("brand_new.txt").exists());

    // Disambiguate line 3 with start_line/end_line.
    let ok = tools
        .safe_patch(
            SafePatchArgs {
                edits: vec![PatchEdit {
                    path: "lines.txt".into(),
                    old_str: "dup".into(),
                    new_str: "SECOND".into(),
                    start_line: Some(3),
                    end_line: Some(3),
                    ..Default::default()
                }],
                ..Default::default()
            },
            CancellationToken::new(),
        )
        .await;
    assert!(ok.starts_with("[SNAPSHOT] "), "{ok}");
    assert_eq!(
        fs::read_to_string(&target).unwrap(),
        "dup\nkeep\nSECOND\nkeep\ndup\n"
    );

    // Never silently mutate outside bounds; report outside-range exact hit lines.
    let outside = tools
        .safe_patch(
            SafePatchArgs {
                edits: vec![PatchEdit {
                    path: "lines.txt".into(),
                    old_str: "SECOND".into(),
                    new_str: "MUTATED".into(),
                    start_line: Some(1),
                    end_line: Some(2),
                    ..Default::default()
                }],
                ..Default::default()
            },
            CancellationToken::new(),
        )
        .await;
    assert!(
        outside.contains("lines.txt: expected 1 matches, actual 0; lines: []; no files changed"),
        "{outside}"
    );
    assert!(outside.contains("outside requested lines 1-2"), "{outside}");
    assert!(outside.contains("[3]"), "{outside}");
    assert_eq!(
        fs::read_to_string(&target).unwrap(),
        "dup\nkeep\nSECOND\nkeep\ndup\n"
    );
}

#[tokio::test]
async fn zero_match_diagnostics_redact_toml_and_rs_secrets_and_bound_snippets() {
    let (ws, tools) = Workspace::new(None);
    fs::create_dir_all(ws.path().join("src")).unwrap();

    let toml_secret = "short-toml-secret";
    let toml_pw = "hunter2value";
    fs::write(
        ws.path().join("config.toml"),
        format!(
            "[service]\napi_key = \"{toml_secret}\"\npassword = {toml_pw}\nendpoint = \"https://api.example.com/v1\"\n"
        ),
    )
    .unwrap();

    let toml_err = tools
        .safe_patch(
            SafePatchArgs {
                edits: vec![edit(
                    "config.toml",
                    "endpoint = \"https://api.example.com/v2\"",
                    "endpoint = \"https://api.example.com/v3\"",
                )],
                ..Default::default()
            },
            CancellationToken::new(),
        )
        .await;
    assert!(
        toml_err.contains("config.toml: expected 1 matches, actual 0; lines: []; no files changed"),
        "{toml_err}"
    );
    assert!(toml_err.contains("Closest match near line"), "{toml_err}");
    assert!(toml_err.contains("[REDACTED]"), "{toml_err}");
    assert!(!toml_err.contains(toml_secret), "{toml_err}");
    assert!(!toml_err.contains(toml_pw), "{toml_err}");

    let gh_token = format!("ghp_{}", "a".repeat(36));
    fs::write(
        ws.path().join("src/secret.rs"),
        format!(
            "const RAW_VAL: &str = \"{gh_token}\";\nfn connect() {{\n\tlet retry_limit = 5;\n\tprintln!(\"connecting\");\n}}\n"
        ),
    )
    .unwrap();

    let rs_err = tools
        .safe_patch(
            SafePatchArgs {
                edits: vec![edit(
                    "src/secret.rs",
                    "    let retry_limit = 5;\n    println!(\"connecting\");",
                    "    let retry_limit = 10;",
                )],
                ..Default::default()
            },
            CancellationToken::new(),
        )
        .await;
    assert!(
        rs_err.contains("src/secret.rs: expected 1 matches, actual 0; lines: []; no files changed"),
        "{rs_err}"
    );
    assert!(
        rs_err.contains("file uses tabs (\\t), target used spaces"),
        "{rs_err}"
    );
    assert!(rs_err.contains("[REDACTED:GITHUB_TOKEN]"), "{rs_err}");
    assert!(!rs_err.contains(&gh_token), "{rs_err}");

    // Verify closest-line snippet bounds: <= 12 lines and <= 160 chars per line.
    let mut long_content = String::new();
    for line_no in 1..=30 {
        let padding = "x".repeat(200);
        if line_no == 15 {
            long_content.push_str(&format!(
                "pub fn unique_target_marker(ctx: Context) {{ /* {padding} */ }}\n"
            ));
        } else {
            long_content.push_str(&format!("// filler line {line_no:02} {padding}\n"));
        }
    }
    fs::write(ws.path().join("long_lines.txt"), &long_content).unwrap();
    let long_err = tools
        .safe_patch(
            SafePatchArgs {
                edits: vec![edit(
                    "long_lines.txt",
                    "pub fn unique_target_marker(ctx: Context) { /* mismatch */ }",
                    "fn updated() {}",
                )],
                ..Default::default()
            },
            CancellationToken::new(),
        )
        .await;
    assert!(
        long_err.contains("Closest match near line 15"),
        "{long_err}"
    );
    let snippet_lines: Vec<&str> = long_err
        .lines()
        .filter(|line| line.starts_with("    "))
        .collect();
    assert!(!snippet_lines.is_empty(), "{long_err}");
    assert!(snippet_lines.len() <= 12, "{long_err}");
    for line in snippet_lines {
        assert!(
            line.chars().count() <= 160,
            "snippet line exceeded 160 chars ({}): {line}",
            line.chars().count()
        );
    }
}

#[tokio::test]
async fn dry_run_previews_diff_with_zero_side_effects() {
    let config = include_str!("../allowlist.toml").replace(
        "allowed_write_globs = []",
        "allowed_write_globs = [\"src/**\", \"nested/**\"]",
    );
    let (ws, tools) = Workspace::new(Some(&config));
    fs::create_dir_all(ws.path().join("src")).unwrap();
    fs::write(ws.path().join("src/lib.rs"), "pub fn n() -> u8 { 1 }\n").unwrap();

    let preview = tools
        .safe_patch(
            SafePatchArgs {
                edits: vec![
                    edit("src/lib.rs", "{ 1 }", "{ 2 }"),
                    PatchEdit {
                        path: "nested/new_file.txt".into(),
                        old_str: String::new(),
                        new_str: "created in preview\n".into(),
                        create: true,
                        ..Default::default()
                    },
                ],
                verify: Some("git_readonly".into()),
                dry_run: true,
                best_effort: false,
            },
            CancellationToken::new(),
        )
        .await;
    assert!(preview.starts_with("[DRY RUN]\n"), "{preview}");
    assert!(preview.contains("--- a/src/lib.rs"), "{preview}");
    assert!(preview.contains("+++ b/src/lib.rs"), "{preview}");
    assert!(preview.contains("--- /dev/null"), "{preview}");
    assert!(preview.contains("+++ b/nested/new_file.txt"), "{preview}");
    assert!(preview.contains("[verify skipped in dry_run]"), "{preview}");

    // Zero disk writes, zero new directories, zero snapshots/ledger.
    assert_eq!(
        fs::read_to_string(ws.path().join("src/lib.rs")).unwrap(),
        "pub fn n() -> u8 { 1 }\n"
    );
    assert!(!ws.path().join("nested").exists());
    assert!(!ws.path().join(".mcp-trash").exists());

    // Preflight guards (WriteFence, placeholder) still enforce during dry_run.
    let fenced = tools
        .safe_patch(
            SafePatchArgs {
                edits: vec![PatchEdit {
                    path: "docs/blocked.txt".into(),
                    old_str: String::new(),
                    new_str: "nope\n".into(),
                    create: true,
                    ..Default::default()
                }],
                dry_run: true,
                ..Default::default()
            },
            CancellationToken::new(),
        )
        .await;
    assert!(
        fenced.contains("outside the allowed write scope"),
        "{fenced}"
    );
}

#[tokio::test]
async fn best_effort_commits_valid_files_enforces_fence_rolls_back_and_rejects_all_fail() {
    let config = include_str!("../allowlist.toml").replace(
        "allowed_write_globs = []",
        "allowed_write_globs = [\"src/**\"]",
    );
    let (ws, tools) = Workspace::new(Some(&config));
    fs::create_dir_all(ws.path().join("src")).unwrap();
    fs::create_dir_all(ws.path().join("docs")).unwrap();

    let secret = "best-effort-toml-secret";
    fs::write(ws.path().join("src/good.rs"), "pub fn ok() -> u8 { 1 }\n").unwrap();
    fs::write(ws.path().join("src/bad.rs"), "let a = 1;\nlet b = 2;\n").unwrap();
    fs::write(
        ws.path().join("src/config.toml"),
        format!("[auth]\napi_key = \"{secret}\"\nendpoint = \"https://api.example.com/v1\"\n"),
    )
    .unwrap();
    fs::write(ws.path().join("docs/fenced.txt"), "keep\n").unwrap();

    let result = tools
        .safe_patch(
            SafePatchArgs {
                edits: vec![
                    edit("src/good.rs", "{ 1 }", "{ 42 }"),
                    edit(
                        "src/config.toml",
                        "endpoint = \"https://api.example.com/v2\"",
                        "endpoint = \"https://api.example.com/v3\"",
                    ),
                    // Per-file atomicity: first edit matches, second fails -> skip src/bad.rs.
                    edit("src/bad.rs", "let a = 1;", "let a = 10;"),
                    edit("src/bad.rs", "let missing = 3;", "let missing = 4;"),
                    edit("docs/fenced.txt", "keep", "changed"),
                    PatchEdit {
                        path: "src/placeholder.rs".into(),
                        old_str: String::new(),
                        new_str: "const X: &str = \"[REDACTED]\";\n".into(),
                        create: true,
                        ..Default::default()
                    },
                ],
                best_effort: true,
                ..Default::default()
            },
            CancellationToken::new(),
        )
        .await;

    assert!(result.starts_with("[SNAPSHOT] "), "{result}");
    assert!(
        result.contains("[SKIPPED EDIT] src/config.toml:"),
        "{result}"
    );
    assert!(result.contains("[SKIPPED EDIT] src/bad.rs:"), "{result}");
    assert!(
        result.contains("[SKIPPED EDIT] docs/fenced.txt:"),
        "{result}"
    );
    assert!(
        result.contains("[SKIPPED EDIT] src/placeholder.rs:"),
        "{result}"
    );
    assert!(result.contains("Closest match near line 3"), "{result}");
    assert!(result.contains("[REDACTED]"), "{result}");
    assert!(!result.contains(secret), "{result}");

    assert_eq!(
        fs::read_to_string(ws.path().join("src/good.rs")).unwrap(),
        "pub fn ok() -> u8 { 42 }\n"
    );
    assert_eq!(
        fs::read_to_string(ws.path().join("src/bad.rs")).unwrap(),
        "let a = 1;\nlet b = 2;\n"
    );
    assert_eq!(
        fs::read_to_string(ws.path().join("docs/fenced.txt")).unwrap(),
        "keep\n"
    );
    assert!(!ws.path().join("src/placeholder.rs").exists());

    let ledger = WorkspaceLedger::load(ws.path()).unwrap();
    assert_eq!(ledger.data().recent_edits.len(), 1);

    let restored = tools.rollback_last(RollbackLastArgs::default()).await;
    assert!(restored.starts_with("[RESTORED] "), "{restored}");
    assert_eq!(
        fs::read_to_string(ws.path().join("src/good.rs")).unwrap(),
        "pub fn ok() -> u8 { 1 }\n"
    );

    // All-fail best_effort batch returns error with zero snapshot/ledger writes.
    let (fresh_ws, fresh_tools) = Workspace::new(Some(&config));
    fs::create_dir_all(fresh_ws.path().join("src")).unwrap();
    fs::create_dir_all(fresh_ws.path().join("docs")).unwrap();
    fs::write(fresh_ws.path().join("src/only.rs"), "fn only() {}\n").unwrap();
    fs::write(fresh_ws.path().join("docs/fenced.txt"), "keep\n").unwrap();

    let all_fail = fresh_tools
        .safe_patch(
            SafePatchArgs {
                edits: vec![
                    edit("src/only.rs", "fn missing() {}", "fn replaced() {}"),
                    edit("docs/fenced.txt", "keep", "changed"),
                ],
                best_effort: true,
                ..Default::default()
            },
            CancellationToken::new(),
        )
        .await;
    assert!(all_fail.starts_with("[ERROR]"), "{all_fail}");
    assert!(
        all_fail.contains("all edits failed; no files changed"),
        "{all_fail}"
    );
    assert!(
        all_fail.contains("[SKIPPED EDIT] src/only.rs:"),
        "{all_fail}"
    );
    assert!(
        all_fail.contains("[SKIPPED EDIT] docs/fenced.txt:"),
        "{all_fail}"
    );
    assert_eq!(
        fs::read_to_string(fresh_ws.path().join("src/only.rs")).unwrap(),
        "fn only() {}\n"
    );
    assert_eq!(
        fs::read_to_string(fresh_ws.path().join("docs/fenced.txt")).unwrap(),
        "keep\n"
    );
    assert!(!fresh_ws.path().join(".mcp-trash").exists());
}
