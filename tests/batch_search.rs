use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use gemlatch::sandbox::ReadRootSpec;
use gemlatch::tools::{
    AgentTools, BatchOutputMode, BatchSearchArgs, BatchSearchKind, BatchSearchQuery,
};
use tempfile::{TempDir, tempdir};
use tokio_util::sync::CancellationToken;

struct Workspace {
    _temp: TempDir,
    root: PathBuf,
    allowlist: PathBuf,
}

impl Workspace {
    fn new() -> Self {
        let temp = tempdir().unwrap();
        let root = temp.path().join("root");
        fs::create_dir(&root).unwrap();
        let allowlist = temp.path().join("allowlist.toml");
        fs::write(&allowlist, include_str!("../allowlist.toml")).unwrap();
        Self {
            _temp: temp,
            root,
            allowlist,
        }
    }

    fn tools(&self) -> AgentTools {
        AgentTools::new(&self.root, &self.allowlist).unwrap()
    }

    fn path(&self) -> &Path {
        &self.root
    }

    fn write(&self, rel: &str, content: &str) {
        let full = self.root.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(full, content).unwrap();
    }
}

fn q(kind: BatchSearchKind, pattern: &str) -> BatchSearchQuery {
    BatchSearchQuery {
        kind,
        pattern: pattern.to_owned(),
        ..Default::default()
    }
}

fn git_cmd(dir: &Path, args: &[&str]) {
    let mut cmd = Command::new("git");
    cmd.current_dir(dir).args(args);
    for key in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_COMMON_DIR",
        "GIT_CONFIG_PARAMETERS",
        "GIT_CONFIG_COUNT",
    ] {
        cmd.env_remove(key);
    }
    let output = cmd.output().expect("git command should run");
    assert!(
        output.status.success(),
        "git {:?} failed: stdout={} stderr={}",
        args,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn init_git_repo(dir: &Path) {
    git_cmd(dir, &["init"]);
    git_cmd(dir, &["config", "user.email", "test@example.com"]);
    git_cmd(dir, &["config", "user.name", "Test User"]);
    git_cmd(dir, &["config", "commit.gpgsign", "false"]);
    git_cmd(dir, &["config", "core.autocrlf", "false"]);
}

#[tokio::test]
async fn rejects_empty_overlimit_zero_budget_and_cancelled_calls() {
    let ws = Workspace::new();
    let tools = ws.tools();

    let empty = tools
        .batch_search(
            BatchSearchArgs {
                queries: vec![],
                ..Default::default()
            },
            CancellationToken::new(),
        )
        .await;
    assert!(empty.starts_with("[ERROR]"), "{empty}");

    let too_many = tools
        .batch_search(
            BatchSearchArgs {
                queries: (0..17)
                    .map(|idx| q(BatchSearchKind::Text, &format!("p{idx}")))
                    .collect(),
                ..Default::default()
            },
            CancellationToken::new(),
        )
        .await;
    assert!(too_many.starts_with("[ERROR]"), "{too_many}");
    assert!(too_many.contains("16"), "{too_many}");

    let zero_bytes = tools
        .batch_search(
            BatchSearchArgs {
                queries: vec![q(BatchSearchKind::Text, "hello")],
                max_bytes: Some(0),
                spill: false,
            },
            CancellationToken::new(),
        )
        .await;
    assert!(zero_bytes.starts_with("[ERROR]"), "{zero_bytes}");

    let cancel = CancellationToken::new();
    cancel.cancel();
    let cancelled = tools
        .batch_search(
            BatchSearchArgs {
                queries: vec![q(BatchSearchKind::Text, "hello")],
                ..Default::default()
            },
            cancel,
        )
        .await;
    assert!(cancelled.starts_with("[ERROR]"), "{cancelled}");
    assert!(cancelled.contains("cancelled"), "{cancelled}");
}

#[tokio::test]
async fn text_and_regex_modes_support_case_context_multiline_crlf_and_output_modes() {
    let ws = Workspace::new();
    ws.write(
        "src/sample.rs",
        "line one\r\nfn alpha_beta() {\r\n    let x = foo[0].bar(a+b);\r\n    return x;\r\n}\r\nAlpha_Beta();\r\n",
    );
    ws.write("src/other.txt", "alpha_beta appears here\nsecond line\n");
    let tools = ws.tools();

    let output = tools
        .batch_search(
            BatchSearchArgs {
                queries: vec![
                    BatchSearchQuery {
                        kind: BatchSearchKind::Text,
                        pattern: "foo[0].bar(a+b)".into(),
                        context_lines: Some(1),
                        ..Default::default()
                    },
                    BatchSearchQuery {
                        kind: BatchSearchKind::Text,
                        pattern: "Alpha_Beta".into(),
                        case_sensitive: true,
                        ..Default::default()
                    },
                    BatchSearchQuery {
                        kind: BatchSearchKind::Regex,
                        pattern: r"fn alpha_beta\(\) \{\n\s+let x =".into(),
                        multiline: true,
                        glob: Some("*.rs".into()),
                        ..Default::default()
                    },
                    BatchSearchQuery {
                        kind: BatchSearchKind::Text,
                        pattern: "alpha_beta".into(),
                        output_mode: Some(BatchOutputMode::FilesWithMatches),
                        ..Default::default()
                    },
                    BatchSearchQuery {
                        kind: BatchSearchKind::Text,
                        pattern: "alpha_beta".into(),
                        output_mode: Some(BatchOutputMode::Count),
                        ..Default::default()
                    },
                ],
                ..Default::default()
            },
            CancellationToken::new(),
        )
        .await;

    assert!(!output.starts_with("[ERROR]"), "{output}");
    assert!(output.contains("## Query 1 [text]"), "{output}");
    assert!(output.contains("2- fn alpha_beta() {"), "{output}");
    assert!(
        output.contains("3:     let x = foo[0].bar(a+b);"),
        "{output}"
    );
    assert!(output.contains("4-     return x;"), "{output}");

    // Query 2: case_sensitive=true matches only line 6 ("Alpha_Beta();"), not line 2.
    let q2_start = output.find("## Query 2 [text]").unwrap();
    let q3_start = output.find("## Query 3 [regex]").unwrap();
    let q2 = &output[q2_start..q3_start];
    assert!(q2.contains("6: Alpha_Beta();"), "{q2}");
    assert!(!q2.contains("fn alpha_beta"), "{q2}");

    // Query 3: multiline regex matches across CRLF normalized lines.
    let q4_start = output.find("## Query 4 [text]").unwrap();
    let q3 = &output[q3_start..q4_start];
    assert!(q3.contains("src/sample.rs"), "{q3}");
    assert!(q3.contains("2: fn alpha_beta() {"), "{q3}");

    // Query 4: files_with_matches lists both files without line snippets.
    let q5_start = output.find("## Query 5 [text]").unwrap();
    let q4 = &output[q4_start..q5_start];
    assert!(q4.contains("src/other.txt"), "{q4}");
    assert!(q4.contains("src/sample.rs"), "{q4}");
    assert!(!q4.contains("let x ="), "{q4}");

    // Query 5: count reports per-file line match counts.
    let q5 = &output[q5_start..];
    assert!(q5.contains("src/sample.rs: 2"), "{q5}");
    assert!(q5.contains("src/other.txt: 1"), "{q5}");
}

#[tokio::test]
async fn glob_fuzzy_symbol_and_related_modes_work_in_parallel() {
    let ws = Workspace::new();
    ws.write(
        "src/auth.rs",
        "pub struct AuthService;\n\npub fn verify_session(user: &str) -> bool {\n    !user.is_empty()\n}\n",
    );
    ws.write(
        "src/handler.rs",
        "use crate::auth::verify_session;\n\npub fn handle_login(name: &str) -> bool {\n    verify_session(name)\n}\n",
    );
    ws.write(
        "tests/auth_test.rs",
        "use demo::auth::verify_session;\n\nfn checks_auth() {\n    assert!(verify_session(\"alice\"));\n}\n",
    );
    ws.write(
        "web/widget.ts",
        "export class WidgetPanel {\n  renderPanel(): string {\n    return 'ok';\n  }\n}\n",
    );
    ws.write(
        "scripts/helper.py",
        "def compute_metrics(items):\n    return len(items)\n",
    );
    let tools = ws.tools();

    let output = tools
        .batch_search(
            BatchSearchArgs {
                queries: vec![
                    q(BatchSearchKind::Glob, "**/*.rs"),
                    q(BatchSearchKind::Fuzzy, "verSess"),
                    q(BatchSearchKind::Symbol, "verify_session"),
                    q(BatchSearchKind::Symbol, "compute_metrics"),
                    q(BatchSearchKind::Related, "src/auth.rs"),
                    q(BatchSearchKind::Related, "verify_session"),
                ],
                ..Default::default()
            },
            CancellationToken::new(),
        )
        .await;

    assert!(!output.starts_with("[ERROR]"), "{output}");

    let q1 = output.split("## Query 2").next().expect("query 1 section");
    assert!(q1.contains("src/auth.rs"), "{q1}");
    assert!(q1.contains("src/handler.rs"), "{q1}");
    assert!(q1.contains("tests/auth_test.rs"), "{q1}");
    assert!(!q1.contains("widget.ts"), "{q1}");

    let q2_start = output.find("## Query 2 [fuzzy]").unwrap();
    let q3_start = output.find("## Query 3 [symbol]").unwrap();
    let q2 = &output[q2_start..q3_start];
    assert!(q2.contains("verify_session"), "{q2}");
    assert!(q2.contains("src/auth.rs"), "{q2}");

    let q4_start = output.find("## Query 4 [symbol]").unwrap();
    let q3 = &output[q3_start..q4_start];
    let defs_pos = q3.find("[definitions]").expect("definitions header");
    let refs_pos = q3.find("[references]").expect("references header");
    assert!(
        defs_pos < refs_pos,
        "definitions must precede references: {q3}"
    );
    assert!(q3.contains("src/auth.rs:L3-L5"), "{q3}");
    assert!(q3.contains("src/handler.rs:4:"), "{q3}");

    let q5_start = output.find("## Query 5 [related]").unwrap();
    let q4 = &output[q4_start..q5_start];
    assert!(q4.contains("scripts/helper.py"), "{q4}");
    assert!(q4.contains("compute_metrics"), "{q4}");

    let q6_start = output.find("## Query 6 [related]").unwrap();
    let q5 = &output[q5_start..q6_start];
    assert!(q5.contains("[paired_tests]"), "{q5}");
    assert!(q5.contains("tests/auth_test.rs"), "{q5}");
    assert!(q5.contains("[importers]"), "{q5}");
    assert!(q5.contains("src/handler.rs:1:"), "{q5}");

    let q6 = &output[q6_start..];
    assert!(q6.contains("[definitions]"), "{q6}");
    assert!(q6.contains("src/auth.rs"), "{q6}");
    assert!(q6.contains("tests/auth_test.rs"), "{q6}");
}

#[tokio::test]
async fn auto_skips_lockfiles_minified_and_maps_unless_opted_in_or_targeted() {
    let ws = Workspace::new();
    ws.write("src/app.rs", "const MARKER: &str = \"noise_probe\";\n");
    ws.write("Cargo.lock", "name = \"noise_probe\"\n");
    ws.write("package-lock.json", "{\"name\": \"noise_probe\"}\n");
    ws.write("pnpm-lock.yaml", "importers: noise_probe\n");
    ws.write("yarn.lock", "noise_probe@1.0.0:\n");
    ws.write("poetry.lock", "name = \"noise_probe\"\n");
    ws.write("web/app.min.js", "var x=\"noise_probe\";\n");
    ws.write("web/app.js.map", "{\"sources\":[\"noise_probe\"]}\n");
    ws.write(".gitignore", "ignored_dir/\n");
    ws.write("ignored_dir/note.txt", "noise_probe_ignored\n");
    let tools = ws.tools();

    // Default skips all lockfiles, *.min.*, *.map, and gitignored files.
    let default_out = tools
        .batch_search(
            BatchSearchArgs {
                queries: vec![BatchSearchQuery {
                    kind: BatchSearchKind::Text,
                    pattern: "noise_probe".into(),
                    output_mode: Some(BatchOutputMode::FilesWithMatches),
                    ..Default::default()
                }],
                ..Default::default()
            },
            CancellationToken::new(),
        )
        .await;
    assert!(default_out.contains("src/app.rs"), "{default_out}");
    for skipped in [
        "Cargo.lock",
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "poetry.lock",
        "app.min.js",
        "app.js.map",
        "ignored_dir/note.txt",
    ] {
        assert!(
            !default_out.contains(skipped),
            "should skip {skipped}: {default_out}"
        );
    }

    // Opt-in via include_lockfiles, explicit path, explicit glob, and include_ignored.
    let targeted_out = tools
        .batch_search(
            BatchSearchArgs {
                queries: vec![
                    BatchSearchQuery {
                        kind: BatchSearchKind::Text,
                        pattern: "noise_probe".into(),
                        output_mode: Some(BatchOutputMode::FilesWithMatches),
                        include_lockfiles: true,
                        ..Default::default()
                    },
                    BatchSearchQuery {
                        kind: BatchSearchKind::Text,
                        pattern: "noise_probe".into(),
                        path: Some("Cargo.lock".into()),
                        ..Default::default()
                    },
                    BatchSearchQuery {
                        kind: BatchSearchKind::Text,
                        pattern: "noise_probe".into(),
                        glob: Some("*.map".into()),
                        ..Default::default()
                    },
                    BatchSearchQuery {
                        kind: BatchSearchKind::Text,
                        pattern: "noise_probe_ignored".into(),
                        include_ignored: true,
                        ..Default::default()
                    },
                ],
                ..Default::default()
            },
            CancellationToken::new(),
        )
        .await;

    assert!(!targeted_out.starts_with("[ERROR]"), "{targeted_out}");
    let q2_pos = targeted_out.find("## Query 2").unwrap();
    let q3_pos = targeted_out.find("## Query 3").unwrap();
    let q4_pos = targeted_out.find("## Query 4").unwrap();
    let q1 = &targeted_out[..q2_pos];
    assert!(q1.contains("Cargo.lock"), "{q1}");
    assert!(q1.contains("package-lock.json"), "{q1}");
    assert!(q1.contains("web/app.min.js"), "{q1}");
    assert!(q1.contains("web/app.js.map"), "{q1}");
    assert!(targeted_out[q2_pos..q3_pos].contains("Cargo.lock"));
    assert!(targeted_out[q3_pos..q4_pos].contains("web/app.js.map"));
    assert!(targeted_out[q4_pos..].contains("ignored_dir/note.txt"));
}

#[tokio::test]
async fn git_mode_supports_readonly_queries_and_rejects_unsafe_commands() {
    let ws = Workspace::new();
    init_git_repo(ws.path());
    ws.write(
        "src/main.rs",
        "fn main() {\n    println!(\"hello_git\");\n}\n",
    );
    git_cmd(ws.path(), &["add", "src/main.rs"]);
    git_cmd(ws.path(), &["commit", "-m", "initial commit"]);
    ws.write(
        "src/main.rs",
        "fn main() {\n    println!(\"updated_git\");\n}\n",
    );
    let tools = ws.tools();

    let ok_out = tools
        .batch_search(
            BatchSearchArgs {
                queries: vec![
                    q(BatchSearchKind::Git, "status --short"),
                    q(BatchSearchKind::Git, "log -n 3 --oneline"),
                    q(BatchSearchKind::Git, "diff --stat"),
                    q(BatchSearchKind::Git, "rev-parse HEAD"),
                    q(BatchSearchKind::Git, "branch --list"),
                    q(BatchSearchKind::Git, "grep updated_git"),
                ],
                ..Default::default()
            },
            CancellationToken::new(),
        )
        .await;

    assert!(!ok_out.starts_with("[ERROR]"), "{ok_out}");
    assert!(ok_out.contains("src/main.rs"), "{ok_out}");
    assert!(ok_out.contains("initial commit"), "{ok_out}");
    assert!(ok_out.contains("updated_git"), "{ok_out}");

    for forbidden in [
        "commit -m bad",
        "push origin main",
        "branch evil-branch",
        "log -c core.pager=evil",
        "diff --git-dir=/tmp/x",
        "diff --work-tree=/tmp/x",
        "diff --ext-diff",
        "diff --textconv",
        "diff --output=/tmp/leaked.txt",
        "log --exec=whoami",
        "status --verbose",
        "log; echo pwned",
        "diff -- ../escape.txt",
        "show HEAD:.env",
    ] {
        let res = tools
            .batch_search(
                BatchSearchArgs {
                    queries: vec![q(BatchSearchKind::Git, forbidden)],
                    ..Default::default()
                },
                CancellationToken::new(),
            )
            .await;
        assert!(
            res.starts_with("[ERROR]"),
            "forbidden git query '{forbidden}' should fail, got: {res}"
        );
    }
}

#[tokio::test]
async fn security_sandbox_extra_read_roots_and_redact_before_match_output_spill() {
    let ws = Workspace::new();
    let extra = tempdir().unwrap();
    fs::write(extra.path().join("guide.md"), "extra_root_marker\n").unwrap();
    fs::write(
        extra.path().join(".env"),
        "EXTRA_ENV_SECRET=do_not_expose\n",
    )
    .unwrap();

    // Assemble fake secrets dynamically so no raw secret literal exists in test source.
    let fake_stripe = format!("{}_{}_{}", "sk", "live", "AbCdEfGhIjKlMnOpQrStUvWx");
    let fake_aws = format!("{}{}", "AKIA", "1234567890ABCDEF");

    init_git_repo(ws.path());
    ws.write(
        "src/config.rs",
        &format!(
            "pub const PAYMENT_LABEL: &str = \"{fake_stripe}\";\npub const CLOUD_LABEL: &str = \"{fake_aws}\";\n"
        ),
    );
    ws.write(".env", "DB_PASS=super_sensitive_env_token\n");
    git_cmd(ws.path(), &["add", "src/config.rs"]);
    git_cmd(ws.path(), &["commit", "-m", "add config"]);

    let tools = AgentTools::new_with_read_options(
        ws.path(),
        &ws.allowlist,
        false,
        Vec::new(),
        vec![ReadRootSpec {
            alias: Some("docs".into()),
            path: extra.path().to_path_buf(),
        }],
        false,
    )
    .unwrap();

    // 1. Sandbox escape is rejected.
    let escape = tools
        .batch_search(
            BatchSearchArgs {
                queries: vec![BatchSearchQuery {
                    kind: BatchSearchKind::Text,
                    pattern: "anything".into(),
                    path: Some("../outside".into()),
                    ..Default::default()
                }],
                ..Default::default()
            },
            CancellationToken::new(),
        )
        .await;
    assert!(escape.starts_with("[ERROR]"), "{escape}");

    // 2. Extra read root works via @docs while its .env remains hidden.
    let extra_out = tools
        .batch_search(
            BatchSearchArgs {
                queries: vec![
                    BatchSearchQuery {
                        kind: BatchSearchKind::Text,
                        pattern: "extra_root_marker".into(),
                        path: Some("@docs".into()),
                        ..Default::default()
                    },
                    BatchSearchQuery {
                        kind: BatchSearchKind::Text,
                        pattern: "EXTRA_ENV_SECRET".into(),
                        path: Some("@docs".into()),
                        include_ignored: true,
                        ..Default::default()
                    },
                ],
                ..Default::default()
            },
            CancellationToken::new(),
        )
        .await;
    assert!(extra_out.contains("@docs/guide.md"), "{extra_out}");
    assert!(!extra_out.contains("do_not_expose"), "{extra_out}");
    assert!(extra_out.contains("(no matches)"), "{extra_out}");

    // 3. Redact-before-match: searching directly for secret literals matches NOTHING
    // in text, regex, or git grep!
    let secret_probe = tools
        .batch_search(
            BatchSearchArgs {
                queries: vec![
                    q(BatchSearchKind::Text, &fake_stripe),
                    q(BatchSearchKind::Regex, &fake_aws),
                    q(BatchSearchKind::Git, &format!("grep {fake_stripe}")),
                    BatchSearchQuery {
                        kind: BatchSearchKind::Text,
                        pattern: "DB_PASS".into(),
                        include_ignored: true,
                        ..Default::default()
                    },
                ],
                ..Default::default()
            },
            CancellationToken::new(),
        )
        .await;
    assert!(!secret_probe.contains(&fake_stripe), "{secret_probe}");
    assert!(!secret_probe.contains(&fake_aws), "{secret_probe}");
    assert!(
        !secret_probe.contains("super_sensitive_env_token"),
        "{secret_probe}"
    );
    assert!(!secret_probe.contains(".env"), "{secret_probe}");
    assert!(!secret_probe.contains("src/config.rs"), "{secret_probe}");

    // 4. Redact-before-output AND redact-before-spill:
    // Create a large file alongside src/config.rs so spill triggers cleanly.
    let bulk: String = (0..120)
        .map(|i| format!("bulk_spill_marker line {i:03} {}\n", "z".repeat(40)))
        .collect();
    ws.write("src/bulk.txt", &bulk);

    // 4a. Sandbox mode must NOT emit an unreachable external spill file path.
    let sandbox_spill_out = tools
        .batch_search(
            BatchSearchArgs {
                queries: vec![
                    q(BatchSearchKind::Text, "PAYMENT_LABEL"),
                    BatchSearchQuery {
                        kind: BatchSearchKind::Text,
                        pattern: "bulk_spill_marker".into(),
                        max_results: Some(120),
                        ..Default::default()
                    },
                ],
                max_bytes: Some(900),
                spill: true,
            },
            CancellationToken::new(),
        )
        .await;

    assert!(
        !sandbox_spill_out.starts_with("[ERROR]"),
        "{sandbox_spill_out}"
    );
    assert!(
        sandbox_spill_out.len() <= 900,
        "len={} out={sandbox_spill_out}",
        sandbox_spill_out.len()
    );
    assert!(
        sandbox_spill_out.contains("PAYMENT_LABEL"),
        "{sandbox_spill_out}"
    );
    assert!(
        sandbox_spill_out.contains("[REDACTED:STRIPE_KEY]"),
        "{sandbox_spill_out}"
    );
    assert!(
        !sandbox_spill_out.contains(&fake_stripe),
        "{sandbox_spill_out}"
    );
    assert!(
        !sandbox_spill_out.contains("Full redacted output saved: "),
        "sandbox mode must not emit unreachable spill path: {sandbox_spill_out}"
    );
    assert!(
        sandbox_spill_out.contains("spill files require unrestricted_fs"),
        "{sandbox_spill_out}"
    );

    // 4b. Unrestricted mode writes the spill file on disk and redacts secrets BEFORE spill.
    let unrestricted_tools =
        AgentTools::new_with_options(ws.path(), &ws.allowlist, true, Vec::new()).unwrap();
    let spill_out = unrestricted_tools
        .batch_search(
            BatchSearchArgs {
                queries: vec![
                    q(BatchSearchKind::Text, "PAYMENT_LABEL"),
                    BatchSearchQuery {
                        kind: BatchSearchKind::Text,
                        pattern: "bulk_spill_marker".into(),
                        max_results: Some(120),
                        ..Default::default()
                    },
                ],
                max_bytes: Some(900),
                spill: true,
            },
            CancellationToken::new(),
        )
        .await;

    assert!(!spill_out.starts_with("[ERROR]"), "{spill_out}");
    assert!(
        spill_out.len() <= 900,
        "len={} out={spill_out}",
        spill_out.len()
    );
    // Water-fill keeps small query 1 intact and redacted!
    assert!(spill_out.contains("PAYMENT_LABEL"), "{spill_out}");
    assert!(spill_out.contains("[REDACTED:STRIPE_KEY]"), "{spill_out}");
    assert!(!spill_out.contains(&fake_stripe), "{spill_out}");

    // Verify spill file exists on disk and is ALREADY REDACTED.
    let marker = "Full redacted output saved: ";
    let Some(pos) = spill_out.find(marker) else {
        panic!("missing spill footer: {spill_out}");
    };
    let start = pos + marker.len();
    let end = spill_out[start..]
        .rfind(" (")
        .map(|off| start + off)
        .expect("spill size paren");
    let spill_path = PathBuf::from(&spill_out[start..end]);
    assert!(
        spill_path.is_file(),
        "spill file missing: {}",
        spill_path.display()
    );
    let spilled = fs::read_to_string(&spill_path).unwrap();
    assert!(spilled.contains("[REDACTED:STRIPE_KEY]"), "{spilled}");
    assert!(spilled.contains("bulk_spill_marker line 100"), "{spilled}");
    assert!(
        !spilled.contains(&fake_stripe),
        "raw secret leaked to spill file!"
    );
    assert!(
        !spilled.contains(&fake_aws),
        "raw aws secret leaked to spill file!"
    );

    // Best-effort cleanup of our test spill file.
    let _ = fs::remove_file(&spill_path);
}

#[tokio::test]
async fn partial_query_error_preserves_successful_sibling_queries() {
    let ws = Workspace::new();
    ws.write("src/ok.rs", "pub fn healthy() {}\n");
    let tools = ws.tools();

    let output = tools
        .batch_search(
            BatchSearchArgs {
                queries: vec![
                    q(BatchSearchKind::Text, "healthy"),
                    q(BatchSearchKind::Regex, "[unclosed"),
                ],
                ..Default::default()
            },
            CancellationToken::new(),
        )
        .await;

    assert!(!output.starts_with("[ERROR]"), "{output}");
    assert!(output.contains("src/ok.rs"), "{output}");
    assert!(output.contains("## Query 2 [regex]"), "{output}");
    assert!(output.contains("[ERROR]"), "{output}");
}
