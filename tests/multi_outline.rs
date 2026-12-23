use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use gemlatch::tools::{AgentTools, CodeOutlineArgs, GitDiffArgs, OutlineMode};
use tempfile::{TempDir, tempdir};
use tokio_util::sync::CancellationToken;

struct Workspace {
    _temp: TempDir,
    root: PathBuf,
}

impl Workspace {
    fn new() -> (Self, AgentTools) {
        let temp = tempdir().unwrap();
        let root = temp.path().join("root");
        fs::create_dir(&root).unwrap();
        let allowlist = temp.path().join("allowlist.toml");
        fs::write(&allowlist, include_str!("../allowlist.toml")).unwrap();
        let tools = AgentTools::new(&root, &allowlist).unwrap();
        (Self { _temp: temp, root }, tools)
    }

    fn path(&self) -> &Path {
        &self.root
    }

    fn git(&self, args: &[&str]) {
        let status = Command::new("git")
            .current_dir(&self.root)
            .args(args)
            .status()
            .expect("git command should run");
        assert!(status.success(), "git {args:?} failed");
    }
}

#[test]
fn python_outline_handles_decorators_pep695_and_ignores_triple_quoted_fake_defs() {
    let (ws, tools) = Workspace::new();
    fs::write(
        ws.path().join("service.py"),
        concat!(
            "\"\"\"\n",
            "def fake_in_docstring():\n",
            "    pass\n",
            "class FakeClass:\n",
            "    pass\n",
            "\"\"\"\n",
            "type UserId = int\n",
            "type Pair[T] = tuple[T, T]\n",
            "\n",
            "@dataclass\n",
            "class User:\n",
            "    name: str\n",
            "\n",
            "    async def greet(self) -> str:\n",
            "        return f\"hello {self.name}\"\n",
            "\n",
            "@app.get(\"/users\")\n",
            "def list_users():\n",
            "    return []\n",
        ),
    )
    .unwrap();

    let out = tools.code_outline(CodeOutlineArgs {
        subpath: Some("service.py".into()),
        ..Default::default()
    });
    for expected in [
        "service.py:",
        "L7 [type] UserId",
        "L8 [type] Pair",
        "L10-L15 [class] User (@dataclass)",
        "L14-L15 [method] greet",
        "L17-L19 [function] list_users (route GET /users)",
    ] {
        assert!(out.contains(expected), "missing {expected}: {out}");
    }
    assert!(!out.contains("fake_in_docstring"), "{out}");
    assert!(!out.contains("FakeClass"), "{out}");
}

#[test]
fn js_jsx_and_go_outlines_cover_classes_arrows_components_receivers_and_type_groups() {
    let (ws, tools) = Workspace::new();
    fs::write(
        ws.path().join("widget.jsx"),
        concat!(
            "export const Card = React.memo((props) => {\n",
            "  return <div>{props.title}</div>;\n",
            "});\n",
            "export class Store {\n",
            "  load(id) {\n",
            "    return id;\n",
            "  }\n",
            "}\n",
            "export const compute = (x) => x * 2;\n",
            "describe(\"widget\", () => {\n",
            "  it(\"renders\", () => {});\n",
            "});\n",
        ),
    )
    .unwrap();
    fs::write(
        ws.path().join("server.go"),
        concat!(
            "package main\n",
            "\n",
            "type (\n",
            "    Config struct {\n",
            "        Port int\n",
            "    }\n",
            "    Handler interface {\n",
            "        Serve()\n",
            "    }\n",
            "    Alias = string\n",
            ")\n",
            "\n",
            "func (c *Config) Addr() string {\n",
            "    return \":8080\"\n",
            "}\n",
            "\n",
            "func main() {\n",
            "}\n",
        ),
    )
    .unwrap();

    let out = tools.code_outline(CodeOutlineArgs::default());
    for expected in [
        "widget.jsx:",
        "L1-L3 [component] Card",
        "L4-L8 [class] Store",
        "L5-L7 [method] load",
        "L9 [function] compute",
        "L10-L12 [suite] widget",
        "L11 [test] renders",
        "server.go:",
        "L4-L6 [struct] Config",
        "L7-L9 [interface] Handler",
        "L10 [type] Alias",
        "L13-L15 [method] Config.Addr",
        "L17-L18 [function] main",
    ] {
        assert!(out.contains(expected), "missing {expected}: {out}");
    }
}

#[test]
fn markup_sfc_and_css_outlines_delegate_embedded_blocks_and_preserve_css_urls() {
    let (ws, tools) = Workspace::new();
    fs::write(
        ws.path().join("App.vue"),
        concat!(
            "<template>\n",
            "  <main id=\"app-root\">\n",
            "    <p>{{ count < 10 }}</p>\n",
            "  </main>\n",
            "</template>\n",
            "<script setup lang=\"ts\">\n",
            "function increment() {\n",
            "  return 1;\n",
            "}\n",
            "</script>\n",
            "<style scoped>\n",
            ":root {\n",
            "  --bg: url(//cdn.example.com/bg.png);\n",
            "}\n",
            "@media (max-width: 600px) {\n",
            "  main { display: block; }\n",
            "}\n",
            "</style>\n",
        ),
    )
    .unwrap();
    fs::write(
        ws.path().join("Panel.svelte"),
        concat!(
            "<script>\n",
            "export function toggle() {\n",
            "  return true;\n",
            "}\n",
            "</script>\n",
            "<section id=\"panel\">{@html '</div>'}</section>\n",
        ),
    )
    .unwrap();
    fs::write(
        ws.path().join("theme.css"),
        concat!(
            "/* === Palette === */\n",
            ":root {\n",
            "  background: url(//cdn.example.com/hero.png);\n",
            "}\n",
            "@keyframes spin {\n",
            "  from { transform: rotate(0deg); }\n",
            "  to { transform: rotate(360deg); }\n",
            "}\n",
        ),
    )
    .unwrap();
    fs::write(
        ws.path().join("index.html"),
        concat!(
            "<!doctype html>\n",
            "<html>\n",
            "<body>\n",
            "  <header id=\"top\"></header>\n",
            "  <main id=\"content\"></main>\n",
            "</body>\n",
            "</html>\n",
        ),
    )
    .unwrap();

    let out = tools.code_outline(CodeOutlineArgs::default());
    for expected in [
        "App.vue:",
        "[template] <template>",
        "[block] <main #app-root>",
        "[script] <script setup lang=\"ts\">",
        "[function] increment",
        "[style] <style scoped>",
        "[tokens] :root",
        "[@media] (max-width: 600px)",
        "Panel.svelte:",
        "[function] toggle",
        "[block] <section #panel>",
        "theme.css:",
        "L1 [section] Palette",
        "L2-L4 [tokens] :root",
        "L5-L8 [@keyframes] spin",
        "index.html:",
        "[block] <header #top>",
        "[block] <main #content>",
    ] {
        assert!(out.contains(expected), "missing {expected}: {out}");
    }
}

#[test]
fn data_and_sql_outlines_skip_markdown_fences_yaml_block_scalars_and_sql_dollar_quotes() {
    let (ws, tools) = Workspace::new();
    fs::write(
        ws.path().join("README.md"),
        concat!(
            "# Overview\n",
            "```bash\n",
            "# Fake heading in fence\n",
            "```\n",
            "## Details\n",
            "Body text.\n",
        ),
    )
    .unwrap();
    fs::write(
        ws.path().join("config.yaml"),
        concat!(
            "services:\n",
            "  api:\n",
            "    script: |\n",
            "      fake_key: 123\n",
            "  worker:\n",
            "    replicas: 2\n",
            "meta:\n",
            "  version: 1\n",
        ),
    )
    .unwrap();
    fs::write(
        ws.path().join("package.json"),
        concat!(
            "{\n",
            "  \"name\": \"demo\",\n",
            "  \"scripts\": {\n",
            "    \"nested\": \"echo hi\"\n",
            "  }\n",
            "}\n",
        ),
    )
    .unwrap();
    fs::write(
        ws.path().join("schema.sql"),
        concat!(
            "CREATE TABLE users (\n",
            "  id INT PRIMARY KEY\n",
            ");\n",
            "CREATE OR REPLACE FUNCTION audit_user() RETURNS TRIGGER AS $$\n",
            "BEGIN\n",
            "  CREATE TABLE fake_inside_dollar (x INT);\n",
            "  RETURN NEW;\n",
            "END;\n",
            "$$ LANGUAGE plpgsql;\n",
            "ALTER TABLE users ADD COLUMN email TEXT;\n",
        ),
    )
    .unwrap();

    let out = tools.code_outline(CodeOutlineArgs::default());
    for expected in [
        "README.md:",
        "L1-L6 [h1] Overview",
        "L5-L6 [h2] Details",
        "config.yaml:",
        "L1-L6 [key] services",
        "L2-L4 [section] services.api",
        "L5-L6 [section] services.worker",
        "L7-L8 [key] meta",
        "package.json:",
        "L2 [key] name",
        "L3-L5 [key] scripts",
        "schema.sql:",
        "L1-L3 [table] users",
        "L4-L9 [function] audit_user",
        "L10 [alter] users",
    ] {
        assert!(out.contains(expected), "missing {expected}: {out}");
    }
    assert!(!out.contains("Fake heading in fence"), "{out}");
    assert!(!out.contains("fake_key"), "{out}");
    assert!(!out.contains("nested"), "{out}");
    assert!(!out.contains("fake_inside_dollar"), "{out}");
}

#[test]
fn skeleton_mode_strips_bodies_caps_imports_redacts_secrets_and_falls_back_on_non_code() {
    let (ws, tools) = Workspace::new();
    let fake_key = format!("{}{}", "sk_", "live_0123456789abcdef0123456789");
    let mut py_src = String::new();
    for idx in 1..=8 {
        py_src.push_str(&format!("import mod_{idx}\n"));
    }
    py_src.push_str("\n# Service doc line\nclass ApiClient:\n");
    py_src.push_str(&format!("    api_key = \"{fake_key}\"\n"));
    py_src.push_str(concat!(
        "\n",
        "    def fetch(self, path: str) -> str:\n",
        "        secret_body_var = \"never_show_body_content\"\n",
        "        return secret_body_var\n",
    ));
    fs::write(ws.path().join("client.py"), py_src).unwrap();

    fs::write(
        ws.path().join("worker.ts"),
        concat!(
            "/** Handles incoming jobs. */\n",
            "export function handleJob(id: string): number {\n",
            "  const hiddenBodyToken = \"ts_body_must_be_stripped\";\n",
            "  return hiddenBodyToken.length + id.length;\n",
            "}\n",
        ),
    )
    .unwrap();

    fs::write(
        ws.path().join("settings.yaml"),
        "database:\n  password: super_secret_yaml_value\n  host: localhost\n",
    )
    .unwrap();

    let out = tools.code_outline(CodeOutlineArgs {
        mode: Some(OutlineMode::Skeleton),
        ..Default::default()
    });

    for expected in [
        "## Skeleton: client.py",
        "# ... (+2 more imports)",
        "# Service doc line",
        "class ApiClient:",
        "def fetch(self, path: str) -> str: ... # L",
        "[REDACTED",
        "## Skeleton: worker.ts",
        "/** Handles incoming jobs. */",
        "export function handleJob(id: string): number { ... } // L2-L5",
        "## Outline: settings.yaml",
        "[key] database",
    ] {
        assert!(out.contains(expected), "missing {expected}: {out}");
    }
    for hidden in [
        "never_show_body_content",
        "ts_body_must_be_stripped",
        fake_key.as_str(),
        "super_secret_yaml_value",
    ] {
        assert!(
            !out.contains(hidden),
            "unexpected leaked text {hidden}: {out}"
        );
    }
}

#[test]
fn backward_compat_rs_ts_tsx_unchanged_and_generated_or_sensitive_files_skipped() {
    let (ws, tools) = Workspace::new();
    fs::write(
        ws.path().join("lib.rs"),
        "pub fn core_api(v: u8) -> u8 { v }\n",
    )
    .unwrap();
    fs::write(
        ws.path().join("app.ts"),
        "export function boot(): void {}\n",
    )
    .unwrap();
    fs::write(
        ws.path().join("view.tsx"),
        "export const View = () => <div />;\n",
    )
    .unwrap();
    fs::write(
        ws.path().join("types.d.ts"),
        "export interface Skipped {}\n",
    )
    .unwrap();
    fs::create_dir(ws.path().join("dist")).unwrap();
    fs::write(ws.path().join("dist/bundle.js"), "function bundled() {}\n").unwrap();
    fs::write(ws.path().join(".env"), "API_KEY=secret1234567890abcdef\n").unwrap();

    let out = tools.code_outline(CodeOutlineArgs::default());
    for expected in [
        "lib.rs: L1 pub fn core_api",
        "app.ts: L1 export function boot",
        "view.tsx: L1 export const View",
    ] {
        assert!(out.contains(expected), "missing {expected}: {out}");
    }
    for hidden in ["Skipped", "bundled", "types.d.ts", ".env", "API_KEY"] {
        assert!(!out.contains(hidden), "unexpected {hidden}: {out}");
    }
}

#[tokio::test]
async fn git_diff_symbol_summary_remains_rust_and_typescript_only() {
    let (ws, tools) = Workspace::new();
    ws.git(&["init"]);
    fs::write(
        ws.path().join("lib.rs"),
        "pub fn stable(v: u8) -> u8 { v }\n",
    )
    .unwrap();
    fs::write(ws.path().join("script.py"), "def helper():\n    return 1\n").unwrap();
    ws.git(&["add", "."]);
    ws.git(&[
        "-c",
        "user.name=test",
        "-c",
        "user.email=test@example.test",
        "-c",
        "commit.gpgsign=false",
        "commit",
        "-m",
        "init",
    ]);

    fs::write(
        ws.path().join("lib.rs"),
        "pub fn stable(v: u16) -> u16 { v }\n",
    )
    .unwrap();
    fs::write(ws.path().join("script.py"), "def helper():\n    return 2\n").unwrap();

    let diff = tools
        .git_diff(GitDiffArgs::default(), CancellationToken::new())
        .await;
    assert!(diff.contains("[SYMBOL SUMMARY]"), "{diff}");
    assert!(diff.contains("lib.rs ! stable:"), "{diff}");
    assert!(!diff.contains("script.py ~"), "{diff}");
    assert!(!diff.contains("script.py !"), "{diff}");
}
