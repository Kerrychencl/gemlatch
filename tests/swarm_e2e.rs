use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use gemlatch::clock::{TimeDelta, Utc};
use gemlatch::local_http::{get_json, post_json};
use gemlatch::runtime_state::{
    BATCH_CHECKPOINT_SCHEMA_VERSION, BatchCheckpoint, BatchCheckpointItem, Lease,
};
use serde_json::{Value, json};
use tempfile::{TempDir, tempdir};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener as TokioListener;
use tokio::sync::{Barrier, Notify};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[derive(Default)]
struct GatewayOptions {
    unrestricted_fs: bool,
    enable_web_lead: bool,
    enable_shell_exec: bool,
    max_global_workers: Option<usize>,
}

struct GatewayGuard {
    _dir: TempDir,
    root: PathBuf,
    child: Child,
    port: u16,
    key: String,
    lead_key: Option<String>,
    lead_key_file: PathBuf,
    options: GatewayOptions,
}

impl GatewayGuard {
    async fn spawn(unrestricted_fs: bool) -> Self {
        Self::spawn_with_options(GatewayOptions {
            unrestricted_fs,
            ..Default::default()
        })
        .await
    }

    async fn spawn_with_options(opts: GatewayOptions) -> Self {
        let dir = tempdir().unwrap();
        let root = dir.path().join("root");
        fs::create_dir(&root).unwrap();
        let allowlist = dir.path().join("allowlist.toml");
        fs::write(&allowlist, include_str!("../allowlist.toml")).unwrap();
        let key_file = dir.path().join("secret.key");
        let lead_key_file = dir.path().join("lead.key");
        let worktree_cache = dir.path().join("worktree-cache");
        fs::create_dir(&worktree_cache).unwrap();
        let port = free_port();

        let child = Self::launch(dir.path(), port, &opts).await;
        let key = fs::read_to_string(&key_file).unwrap().trim().to_owned();
        let lead_key = if opts.enable_web_lead {
            Some(
                fs::read_to_string(&lead_key_file)
                    .unwrap()
                    .trim()
                    .to_owned(),
            )
        } else {
            None
        };
        Self {
            _dir: dir,
            root,
            child,
            port,
            key,
            lead_key,
            lead_key_file,
            options: opts,
        }
    }

    async fn launch(dir: &Path, port: u16, opts: &GatewayOptions) -> Child {
        let root = dir.join("root");
        let allowlist = dir.join("allowlist.toml");
        let key_file = dir.join("secret.key");
        let lead_key_file = dir.join("lead.key");
        let worktree_cache = dir.join("worktree-cache");
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_gemlatch"));
        cmd.args([
            "--root",
            root.to_str().unwrap(),
            "--host",
            "127.0.0.1",
            "--port",
            &port.to_string(),
            "--allowlist",
            allowlist.to_str().unwrap(),
            "--key-file",
            key_file.to_str().unwrap(),
            "--enable-delegate",
        ]);
        if opts.unrestricted_fs {
            cmd.arg("--unrestricted-fs");
        }
        if opts.enable_web_lead {
            cmd.args([
                "--enable-web-lead",
                "--lead-key-file",
                lead_key_file.to_str().unwrap(),
            ]);
        }
        if opts.enable_shell_exec {
            cmd.arg("--enable-shell-exec");
        }
        if let Some(max_workers) = opts.max_global_workers {
            cmd.args(["--max-global-workers", &max_workers.to_string()]);
        }
        cmd.env("GEMLATCH_WORKTREE_CACHE", &worktree_cache);
        let mut child = cmd
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                panic!("gateway exited early: {status}");
            }
            if get_json::<Value>(port, "/health", Duration::from_secs(1))
                .await
                .is_ok()
            {
                break;
            }
            assert!(Instant::now() < deadline, "gateway not ready");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        child
    }

    async fn restart(&mut self) {
        self.child.kill().unwrap();
        let _ = self.child.wait().unwrap();
        self.child = Self::launch(self._dir.path(), self.port, &self.options).await;
    }

    fn root(&self) -> &Path {
        &self.root
    }

    fn base_dir(&self) -> &Path {
        self._dir.path()
    }

    fn lead_key(&self) -> &str {
        self.lead_key
            .as_deref()
            .expect("gateway spawned without --enable-web-lead")
    }

    fn lead_key_file(&self) -> &Path {
        &self.lead_key_file
    }

    fn runtime_dir(&self) -> PathBuf {
        self._dir
            .path()
            .join(".runtime")
            .join(self.port.to_string())
    }
}

impl Drop for GatewayGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn git_in(root: &Path, args: &[&str]) -> Vec<u8> {
    let result = gemlatch::process::background_git()
        .current_dir(root)
        .args([
            "-c",
            "core.autocrlf=false",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.test",
        ])
        .args(args)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    result.stdout
}

fn init_git_repo(root: &Path) -> String {
    fs::write(root.join("file.txt"), "base content\n").unwrap();
    git_in(root, &["init"]);
    git_in(root, &["add", "."]);
    git_in(root, &["commit", "-m", "initial commit"]);
    String::from_utf8(git_in(root, &["rev-parse", "HEAD"]))
        .unwrap()
        .trim()
        .to_owned()
}

async fn run_cli(args: Vec<String>) -> std::process::Output {
    tokio::task::spawn_blocking(move || {
        Command::new(env!("CARGO_BIN_EXE_gemlatch"))
            .args(&args)
            .env("GEMLATCH_NO_NOTIFY", "1")
            .env("GEMLATCH_SWARM_STAGGER_MS", "0")
            .env_remove("GEMLATCH_MENTION")
            .env_remove("GEMLATCH_UI_MODE")
            .env_remove("GEMLATCH_WEB_MODEL")
            .env_remove("GEMLATCH_READY_TIMEOUT_SEC")
            .output()
            .unwrap()
    })
    .await
    .unwrap()
}

fn cli_json(output: &std::process::Output, expected_code: i32) -> Value {
    assert_eq!(
        output.status.code(),
        Some(expected_code),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap_or_else(|err| {
        panic!(
            "invalid JSON stdout ({err}): stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

async fn mcp_post_raw(port: u16, key: &str, body: &str) -> String {
    mcp_post_raw_with_origin(port, key, body, None).await
}

async fn mcp_post_raw_with_origin(
    port: u16,
    key: &str,
    body: &str,
    origin: Option<&str>,
) -> String {
    let host = format!("127.0.0.1:{port}");
    match origin {
        Some(origin) => {
            let headers = [("Origin", origin)];
            mcp_post_raw_with_headers(port, key, body, &host, &headers).await
        }
        None => mcp_post_raw_with_headers(port, key, body, &host, &[]).await,
    }
}

const TUNNEL_HEADERS: &[(&str, &str)] = &[
    ("X-Forwarded-For", "203.0.113.10"),
    ("CF-Connecting-IP", "203.0.113.10"),
    ("Origin", "https://gemini.google.com"),
];

async fn http_request_raw(
    port: u16,
    method: &str,
    path: &str,
    host: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> String {
    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let mut extra_headers = String::new();
    for (name, value) in headers {
        extra_headers.push_str(name);
        extra_headers.push_str(": ");
        extra_headers.push_str(value);
        extra_headers.push_str("\r\n");
    }
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n{extra_headers}Content-Type: application/json\r\nAccept: application/json, text/event-stream\r\nMCP-Protocol-Version: 2025-11-25\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut sink = Vec::new();
    stream.read_to_end(&mut sink).await.unwrap();
    String::from_utf8_lossy(&sink).into_owned()
}

fn http_status_and_body(raw: &str) -> (u16, &str) {
    let (head, body) = raw
        .split_once("\r\n\r\n")
        .unwrap_or_else(|| panic!("malformed HTTP response: {raw}"));
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or_else(|| panic!("malformed HTTP status line: {head}"));
    (status, body)
}

async fn mcp_post_raw_with_headers(
    port: u16,
    key: &str,
    body: &str,
    host: &str,
    headers: &[(&str, &str)],
) -> String {
    http_request_raw(port, "POST", &format!("/mcp/{key}"), host, headers, body).await
}

async fn mcp_call_path(
    port: u16,
    path: &str,
    id: u64,
    name: &str,
    arguments: Value,
    headers: &[(&str, &str)],
) -> Value {
    let host = format!("127.0.0.1:{port}");
    let body = json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "tools/call",
        "params": { "name": name, "arguments": arguments }
    })
    .to_string();
    let raw = http_request_raw(port, "POST", path, &host, headers, &body).await;
    mcp_raw_json(&raw)
}

async fn mcp_list_tools(port: u16, path: &str, id: u64, headers: &[(&str, &str)]) -> Vec<String> {
    let host = format!("127.0.0.1:{port}");
    let body = json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "tools/list"
    })
    .to_string();
    let raw = http_request_raw(port, "POST", path, &host, headers, &body).await;
    let listed = mcp_raw_json(&raw);
    listed["result"]["tools"]
        .as_array()
        .unwrap_or_else(|| panic!("missing tools array: {listed}"))
        .iter()
        .filter_map(|tool| tool["name"].as_str().map(str::to_owned))
        .collect()
}

async fn mcp_initialize(port: u16, path: &str, id: u64, headers: &[(&str, &str)]) -> (u16, Value) {
    let host = format!("127.0.0.1:{port}");
    let body = json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-11-25",
            "capabilities": {},
            "clientInfo": { "name": "swarm-e2e-test", "version": "0.1.0" }
        }
    })
    .to_string();
    let raw = http_request_raw(port, "POST", path, &host, headers, &body).await;
    let (status, _) = http_status_and_body(&raw);
    (status, mcp_raw_json(&raw))
}

fn mcp_raw_json(raw: &str) -> Value {
    let (_, resp_body) = raw
        .split_once("\r\n\r\n")
        .unwrap_or_else(|| panic!("malformed HTTP response: {raw}"));
    let rpc_text = resp_body
        .lines()
        .find_map(|line| line.strip_prefix("data: "))
        .unwrap_or(resp_body);
    serde_json::from_str(rpc_text)
        .unwrap_or_else(|err| panic!("malformed JSON-RPC response ({err}): {raw}"))
}

async fn mcp_call(port: u16, key: &str, id: u64, name: &str, arguments: Value) -> Value {
    let body = json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "tools/call",
        "params": { "name": name, "arguments": arguments }
    })
    .to_string();
    let raw = mcp_post_raw(port, key, &body).await;
    mcp_raw_json(&raw)
}

async fn benchmark_worker_call(
    port: u16,
    key: &str,
    state: &Mutex<MockCdpState>,
    id: u64,
    name: &'static str,
    arguments: Value,
) -> Value {
    state.lock().unwrap().benchmark_worker_calls.push(name);
    mcp_call_path(
        port,
        &format!("/mcp/{key}"),
        id,
        name,
        arguments,
        TUNNEL_HEADERS,
    )
    .await
}

fn mcp_result_text(rpc: &Value) -> &str {
    rpc["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_else(|| panic!("missing MCP text content: {rpc}"))
}

#[derive(Clone, Debug)]
struct TabState {
    id: String,
    url: String,
    reply_text: Option<String>,
    approval_card_visible: bool,
    pending_task_id: Option<String>,
    dispatched: bool,
}

#[derive(Clone)]
enum SwarmScenario {
    TwoWriteConfinement {
        barrier: Arc<Barrier>,
        original_repo: PathBuf,
        expected_base_sha: String,
    },
    MixedDagAndExclusive {
        intervals: Arc<Mutex<HashMap<String, (Instant, Instant)>>>,
        active_now: Arc<AtomicUsize>,
        peak_active: Arc<AtomicUsize>,
        first_wave: Arc<tokio::sync::Barrier>,
    },
    PartialFailure,
    PauseAndResume {
        approval_active: Arc<AtomicBool>,
        t1_sent: Arc<Notify>,
        sends_by_prompt: Arc<Mutex<HashMap<String, usize>>>,
    },
    BeforeSendApproval(Arc<AtomicBool>),
    LoseCheckpoint(PathBuf),
    SendStateUnknown,
    SlowForCancel,
    Benchmark {
        expect_context: bool,
    },
    StandaloneConcurrentIncremental {
        slow_claimed: Arc<Notify>,
        release_slow: Arc<Notify>,
    },
    DualLeadGlobalCap {
        active_now: Arc<AtomicUsize>,
        peak_active: Arc<AtomicUsize>,
    },
}

struct MockCdpState {
    tabs: Vec<TabState>,
    next_tab_num: usize,
    new_tab_requests: usize,
    http_requests: usize,
    total_sends: usize,
    inserting_tab: Option<String>,
    insert_overlap_detected: bool,
    benchmark_worker_calls: Vec<&'static str>,
    tab_ids_seen: HashSet<String>,
    scenario_errors: Vec<String>,
}

impl MockCdpState {
    fn new() -> Self {
        Self {
            tabs: vec![TabState {
                id: "TAB_1".into(),
                url: "https://gemini.google.com/app".into(),
                reply_text: None,
                approval_card_visible: false,
                pending_task_id: None,
                dispatched: false,
            }],
            next_tab_num: 1,
            new_tab_requests: 0,
            http_requests: 0,
            total_sends: 0,
            inserting_tab: None,
            insert_overlap_detected: false,
            benchmark_worker_calls: Vec::new(),
            tab_ids_seen: HashSet::new(),
            scenario_errors: Vec::new(),
        }
    }

    fn tab_mut(&mut self, id: &str) -> Option<&mut TabState> {
        self.tabs.iter_mut().find(|t| t.id == id)
    }

    fn tab(&self, id: &str) -> Option<&TabState> {
        self.tabs.iter().find(|t| t.id == id)
    }
}

struct MockSwarmCdp {
    cdp_port: u16,
    state: Arc<Mutex<MockCdpState>>,
}

impl MockSwarmCdp {
    #[allow(clippy::result_large_err)]
    async fn spawn(gw_port: u16, gw_key: String, scenario: SwarmScenario) -> Self {
        let http_listener = TokioListener::bind("127.0.0.1:0").await.unwrap();
        let cdp_port = http_listener.local_addr().unwrap().port();
        let ws_listener = TokioListener::bind("127.0.0.1:0").await.unwrap();
        let ws_port = ws_listener.local_addr().unwrap().port();
        let state = Arc::new(Mutex::new(MockCdpState::new()));

        let http_state = state.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = http_listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 2048];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                let path = first_line.split_whitespace().nth(1).unwrap_or("/");

                let body = {
                    let mut st = http_state.lock().unwrap();
                    st.http_requests += 1;
                    if path.starts_with("/json/new") {
                        st.next_tab_num += 1;
                        st.new_tab_requests += 1;
                        let id = format!("TAB_{}", st.next_tab_num);
                        let tab = TabState {
                            id: id.clone(),
                            url: "https://gemini.google.com/app".into(),
                            reply_text: None,
                            approval_card_visible: false,
                            pending_task_id: None,
                            dispatched: false,
                        };
                        let json_tab = json!({
                            "id": tab.id,
                            "type": "page",
                            "title": "Gemini",
                            "url": tab.url,
                            "webSocketDebuggerUrl": format!("ws://127.0.0.1:{ws_port}/devtools/page/{id}")
                        });
                        st.tabs.push(tab);
                        json_tab.to_string()
                    } else if let Some(close_id) = path.strip_prefix("/json/close/") {
                        let close_id = close_id.split('?').next().unwrap_or(close_id);
                        st.tabs.retain(|t| t.id != close_id);
                        "\"Target is closing\"".to_owned()
                    } else if path.starts_with("/json/activate/") {
                        "\"Target activated\"".to_owned()
                    } else {
                        let arr: Vec<Value> = st
                            .tabs
                            .iter()
                            .map(|t| {
                                json!({
                                    "id": t.id,
                                    "type": "page",
                                    "title": "Gemini",
                                    "url": t.url,
                                    "webSocketDebuggerUrl": format!("ws://127.0.0.1:{ws_port}/devtools/page/{}", t.id)
                                })
                            })
                            .collect();
                        Value::Array(arr).to_string()
                    }
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        });

        let ws_state = state.clone();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = ws_listener.accept().await else {
                    break;
                };
                let state = ws_state.clone();
                let gw_key = gw_key.clone();
                let scenario = scenario.clone();
                tokio::spawn(async move {
                    let captured_tab = Arc::new(Mutex::new(String::from("TAB_1")));
                    let tab_slot = captured_tab.clone();
                    let Ok(mut ws) = tokio_tungstenite::accept_hdr_async(
                        stream,
                        move |req: &Request, resp: Response| {
                            if let Some(id) = req.uri().path().rsplit('/').next()
                                && !id.is_empty()
                            {
                                *tab_slot.lock().unwrap() = id.to_owned();
                            }
                            Ok(resp)
                        },
                    )
                    .await
                    else {
                        return;
                    };
                    let tab_id = captured_tab.lock().unwrap().clone();
                    state.lock().unwrap().tab_ids_seen.insert(tab_id.clone());

                    while let Some(Ok(msg)) = ws.next().await {
                        let Message::Text(text) = msg else { continue };
                        let req: Value = serde_json::from_str(&text).unwrap();
                        let id = req["id"].as_u64().unwrap();
                        let method = req["method"].as_str().unwrap_or("");

                        let result = match method {
                            "Input.insertText" => {
                                let s = req["params"]["text"].as_str().unwrap_or("");
                                if let Some((_, rest)) = s.split_once("task_id=\"")
                                    && let Some((tid, _)) = rest.split_once('"')
                                {
                                    let mut st = state.lock().unwrap();
                                    if let Some(ref owner) = st.inserting_tab
                                        && owner != &tab_id
                                    {
                                        st.insert_overlap_detected = true;
                                    }
                                    st.inserting_tab = Some(tab_id.clone());
                                    if let SwarmScenario::LoseCheckpoint(path) = &scenario {
                                        fs::remove_file(path).unwrap();
                                    }
                                    if let Some(tab) = st.tab_mut(&tab_id) {
                                        tab.pending_task_id = Some(tid.to_owned());
                                        tab.dispatched = false;
                                    }
                                }
                                json!({})
                            }
                            "Runtime.evaluate" => {
                                let expr = req["params"]["expression"].as_str().unwrap_or("");
                                if expr.contains("btn.click()") {
                                    let dispatch_tid = {
                                        let mut st = state.lock().unwrap();
                                        st.total_sends += 1;
                                        if st.inserting_tab.as_deref() == Some(tab_id.as_str()) {
                                            st.inserting_tab = None;
                                        }
                                        if let Some(tab) = st.tab_mut(&tab_id) {
                                            if !matches!(scenario, SwarmScenario::SendStateUnknown)
                                            {
                                                tab.url = format!(
                                                    "https://gemini.google.com/app/chat_{tab_id}"
                                                );
                                            }
                                            if !tab.dispatched {
                                                tab.dispatched = true;
                                                tab.pending_task_id.clone()
                                            } else {
                                                None
                                            }
                                        } else {
                                            None
                                        }
                                    };
                                    if let Some(tid) = dispatch_tid {
                                        let st_clone = state.clone();
                                        let key_clone = gw_key.clone();
                                        let tab_clone = tab_id.clone();
                                        let scen_clone = scenario.clone();
                                        tokio::spawn(async move {
                                            drive_task(
                                                gw_port, &key_clone, &tid, &tab_clone, st_clone,
                                                scen_clone,
                                            )
                                            .await;
                                        });
                                    }
                                }

                                let val = if expr.contains("loginRedirect") {
                                    let (url, reply, approval, pending_id, dispatched) = {
                                        let st = state.lock().unwrap();
                                        st.tab(&tab_id).map_or_else(
                                            || {
                                                (
                                                    "https://gemini.google.com/app".to_owned(),
                                                    None,
                                                    false,
                                                    None,
                                                    false,
                                                )
                                            },
                                            |t| {
                                                (
                                                    t.url.clone(),
                                                    t.reply_text.clone(),
                                                    t.approval_card_visible,
                                                    t.pending_task_id.clone(),
                                                    t.dispatched,
                                                )
                                            },
                                        )
                                    };
                                    let reply_count = usize::from(reply.is_some());
                                    let reply_str = reply.as_deref().unwrap_or_default();
                                    let mut probe = json!({
                                        "url": url,
                                        "ready_state": "complete",
                                        "logged_in": true,
                                        "login_redirect": false,
                                        "captcha_or_rate_limit": false,
                                        "input_ready": true,
                                        "input_empty": pending_id.is_none() || dispatched,
                                        "last_user_task_id": if dispatched { pending_id } else { None },
                                        "user_message_count": usize::from(dispatched && !matches!(scenario, SwarmScenario::SendStateUnknown)),
                                        "send_enabled": true,
                                        "generating": false,
                                        "approval_card_visible": approval,
                                        "reply_count": reply_count,
                                        "last_reply_len": reply_str.trim().len(),
                                        "last_reply_preview": reply_str.trim(),
                                        "ui_mode": "task",
                                        "web_model": "Hydrogen"
                                    });
                                    if let SwarmScenario::BeforeSendApproval(blocked) = &scenario {
                                        probe["approval_card_visible"] =
                                            json!(blocked.load(Ordering::SeqCst));
                                    }
                                    if expr.contains("last_reply: lastText") {
                                        probe["last_reply"] = json!(reply_str);
                                    }
                                    probe
                                } else if expr.contains("assistant_message")
                                    || expr.contains("model-response")
                                {
                                    let reply = state
                                        .lock()
                                        .unwrap()
                                        .tab(&tab_id)
                                        .and_then(|t| t.reply_text.clone())
                                        .unwrap_or_default();
                                    json!(reply)
                                } else if expr.contains(".trim().length === 0") {
                                    json!(!matches!(scenario, SwarmScenario::SendStateUnknown))
                                } else {
                                    json!(true)
                                };
                                json!({ "result": { "value": val } })
                            }
                            _ => json!({}),
                        };
                        let resp = json!({ "id": id, "result": result }).to_string();
                        let _ = ws.send(Message::Text(resp.into())).await;
                    }
                });
            }
        });

        Self { cdp_port, state }
    }

    fn insert_overlap_detected(&self) -> bool {
        self.state.lock().unwrap().insert_overlap_detected
    }
}

async fn drive_task(
    gw_port: u16,
    gw_key: &str,
    task_id: &str,
    tab_id: &str,
    state: Arc<Mutex<MockCdpState>>,
    scenario: SwarmScenario,
) {
    match scenario {
        SwarmScenario::LoseCheckpoint(_) | SwarmScenario::SendStateUnknown => {
            // Intentionally do not claim or complete; confirmation never arrives.
        }
        SwarmScenario::BeforeSendApproval(_) => {
            mcp_call(
                gw_port,
                gw_key,
                1,
                "get_pending_task",
                json!({"task_id":task_id}),
            )
            .await;
            mcp_call(
                gw_port,
                gw_key,
                2,
                "report_task_done",
                json!({"task_id":task_id,"status":"completed","summary":"done"}),
            )
            .await;
        }
        SwarmScenario::SlowForCancel => {
            let _ = mcp_call(
                gw_port,
                gw_key,
                1,
                "get_pending_task",
                json!({ "task_id": task_id }),
            )
            .await;
            // Stay active until cancelled externally.
        }
        SwarmScenario::Benchmark { expect_context } => {
            let claim = benchmark_worker_call(
                gw_port,
                gw_key,
                &state,
                1,
                "get_pending_task",
                json!({"task_id": task_id}),
            )
            .await;
            let claimed: Value = serde_json::from_str(mcp_result_text(&claim)).unwrap();
            if expect_context {
                if claimed["context"].as_array().is_none_or(Vec::is_empty) {
                    state
                        .lock()
                        .unwrap()
                        .scenario_errors
                        .push(format!("benchmark task omitted context preview: {claimed}"));
                }
            } else {
                let read = benchmark_worker_call(
                    gw_port,
                    gw_key,
                    &state,
                    10,
                    "batch_read",
                    json!({
                        "task_id": task_id,
                        "items": [{
                            "path": "benchmark/context.txt",
                            "start_line": 1,
                            "end_line": 20
                        }]
                    }),
                )
                .await;
                if read["result"]["isError"].as_bool() == Some(true) {
                    state
                        .lock()
                        .unwrap()
                        .scenario_errors
                        .push(format!("benchmark baseline context read failed: {read}"));
                }
            }
            tokio::time::sleep(Duration::from_millis(180)).await;
            if claimed["acceptance_commands"]
                .as_array()
                .is_some_and(|commands| !commands.is_empty())
            {
                let prompt = claimed["prompt"].as_str().unwrap_or("");
                let Some(number) =
                    (1..=4).find(|number| prompt.contains(&format!("TASK_{number}")))
                else {
                    state
                        .lock()
                        .unwrap()
                        .scenario_errors
                        .push(format!("benchmark prompt lacked a task marker: {prompt}"));
                    return;
                };
                let patched = benchmark_worker_call(
                    gw_port,
                    gw_key,
                    &state,
                    2,
                    "safe_patch",
                    json!({
                        "task_id": task_id,
                        "edits": [{
                            "path": format!("benchmark/result_{number}.txt"),
                            "old_str": "TODO",
                            "new_str": format!("TASK_{number}_OK")
                        }]
                    }),
                )
                .await;
                if patched["result"]["isError"].as_bool() == Some(true) {
                    state
                        .lock()
                        .unwrap()
                        .scenario_errors
                        .push(format!("benchmark patch failed: {patched}"));
                }
            }
            let done = benchmark_worker_call(
                gw_port,
                gw_key,
                &state,
                3,
                "report_task_done",
                json!({
                    "task_id": task_id,
                    "status": "completed",
                    "summary": "benchmark-complete"
                }),
            )
            .await;
            if done["result"]["isError"].as_bool() == Some(true) {
                state
                    .lock()
                    .unwrap()
                    .scenario_errors
                    .push(format!("benchmark report failed: {done}"));
            }
        }
        SwarmScenario::TwoWriteConfinement {
            barrier,
            original_repo,
            expected_base_sha,
        } => {
            // Wait until both concurrent tasks are simultaneously active on the gateway.
            barrier.wait().await;

            // 1. Calling batch_read WITHOUT task_id as a Worker while 2 tasks are active MUST fail closed.
            let missing_tid = mcp_call_path(
                gw_port,
                &format!("/mcp/{gw_key}"),
                10,
                "batch_read",
                json!({ "items": [{ "path": "file.txt", "start_line": 1, "end_line": 5 }] }),
                &[
                    ("X-Forwarded-For", "203.0.113.10"),
                    ("Origin", "https://gemini.google.com"),
                ],
            )
            .await;
            let missing_err = missing_tid["result"]["isError"].as_bool() == Some(true);
            let missing_msg = mcp_result_text(&missing_tid);
            if !missing_err || !missing_msg.contains("task_id") {
                state.lock().unwrap().scenario_errors.push(format!(
                    "expected batch_read without task_id to fail closed with task_id mention, got: {missing_tid}"
                ));
            }

            // 2. Claim task with task_id.
            let claim_rpc = mcp_call(
                gw_port,
                gw_key,
                11,
                "get_pending_task",
                json!({ "task_id": task_id }),
            )
            .await;
            let claimed: Value = serde_json::from_str(mcp_result_text(&claim_rpc)).unwrap();
            if claimed["base_head"].as_str() != Some(expected_base_sha.as_str()) {
                state.lock().unwrap().scenario_errors.push(format!(
                    "expected base_head={expected_base_sha}, got {}",
                    claimed["base_head"]
                ));
            }
            let prompt = claimed["prompt"].as_str().unwrap_or("");

            // 3. Attempting safe_patch with task_id targeting an absolute path in the ORIGINAL repo
            // MUST fail closed even when gateway runs with --unrestricted-fs.
            let escape_target = original_repo.join("file.txt");
            let escape_rpc = mcp_call(
                gw_port,
                gw_key,
                12,
                "safe_patch",
                json!({
                    "task_id": task_id,
                    "edits": [{
                        "path": escape_target.to_str().unwrap(),
                        "old_str": "base content",
                        "new_str": "ESCAPED"
                    }]
                }),
            )
            .await;
            if escape_rpc["result"]["isError"].as_bool() != Some(true) {
                state.lock().unwrap().scenario_errors.push(format!(
                    "expected safe_patch targeting original repo to fail closed under --unrestricted-fs, got: {escape_rpc}"
                ));
            }

            // 4. Apply isolated edit inside each task's own worktree.
            let (rel_file, content) = if prompt.contains("TASK_A") {
                ("a.txt", "hello from task A\n")
            } else {
                ("b.txt", "hello from task B\n")
            };
            let patch_rpc = mcp_call(
                gw_port,
                gw_key,
                13,
                "safe_patch",
                json!({
                    "task_id": task_id,
                    "edits": [{
                        "path": rel_file,
                        "old_str": "",
                        "new_str": content,
                        "create": true
                    }]
                }),
            )
            .await;
            if patch_rpc["result"]["isError"].as_bool() == Some(true)
                || !mcp_result_text(&patch_rpc).contains("[SNAPSHOT]")
            {
                state
                    .lock()
                    .unwrap()
                    .scenario_errors
                    .push(format!("safe_patch failed for {rel_file}: {patch_rpc}"));
            }

            // 5. Call report_task_done twice to verify idempotent replay.
            let done_args = json!({
                "task_id": task_id,
                "status": "completed",
                "summary": format!("Created {rel_file}"),
                "changed_files": [rel_file]
            });
            let done1 = mcp_call(gw_port, gw_key, 14, "report_task_done", done_args.clone()).await;
            let done2 = mcp_call(gw_port, gw_key, 15, "report_task_done", done_args).await;
            if done1["result"]["isError"].as_bool() == Some(true)
                || done2["result"]["isError"].as_bool() == Some(true)
            {
                state.lock().unwrap().scenario_errors.push(format!(
                    "report_task_done replay failed: first={done1}, second={done2}"
                ));
            }
        }
        SwarmScenario::MixedDagAndExclusive {
            intervals,
            active_now,
            peak_active,
            first_wave,
        } => {
            let start = Instant::now();
            let now_active = active_now.fetch_add(1, Ordering::SeqCst) + 1;
            peak_active.fetch_max(now_active, Ordering::SeqCst);

            let claim_rpc = mcp_call(
                gw_port,
                gw_key,
                20,
                "get_pending_task",
                json!({ "task_id": task_id }),
            )
            .await;
            let claimed: Value = serde_json::from_str(mcp_result_text(&claim_rpc)).unwrap();
            let prompt = claimed["prompt"].as_str().unwrap_or("").to_owned();

            if prompt.starts_with("wave_recon_")
                || matches!(
                    prompt.as_str(),
                    "w1_task" | "w2_task" | "r1_recon" | "r2_recon"
                )
            {
                tokio::time::timeout(Duration::from_secs(20), first_wave.wait())
                    .await
                    .expect("the first wave of independent tasks should overlap");
            }

            if let Some(nonce) = claimed["nonce"].as_str() {
                let wrapped = format!(
                    "[[[GL_RESULT_{nonce}]]]\nRecon summary for {prompt}\n[[[END_GL_RESULT_{nonce}]]]"
                );
                if let Some(tab) = state.lock().unwrap().tab_mut(tab_id) {
                    tab.reply_text = Some(wrapped);
                }
            } else {
                let file_name =
                    format!("{}.txt", prompt.split_whitespace().next().unwrap_or("work"));
                let _ = mcp_call(
                    gw_port,
                    gw_key,
                    21,
                    "safe_patch",
                    json!({
                        "task_id": task_id,
                        "edits": [{
                            "path": file_name,
                            "old_str": "",
                            "new_str": format!("done {prompt}\n"),
                            "create": true
                        }]
                    }),
                )
                .await;
                let _ = mcp_call(
                    gw_port,
                    gw_key,
                    22,
                    "report_task_done",
                    json!({
                        "task_id": task_id,
                        "status": "completed",
                        "summary": format!("Completed {prompt}"),
                        "changed_files": [file_name]
                    }),
                )
                .await;
            }

            let end = Instant::now();
            active_now.fetch_sub(1, Ordering::SeqCst);
            intervals.lock().unwrap().insert(prompt, (start, end));
        }
        SwarmScenario::PartialFailure => {
            let claim_rpc = mcp_call(
                gw_port,
                gw_key,
                30,
                "get_pending_task",
                json!({ "task_id": task_id }),
            )
            .await;
            let claimed: Value = serde_json::from_str(mcp_result_text(&claim_rpc)).unwrap();
            let prompt = claimed["prompt"].as_str().unwrap_or("");
            if prompt.contains("FAIL_TASK") {
                let _ = mcp_call(
                    gw_port,
                    gw_key,
                    31,
                    "report_task_done",
                    json!({
                        "task_id": task_id,
                        "status": "failed",
                        "summary": "Simulated failure in sibling A"
                    }),
                )
                .await;
            } else {
                // Finish slightly after FAIL_TASK so we prove sibling failure does not cancel us.
                tokio::time::sleep(Duration::from_millis(400)).await;
                let _ = mcp_call(
                    gw_port,
                    gw_key,
                    32,
                    "safe_patch",
                    json!({
                        "task_id": task_id,
                        "edits": [{
                            "path": "sibling_ok.txt",
                            "old_str": "",
                            "new_str": "sibling B survived\n",
                            "create": true
                        }]
                    }),
                )
                .await;
                let _ = mcp_call(
                    gw_port,
                    gw_key,
                    33,
                    "report_task_done",
                    json!({
                        "task_id": task_id,
                        "status": "completed",
                        "summary": "Sibling B completed cleanly",
                        "changed_files": ["sibling_ok.txt"]
                    }),
                )
                .await;
            }
        }
        SwarmScenario::PauseAndResume {
            approval_active,
            t1_sent,
            sends_by_prompt,
        } => {
            let claim_rpc = mcp_call(
                gw_port,
                gw_key,
                40,
                "get_pending_task",
                json!({ "task_id": task_id }),
            )
            .await;
            let claimed: Value = serde_json::from_str(mcp_result_text(&claim_rpc)).unwrap();
            let prompt = claimed["prompt"].as_str().unwrap_or("").to_owned();
            {
                let mut counts = sends_by_prompt.lock().unwrap();
                *counts.entry(prompt.clone()).or_insert(0) += 1;
            }

            if prompt.contains("TASK_2_APPROVAL") && approval_active.load(Ordering::SeqCst) {
                // Both tasks must have been dispatched before the approval interrupts the batch.
                tokio::time::timeout(Duration::from_secs(15), t1_sent.notified())
                    .await
                    .unwrap();
                if let Some(tab) = state.lock().unwrap().tab_mut(tab_id) {
                    tab.approval_card_visible = true;
                }
                return;
            }

            if prompt.contains("TASK_1_COMPLETE") && approval_active.load(Ordering::SeqCst) {
                t1_sent.notify_one();
            }

            let file_name = if prompt.contains("TASK_1_COMPLETE") {
                "t1.txt"
            } else if prompt.contains("TASK_2_APPROVAL") {
                "t2.txt"
            } else {
                "t3.txt"
            };
            let _ = mcp_call(
                gw_port,
                gw_key,
                41,
                "safe_patch",
                json!({
                    "task_id": task_id,
                    "edits": [{
                        "path": file_name,
                        "old_str": "",
                        "new_str": format!("output for {prompt}\n"),
                        "create": true
                    }]
                }),
            )
            .await;
            let _ = mcp_call(
                gw_port,
                gw_key,
                42,
                "report_task_done",
                json!({
                    "task_id": task_id,
                    "status": "completed",
                    "summary": format!("Done {prompt}"),
                    "changed_files": [file_name]
                }),
            )
            .await;
        }
        SwarmScenario::StandaloneConcurrentIncremental {
            slow_claimed,
            release_slow,
        } => {
            let claim_rpc = mcp_call(
                gw_port,
                gw_key,
                50,
                "get_pending_task",
                json!({ "task_id": task_id }),
            )
            .await;
            let claimed: Value = serde_json::from_str(mcp_result_text(&claim_rpc)).unwrap();
            let prompt = claimed["prompt"].as_str().unwrap_or("").to_owned();
            if prompt.contains("SLOW_RECON") {
                slow_claimed.notify_one();
                tokio::time::timeout(Duration::from_secs(20), release_slow.notified())
                    .await
                    .expect("slow task release signal");
            }
            let nonce = claimed["nonce"].as_str().expect("recon nonce");
            let wrapped = format!(
                "[[[GL_RESULT_{nonce}]]]\nCompleted standalone concurrent {prompt}\n[[[END_GL_RESULT_{nonce}]]]"
            );
            if let Some(tab) = state.lock().unwrap().tab_mut(tab_id) {
                tab.reply_text = Some(wrapped);
            }
        }
        SwarmScenario::DualLeadGlobalCap {
            active_now,
            peak_active,
        } => {
            let now_active = active_now.fetch_add(1, Ordering::SeqCst) + 1;
            peak_active.fetch_max(now_active, Ordering::SeqCst);

            let claim_rpc = mcp_call(
                gw_port,
                gw_key,
                60,
                "get_pending_task",
                json!({ "task_id": task_id }),
            )
            .await;
            let claimed: Value = serde_json::from_str(mcp_result_text(&claim_rpc)).unwrap();
            let prompt = claimed["prompt"].as_str().unwrap_or("").to_owned();
            tokio::time::sleep(Duration::from_millis(300)).await;

            let file_name = format!("{}.txt", prompt.split_whitespace().next().unwrap_or("work"));
            let patched = mcp_call(
                gw_port,
                gw_key,
                61,
                "safe_patch",
                json!({
                    "task_id": task_id,
                    "edits": [{
                        "path": file_name,
                        "old_str": "",
                        "new_str": format!("dual lead done {prompt}\n"),
                        "create": true
                    }]
                }),
            )
            .await;
            if patched["result"]["isError"].as_bool() == Some(true) {
                state.lock().unwrap().scenario_errors.push(format!(
                    "dual-lead safe_patch failed for {prompt}: {patched}"
                ));
            }
            let done = mcp_call(
                gw_port,
                gw_key,
                62,
                "report_task_done",
                json!({
                    "task_id": task_id,
                    "status": "completed",
                    "summary": format!("Dual-lead completed {prompt}"),
                    "changed_files": [file_name]
                }),
            )
            .await;
            if done["result"]["isError"].as_bool() == Some(true) {
                state.lock().unwrap().scenario_errors.push(format!(
                    "dual-lead report_task_done failed for {prompt}: {done}"
                ));
            }
            active_now.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

async fn spawn_counting_listener() -> (u16, Arc<AtomicUsize>) {
    let listener = TokioListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            counter.fetch_add(1, Ordering::SeqCst);
            let _ = stream.shutdown().await;
        }
    });
    (port, hits)
}

#[tokio::test]
async fn swarm_preflight_rejects_invalid_parallel_bounds_duplicates_and_cycles() {
    let dir = tempdir().unwrap();
    let (dummy_gw_port, gw_hits) = spawn_counting_listener().await;
    let (dummy_cdp_port, cdp_hits) = spawn_counting_listener().await;

    let valid_manifest = dir.path().join("valid.json");
    fs::write(
        &valid_manifest,
        json!({
            "tasks": [
                { "id": "t1", "prompt": "Task 1", "access": "write" }
            ]
        })
        .to_string(),
    )
    .unwrap();

    // 1. --max-parallel 0
    let out_zero = run_cli(vec![
        "delegate-batch".into(),
        "--batch-file".into(),
        valid_manifest.to_str().unwrap().into(),
        "--max-parallel".into(),
        "0".into(),
        "--port".into(),
        dummy_gw_port.to_string(),
        "--cdp-port".into(),
        dummy_cdp_port.to_string(),
        "--format".into(),
        "json".into(),
    ])
    .await;
    let j0 = cli_json(&out_zero, 1);
    assert_eq!(j0["reason"], "local_error");

    // 2. --max-parallel above MAX_PARALLEL_LIMIT (9)
    let over_limit = (gemlatch::delegate::MAX_PARALLEL_LIMIT + 1).to_string();
    let out_over = run_cli(vec![
        "delegate-batch".into(),
        "--batch-file".into(),
        valid_manifest.to_str().unwrap().into(),
        "--max-parallel".into(),
        over_limit,
        "--port".into(),
        dummy_gw_port.to_string(),
        "--cdp-port".into(),
        dummy_cdp_port.to_string(),
        "--format".into(),
        "json".into(),
    ])
    .await;
    let j_over = cli_json(&out_over, 1);
    assert_eq!(j_over["reason"], "local_error");

    let unsafe_manifest = dir.path().join("defaults.json");
    fs::write(
        &unsafe_manifest,
        json!({
            "max_parallel": 2, "defaults": {"isolate": false},
            "tasks": [{"id":"writer", "prompt":"Write", "access":"write"}]
        })
        .to_string(),
    )
    .unwrap();
    let unsafe_defaults = run_cli(vec![
        "delegate-batch".into(),
        "--batch-file".into(),
        unsafe_manifest.to_str().unwrap().into(),
        "--port".into(),
        dummy_gw_port.to_string(),
        "--cdp-port".into(),
        dummy_cdp_port.to_string(),
        "--format".into(),
        "json".into(),
    ])
    .await;
    assert_eq!(cli_json(&unsafe_defaults, 1)["reason"], "local_error");

    // 3. Duplicate task IDs
    let dup_manifest = dir.path().join("dup.json");
    fs::write(
        &dup_manifest,
        json!({
            "max_parallel": 2,
            "tasks": [
                { "id": "dup", "prompt": "First", "access": "write" },
                { "id": "dup", "prompt": "Second", "access": "write" }
            ]
        })
        .to_string(),
    )
    .unwrap();
    let out_dup = run_cli(vec![
        "delegate-batch".into(),
        "--batch-file".into(),
        dup_manifest.to_str().unwrap().into(),
        "--port".into(),
        dummy_gw_port.to_string(),
        "--cdp-port".into(),
        dummy_cdp_port.to_string(),
        "--format".into(),
        "json".into(),
    ])
    .await;
    let jdup = cli_json(&out_dup, 1);
    assert_eq!(jdup["reason"], "local_error");

    // 4. depends_on cycle
    let cycle_manifest = dir.path().join("cycle.json");
    fs::write(
        &cycle_manifest,
        json!({
            "max_parallel": 2,
            "tasks": [
                { "id": "a", "prompt": "A", "access": "write", "depends_on": ["b"] },
                { "id": "b", "prompt": "B", "access": "write", "depends_on": ["a"] }
            ]
        })
        .to_string(),
    )
    .unwrap();
    let out_cycle = run_cli(vec![
        "delegate-batch".into(),
        "--batch-file".into(),
        cycle_manifest.to_str().unwrap().into(),
        "--port".into(),
        dummy_gw_port.to_string(),
        "--cdp-port".into(),
        dummy_cdp_port.to_string(),
        "--format".into(),
        "json".into(),
    ])
    .await;
    let jcycle = cli_json(&out_cycle, 1);
    assert_eq!(jcycle["reason"], "local_error");

    assert_eq!(
        gw_hits.load(Ordering::SeqCst),
        0,
        "preflight failure must not touch gateway"
    );
    assert_eq!(
        cdp_hits.load(Ordering::SeqCst),
        0,
        "preflight failure must not touch CDP"
    );
}

#[tokio::test]
async fn swarm_two_concurrent_write_tasks_isolated_pinned_base_and_unrestricted_confinement() {
    let gw = GatewayGuard::spawn(true).await;
    let base_sha = init_git_repo(gw.root());

    let cdp = MockSwarmCdp::spawn(
        gw.port,
        gw.key.clone(),
        SwarmScenario::TwoWriteConfinement {
            barrier: Arc::new(Barrier::new(2)),
            original_repo: gw.root().to_path_buf(),
            expected_base_sha: base_sha.clone(),
        },
    )
    .await;

    let manifest_path = gw._dir.path().join("batch_two_writes.json");
    fs::write(
        &manifest_path,
        json!({
            "tasks": [
                { "id": "worker_a", "prompt": "TASK_A edit a.txt", "access": "write" },
                { "id": "worker_b", "prompt": "TASK_B edit b.txt", "access": "write" }
            ]
        })
        .to_string(),
    )
    .unwrap();

    let report_file = gw._dir.path().join("batch_two_writes_report.json");
    let out = run_cli(vec![
        "delegate-batch".into(),
        "--batch-file".into(),
        manifest_path.to_str().unwrap().into(),
        "--max-parallel".into(),
        "2".into(),
        "--port".into(),
        gw.port.to_string(),
        "--cdp-port".into(),
        cdp.cdp_port.to_string(),
        "--report-path".into(),
        report_file.to_str().unwrap().into(),
        "--format".into(),
        "json".into(),
    ])
    .await;
    let report = cli_json(&out, 0);

    {
        let st = cdp.state.lock().unwrap();
        assert!(
            st.scenario_errors.is_empty(),
            "scenario errors: {:?}",
            st.scenario_errors
        );
        assert!(
            st.new_tab_requests >= 1,
            "expected auto-open via /json/new for 2nd worker"
        );
        assert!(
            !st.insert_overlap_detected,
            "foreground prompt insertion overlapped across tabs"
        );
    }

    assert_eq!(report["status"], "completed");
    assert_eq!(report["max_parallel"], 2);
    assert_eq!(report["base_head"], base_sha);

    let items = report["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);

    let t0 = items[0]["target_id"].as_str().unwrap();
    let t1 = items[1]["target_id"].as_str().unwrap();
    assert_ne!(t0, t1, "concurrent workers must use distinct target_ids");

    let b0 = items[0]["isolation_branch"].as_str().unwrap();
    let b1 = items[1]["isolation_branch"].as_str().unwrap();
    assert_ne!(
        b0, b1,
        "concurrent workers must use distinct isolation_branches"
    );

    let c0 = items[0]["commit_sha"].as_str().unwrap();
    let c1 = items[1]["commit_sha"].as_str().unwrap();
    assert_ne!(
        c0, c1,
        "concurrent workers must produce distinct commit_shas"
    );

    for commit in [c0, c1] {
        let parent = String::from_utf8(git_in(gw.root(), &["rev-parse", &format!("{commit}^")]))
            .unwrap()
            .trim()
            .to_owned();
        assert_eq!(
            parent, base_sha,
            "commit {commit} must be pinned to base_sha"
        );
    }

    // Original repo must remain completely clean and untouched.
    let status_out = git_in(gw.root(), &["status", "--porcelain"]);
    assert!(
        status_out.is_empty(),
        "original repo must stay clean, got: {}",
        String::from_utf8_lossy(&status_out)
    );
    assert_eq!(
        fs::read_to_string(gw.root().join("file.txt")).unwrap(),
        "base content\n"
    );
    assert!(!gw.root().join("a.txt").exists());
    assert!(!gw.root().join("b.txt").exists());

    // Verify `gemlatch task batch-status <batch_id> --port <port>` returns persisted checkpoint.
    let batch_id = report["batch_id"].as_str().unwrap();
    let status_out = run_cli(vec![
        "task".into(),
        "batch-status".into(),
        batch_id.into(),
        "--port".into(),
        gw.port.to_string(),
    ])
    .await;
    let checkpoint = cli_json(&status_out, 0);
    assert_eq!(checkpoint["batch_id"], batch_id);
    assert_eq!(checkpoint["status"], "completed");
    assert_eq!(checkpoint["base_head"], base_sha);
    assert_eq!(checkpoint["items"].as_array().unwrap().len(), 2);
}

#[tokio::test]
async fn swarm_four_parallel_mixed_tasks_with_depends_on_and_exclusive_group() {
    let gw = GatewayGuard::spawn(false).await;
    let _base_sha = init_git_repo(gw.root());

    let intervals = Arc::new(Mutex::new(HashMap::<String, (Instant, Instant)>::new()));
    let active_now = Arc::new(AtomicUsize::new(0));
    let peak_active = Arc::new(AtomicUsize::new(0));

    let cdp = MockSwarmCdp::spawn(
        gw.port,
        gw.key.clone(),
        SwarmScenario::MixedDagAndExclusive {
            intervals: intervals.clone(),
            active_now: active_now.clone(),
            peak_active: peak_active.clone(),
            first_wave: Arc::new(tokio::sync::Barrier::new(4)),
        },
    )
    .await;

    let manifest_path = gw._dir.path().join("batch_mixed_dag.json");
    fs::write(
        &manifest_path,
        json!({
            "tasks": [
                { "id": "w1", "prompt": "w1_task", "access": "write", "exclusive_group": "g1" },
                { "id": "w2", "prompt": "w2_task", "access": "write" },
                { "id": "w3", "prompt": "w3_task", "access": "write", "exclusive_group": "g1" },
                { "id": "r1", "prompt": "r1_recon", "access": "read_only", "template": "recon" },
                { "id": "r2", "prompt": "r2_recon", "access": "read_only", "template": "recon" },
                { "id": "r3", "prompt": "r3_dep", "access": "read_only", "template": "recon", "depends_on": ["w1"] }
            ]
        })
        .to_string(),
    )
    .unwrap();

    let out = run_cli(vec![
        "delegate-batch".into(),
        "--batch-file".into(),
        manifest_path.to_str().unwrap().into(),
        "--max-parallel".into(),
        "4".into(),
        "--port".into(),
        gw.port.to_string(),
        "--cdp-port".into(),
        cdp.cdp_port.to_string(),
        "--format".into(),
        "json".into(),
    ])
    .await;
    let report = cli_json(&out, 0);
    assert_eq!(report["status"], "completed");
    assert_eq!(report["succeeded"], 6);
    assert_eq!(report["failed"], 0);
    assert_eq!(report["skipped"], 0);

    let peak = peak_active.load(Ordering::SeqCst);
    assert_eq!(peak, 4);

    let iv = intervals.lock().unwrap();
    let (w1_start, w1_end) = iv["w1_task"];
    let (w3_start, w3_end) = iv["w3_task"];
    assert!(
        w1_end <= w3_start || w3_end <= w1_start,
        "exclusive_group g1 tasks overlapped: w1=({w1_start:?}..{w1_end:?}), w3=({w3_start:?}..{w3_end:?})"
    );

    let (r3_start, _) = iv["r3_dep"];
    assert!(
        r3_start >= w1_end,
        "dependent task r3 started before dependency w1 completed"
    );

    // Distinct target_ids across concurrent wave.
    let items = report["items"].as_array().unwrap();
    let target_ids: HashSet<&str> = items
        .iter()
        .filter_map(|i| i["target_id"].as_str())
        .collect();
    assert!(
        target_ids.len() >= 2,
        "expected distinct target_ids for concurrent workers, got {target_ids:?}"
    );
}

#[tokio::test]
async fn swarm_at_capacity_reserves_one_wave_and_routes_each_read_once() {
    let count = gemlatch::delegate::MAX_PARALLEL_LIMIT;
    let gw = GatewayGuard::spawn_with_options(GatewayOptions {
        max_global_workers: Some(count),
        ..Default::default()
    })
    .await;
    init_git_repo(gw.root());
    let peak = Arc::new(AtomicUsize::new(0));
    let cdp = MockSwarmCdp::spawn(
        gw.port,
        gw.key.clone(),
        SwarmScenario::MixedDagAndExclusive {
            intervals: Default::default(),
            active_now: Default::default(),
            peak_active: peak.clone(),
            first_wave: Arc::new(Barrier::new(count)),
        },
    )
    .await;
    let tasks: Vec<_> = (0..count).map(|i| json!({
        "id":format!("r{i}"), "prompt":format!("wave_recon_{i}"), "access":"read_only", "template":"recon"
    })).collect();
    let manifest = gw._dir.path().join("capacity.json");
    fs::write(
        &manifest,
        json!({"batch_id":"capacity","max_parallel":count,"tasks":tasks}).to_string(),
    )
    .unwrap();
    let output = run_cli(vec![
        "delegate-batch".into(),
        "--batch-file".into(),
        manifest.to_str().unwrap().into(),
        "--port".into(),
        gw.port.to_string(),
        "--cdp-port".into(),
        cdp.cdp_port.to_string(),
        "--format".into(),
        "json".into(),
    ])
    .await;
    let report = cli_json(&output, 0);
    assert_eq!(report["succeeded"], count);
    assert_eq!(peak.load(Ordering::SeqCst), count);
    assert_eq!(cdp.state.lock().unwrap().total_sends, count);
    let cp: BatchCheckpoint = get_json(gw.port, "/local/batches/capacity", Duration::from_secs(5))
        .await
        .unwrap();
    // Initial reservation, one preparation wave, one save per result,
    // final batch status, and the final report path.
    assert_eq!(cp.revision, count as u64 + 4);
    assert_eq!(cp.items.len(), count);
    let mut targets = HashSet::new();
    let mut ids = HashSet::new();
    for (i, item) in cp.items.iter().enumerate() {
        assert!(targets.insert(item.target_id.as_ref().unwrap()));
        assert!(ids.insert(item.task_id.as_ref().unwrap()));
        assert_eq!(item.send_phase, "sent");
        assert!(
            item.summary
                .as_deref()
                .unwrap()
                .contains(&format!("wave_recon_{i}"))
        );
    }
}

#[tokio::test]
async fn swarm_partial_failure_does_not_cancel_sibling_worker() {
    let gw = GatewayGuard::spawn(false).await;
    let base_sha = init_git_repo(gw.root());

    let cdp = MockSwarmCdp::spawn(gw.port, gw.key.clone(), SwarmScenario::PartialFailure).await;

    let manifest_path = gw._dir.path().join("batch_partial.json");
    fs::write(
        &manifest_path,
        json!({
            "stop_on_error": false,
            "tasks": [
                { "id": "task_a", "prompt": "FAIL_TASK sibling A", "access": "write" },
                { "id": "task_b", "prompt": "OK_TASK sibling B", "access": "write" }
            ]
        })
        .to_string(),
    )
    .unwrap();

    let report_file = gw._dir.path().join("batch_partial_report.json");
    let out = run_cli(vec![
        "delegate-batch".into(),
        "--batch-file".into(),
        manifest_path.to_str().unwrap().into(),
        "--max-parallel".into(),
        "2".into(),
        "--port".into(),
        gw.port.to_string(),
        "--cdp-port".into(),
        cdp.cdp_port.to_string(),
        "--report-path".into(),
        report_file.to_str().unwrap().into(),
        "--format".into(),
        "json".into(),
    ])
    .await;
    let report = cli_json(&out, 2);
    assert_eq!(report["status"], "partial");
    assert_eq!(report["exit_reason"], "failed");
    assert_eq!(report["succeeded"], 1);
    assert_eq!(report["failed"], 1);
    assert_eq!(report["skipped"], 0);

    let items = report["items"].as_array().unwrap();
    let item_a = items.iter().find(|i| i["id"] == "task_a").unwrap();
    let item_b = items.iter().find(|i| i["id"] == "task_b").unwrap();
    assert_eq!(item_a["exit_code"], 2);
    assert_eq!(item_b["exit_code"], 0);

    let commit_b = item_b["commit_sha"].as_str().unwrap();
    let parent_b = String::from_utf8(git_in(gw.root(), &["rev-parse", &format!("{commit_b}^")]))
        .unwrap()
        .trim()
        .to_owned();
    assert_eq!(parent_b, base_sha);
    assert_eq!(
        git_in(gw.root(), &["show", &format!("{commit_b}:sibling_ok.txt")]),
        b"sibling B survived\n"
    );
    let status_out = git_in(gw.root(), &["status", "--porcelain"]);
    assert!(
        status_out.is_empty(),
        "original repo must stay clean, got: {}",
        String::from_utf8_lossy(&status_out)
    );
}

#[tokio::test]
async fn swarm_blocking_pause_preserves_completed_and_resume_skips_completed_items() {
    pause_and_resume(2, 2).await;
}

#[tokio::test]
async fn swarm_resume_reduced_parallelism_keeps_isolation() {
    for (initial, resumed) in [(2, 1), (4, 2), (4, 1)] {
        pause_and_resume(initial, resumed).await;
    }
}

async fn pause_and_resume(initial: usize, resumed: usize) {
    let gw = GatewayGuard::spawn(false).await;
    let _base_sha = init_git_repo(gw.root());

    let approval_active = Arc::new(AtomicBool::new(true));
    let sends_by_prompt = Arc::new(Mutex::new(HashMap::<String, usize>::new()));

    let cdp = MockSwarmCdp::spawn(
        gw.port,
        gw.key.clone(),
        SwarmScenario::PauseAndResume {
            approval_active: approval_active.clone(),
            t1_sent: Arc::new(Notify::new()),
            sends_by_prompt: sends_by_prompt.clone(),
        },
    )
    .await;

    let manifest_path = gw._dir.path().join("batch_pause_resume.json");
    fs::write(
        &manifest_path,
        json!({
            "tasks": [
                { "id": "t1", "prompt": "TASK_1_COMPLETE", "access": "write" },
                { "id": "t2", "prompt": "TASK_2_APPROVAL", "access": "write", "exclusive_group": "pause" },
                { "id": "t3", "prompt": "TASK_3_QUEUED", "access": "write", "exclusive_group": "pause" }
            ]
        })
        .to_string(),
    )
    .unwrap();

    // Initial run: t2 triggers needs_human (exit 4), t1 completes, t3 is never dispatched.
    let out1 = run_cli(vec![
        "delegate-batch".into(),
        "--batch-file".into(),
        manifest_path.to_str().unwrap().into(),
        "--max-parallel".into(),
        initial.to_string(),
        "--port".into(),
        gw.port.to_string(),
        "--cdp-port".into(),
        cdp.cdp_port.to_string(),
        "--format".into(),
        "json".into(),
    ])
    .await;
    let report1 = cli_json(&out1, 4);
    assert_eq!(report1["status"], "paused");
    assert_eq!(report1["paused_reason"], "needs_human");

    let items1 = report1["items"].as_array().unwrap();
    let item1 = items1.iter().find(|i| i["id"] == "t1").unwrap();
    let item3 = items1.iter().find(|i| i["id"] == "t3").unwrap();
    assert_eq!(item1["status"], "completed");
    assert_eq!(item3["status"], "skipped");
    assert_eq!(
        sends_by_prompt
            .lock()
            .unwrap()
            .get("TASK_1_COMPLETE")
            .copied()
            .unwrap_or(0),
        1
    );
    assert_eq!(
        sends_by_prompt
            .lock()
            .unwrap()
            .get("TASK_3_QUEUED")
            .copied()
            .unwrap_or(0),
        0,
        "Task 3 must never be dispatched to CDP during paused initial run"
    );

    // Clear simulated approval cards in mock CDP before resuming.
    approval_active.store(false, Ordering::SeqCst);
    {
        let mut st = cdp.state.lock().unwrap();
        for tab in &mut st.tabs {
            tab.approval_card_visible = false;
        }
    }

    let batch_id = report1["batch_id"].as_str().unwrap();
    let out2 = run_cli(vec![
        "delegate-batch".into(),
        "--resume".into(),
        batch_id.into(),
        "--max-parallel".into(),
        resumed.to_string(),
        "--port".into(),
        gw.port.to_string(),
        "--cdp-port".into(),
        cdp.cdp_port.to_string(),
        "--format".into(),
        "json".into(),
    ])
    .await;
    // Task 2 already had send_phase=="sent" + needs_human so it is preserved without unsafe replay,
    // while Task 1 is skipped (still 1 send total) and Task 3 runs and completes.
    let report2: Value = serde_json::from_slice(&out2.stdout).unwrap_or_else(|err| {
        panic!(
            "invalid resume JSON ({err}): stdout={} stderr={}",
            String::from_utf8_lossy(&out2.stdout),
            String::from_utf8_lossy(&out2.stderr)
        )
    });
    let items2 = report2["items"].as_array().unwrap();
    let resumed_t1 = items2.iter().find(|i| i["id"] == "t1").unwrap();
    let resumed_t3 = items2.iter().find(|i| i["id"] == "t3").unwrap();
    assert_eq!(resumed_t1["status"], "completed");
    assert_eq!(resumed_t3["status"], "completed");
    assert!(!gw.root().join("t3.txt").exists());
    assert_eq!(report2["base_head"], _base_sha);
    assert_eq!(
        sends_by_prompt
            .lock()
            .unwrap()
            .get("TASK_1_COMPLETE")
            .copied()
            .unwrap_or(0),
        1,
        "Task 1 must NOT be re-sent on resume"
    );
    assert_eq!(
        sends_by_prompt
            .lock()
            .unwrap()
            .get("TASK_3_QUEUED")
            .copied()
            .unwrap_or(0),
        1,
        "Task 3 must be sent exactly once on resume"
    );

    let status_out = run_cli(vec![
        "task".into(),
        "batch-status".into(),
        batch_id.into(),
        "--port".into(),
        gw.port.to_string(),
    ])
    .await;
    let checkpoint = cli_json(&status_out, 0);
    assert!(
        !checkpoint["resume_history"].as_array().unwrap().is_empty(),
        "checkpoint resume_history must be non-empty after --resume"
    );
}

#[tokio::test]
async fn swarm_resume_dispatches_once_after_before_send_approval() {
    let gw = GatewayGuard::spawn(false).await;
    init_git_repo(gw.root());
    let blocked = Arc::new(AtomicBool::new(true));
    let cdp = MockSwarmCdp::spawn(
        gw.port,
        gw.key.clone(),
        SwarmScenario::BeforeSendApproval(blocked.clone()),
    )
    .await;
    let manifest = gw._dir.path().join("approval.json");
    fs::write(
        &manifest,
        json!({"batch_id":"batch_before_send", "max_parallel":2,
        "tasks":[{"id":"writer", "prompt":"approval ".repeat(8192), "access":"write", "timeout_sec":10}]})
        .to_string(),
    )
    .unwrap();
    let run = |flag: &str, input: &str| {
        run_cli(vec![
            "delegate-batch".into(),
            flag.into(),
            input.into(),
            "--port".into(),
            gw.port.to_string(),
            "--cdp-port".into(),
            cdp.cdp_port.to_string(),
            "--format".into(),
            "json".into(),
        ])
    };
    let paused = cli_json(&run("--batch-file", manifest.to_str().unwrap()).await, 4);
    assert_eq!(paused["items"][0]["send_phase"], "not_sent");
    let progress_path = gw.runtime_dir().join("batches/batch_before_send.json");
    let before: BatchCheckpoint =
        serde_json::from_slice(&fs::read(&progress_path).unwrap()).unwrap();
    assert!(before.manifest_external);
    fs::remove_file(&manifest).unwrap();
    assert_eq!(cdp.state.lock().unwrap().total_sends, 0);
    blocked.store(false, Ordering::SeqCst);
    let resumed = cli_json(&run("--resume", "batch_before_send").await, 0);
    assert_eq!(resumed["succeeded"], 1);
    let after: BatchCheckpoint = serde_json::from_slice(&fs::read(progress_path).unwrap()).unwrap();
    assert_eq!(after.manifest_hash, before.manifest_hash);
    assert_eq!(cdp.state.lock().unwrap().total_sends, 1);
}

#[tokio::test]
async fn swarm_lost_checkpoint_stops_before_click() {
    let gw = GatewayGuard::spawn(false).await;
    init_git_repo(gw.root());
    let path = gw.runtime_dir().join("batches/batch_lost_checkpoint.json");
    let cdp =
        MockSwarmCdp::spawn(gw.port, gw.key.clone(), SwarmScenario::LoseCheckpoint(path)).await;
    let manifest = gw._dir.path().join("lost.json");
    fs::write(
        &manifest,
        json!({"batch_id":"batch_lost_checkpoint", "max_parallel":2,
        "tasks":[{"id":"writer", "prompt":"do not send", "access":"write", "timeout_sec":5}]})
        .to_string(),
    )
    .unwrap();
    let output = run_cli(vec![
        "delegate-batch".into(),
        "--batch-file".into(),
        manifest.to_str().unwrap().into(),
        "--port".into(),
        gw.port.to_string(),
        "--cdp-port".into(),
        cdp.cdp_port.to_string(),
        "--format".into(),
        "json".into(),
    ])
    .await;
    let report = cli_json(&output, 10);
    assert_eq!(report["status"], "paused");
    assert_eq!(report["items"][0]["send_phase"], "not_sent");
    assert_eq!(cdp.state.lock().unwrap().total_sends, 0);
}

#[tokio::test]
async fn swarm_send_state_unknown_is_not_resent_on_resume() {
    let gw = GatewayGuard::spawn(false).await;
    let _base_sha = init_git_repo(gw.root());

    let cdp = MockSwarmCdp::spawn(gw.port, gw.key.clone(), SwarmScenario::SendStateUnknown).await;

    let manifest_path = gw._dir.path().join("batch_send_unknown.json");
    fs::write(
        &manifest_path,
        json!({
            "tasks": [
                {
                    "id": "t_unknown",
                    "prompt": "Unconfirmed prompt send",
                    "access": "write",
                    "timeout_sec": 5
                }
            ]
        })
        .to_string(),
    )
    .unwrap();

    let out1 = run_cli(vec![
        "delegate-batch".into(),
        "--batch-file".into(),
        manifest_path.to_str().unwrap().into(),
        "--max-parallel".into(),
        "2".into(),
        "--port".into(),
        gw.port.to_string(),
        "--cdp-port".into(),
        cdp.cdp_port.to_string(),
        "--format".into(),
        "json".into(),
    ])
    .await;
    let report1 = cli_json(&out1, 16);
    assert_eq!(report1["status"], "paused");
    let batch_id = report1["batch_id"].as_str().unwrap();
    assert_eq!(report1["items"][0]["send_phase"], "send_state_unknown");
    assert_eq!(cdp.state.lock().unwrap().total_sends, 1);

    let status_out = run_cli(vec![
        "task".into(),
        "batch-status".into(),
        batch_id.into(),
        "--port".into(),
        gw.port.to_string(),
    ])
    .await;
    let checkpoint = cli_json(&status_out, 0);
    assert_eq!(checkpoint["items"][0]["send_phase"], "send_state_unknown");

    // Resume must NOT re-send an item whose send_phase is send_state_unknown.
    let out2 = run_cli(vec![
        "delegate-batch".into(),
        "--resume".into(),
        batch_id.into(),
        "--max-parallel".into(),
        "2".into(),
        "--port".into(),
        gw.port.to_string(),
        "--cdp-port".into(),
        cdp.cdp_port.to_string(),
        "--format".into(),
        "json".into(),
    ])
    .await;
    let report2 = cli_json(&out2, 16);
    assert_eq!(report2["items"][0]["send_phase"], "send_state_unknown");
    assert_eq!(
        cdp.state.lock().unwrap().total_sends,
        1,
        "send_state_unknown item must NOT be re-sent on resume"
    );
}

#[tokio::test]
async fn swarm_legacy_active_lease_blocks_parallel_batch_start() {
    let gw = GatewayGuard::spawn(false).await;
    let _base_sha = init_git_repo(gw.root());
    let (dummy_cdp_port, cdp_hits) = spawn_counting_listener().await;

    let abs_root = fs::canonicalize(gw.root()).unwrap();
    let legacy_lease = Lease {
        task_id: "task_20261215_000001_aabbcc".into(),
        original_root: abs_root.clone(),
        active_root: abs_root,
        worker_pid: Some(std::process::id()),
        expires_at: Utc::now() + TimeDelta::seconds(3600),
        isolation: None,
    };
    let lease_path = gw.runtime_dir().join("isolation_lease.json");
    fs::create_dir_all(lease_path.parent().unwrap()).unwrap();
    fs::write(
        &lease_path,
        serde_json::to_vec_pretty(&legacy_lease).unwrap(),
    )
    .unwrap();

    let manifest_path = gw._dir.path().join("batch_legacy_conflict.json");
    fs::write(
        &manifest_path,
        json!({
            "tasks": [
                { "id": "t1", "prompt": "Blocked by legacy lease", "access": "write" }
            ]
        })
        .to_string(),
    )
    .unwrap();

    let out = run_cli(vec![
        "delegate-batch".into(),
        "--batch-file".into(),
        manifest_path.to_str().unwrap().into(),
        "--max-parallel".into(),
        "2".into(),
        "--port".into(),
        gw.port.to_string(),
        "--cdp-port".into(),
        dummy_cdp_port.to_string(),
        "--format".into(),
        "json".into(),
    ])
    .await;
    let err_json = cli_json(&out, 11);
    assert_eq!(err_json["reason"], "workspace_conflict");
    assert_eq!(
        cdp_hits.load(Ordering::SeqCst),
        0,
        "legacy active lease conflict must fail before any CDP request"
    );
}

#[tokio::test]
async fn swarm_batch_cancel_command_cancels_active_batch() {
    let gw = GatewayGuard::spawn(false).await;
    let _base_sha = init_git_repo(gw.root());

    let cdp = MockSwarmCdp::spawn(gw.port, gw.key.clone(), SwarmScenario::SlowForCancel).await;

    let batch_id = "batch_20261215_cancel_e2e";
    let manifest_path = gw._dir.path().join("batch_cancel.json");
    fs::write(
        &manifest_path,
        json!({
            "batch_id": batch_id,
            "tasks": [
                { "id": "slow_1", "prompt": "Slow task 1", "access": "write" },
                { "id": "slow_2", "prompt": "Slow task 2", "access": "write" },
                { "id": "queued_3", "prompt": "Queued 3", "access": "write", "timeout_sec": 4 }
            ]
        })
        .to_string(),
    )
    .unwrap();

    let mut batch_child = ChildGuard(
        Command::new(env!("CARGO_BIN_EXE_gemlatch"))
            .args([
                "delegate-batch",
                "--batch-file",
                manifest_path.to_str().unwrap(),
                "--max-parallel",
                "2",
                "--port",
                &gw.port.to_string(),
                "--cdp-port",
                &cdp.cdp_port.to_string(),
                "--format",
                "json",
            ])
            .env("GEMLATCH_NO_NOTIFY", "1")
            .env("GEMLATCH_SWARM_STAGGER_MS", "0")
            .env_remove("GEMLATCH_MENTION")
            .env_remove("GEMLATCH_UI_MODE")
            .env_remove("GEMLATCH_WEB_MODEL")
            .env_remove("GEMLATCH_READY_TIMEOUT_SEC")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );

    // Wait until both tasks appear active on /health.
    let deadline = Instant::now() + Duration::from_secs(20);
    let active_ids: Vec<String> = loop {
        if let Some(status) = batch_child.0.try_wait().unwrap() {
            panic!("delegate-batch exited prematurely before cancel: {status}");
        }
        if let Ok(health) = get_json::<Value>(gw.port, "/health", Duration::from_secs(2)).await
            && let Some(ids) = health["active_task_ids"].as_array()
            && ids.len() == 2
        {
            break ids
                .iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect();
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for 2 active tasks on /health"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    };

    // Verify POST /local/batches/{batch_id}/item updated task_id and send_phase mid-flight
    // while both workers are still active (before either finishes).
    let item_patch_deadline = Instant::now() + Duration::from_secs(5);
    let live_cp: BatchCheckpoint = loop {
        let cp: BatchCheckpoint = get_json(
            gw.port,
            &format!("/local/batches/{batch_id}"),
            Duration::from_secs(3),
        )
        .await
        .unwrap();
        if cp.items.len() == 3
            && cp
                .items
                .iter()
                .take(2)
                .all(|item| item.task_id.is_some() && item.send_phase == "sent")
        {
            break cp;
        }
        assert!(
            Instant::now() < item_patch_deadline,
            "timed out waiting for /local/batches/{{batch_id}}/item updates; items={:?}",
            cp.items
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert_eq!(live_cp.items.len(), 3);
    for item in live_cp.items.iter().take(2) {
        assert!(
            item.task_id
                .as_deref()
                .is_some_and(|tid| active_ids.iter().any(|a| a == tid)),
            "expected live checkpoint item {} to record active task_id, got {:?}",
            item.id,
            item.task_id
        );
        assert_eq!(
            item.send_phase, "sent",
            "expected live checkpoint item {} send_phase='sent', got {:?}",
            item.id, item.send_phase
        );
        assert!(
            item.worker_pid.is_some(),
            "expected live checkpoint item {} to record worker_pid",
            item.id
        );
    }

    let duplicate = run_cli(vec![
        "delegate-batch".into(),
        "--resume".into(),
        batch_id.into(),
        "--port".into(),
        gw.port.to_string(),
        "--cdp-port".into(),
        cdp.cdp_port.to_string(),
        "--format".into(),
        "json".into(),
    ])
    .await;
    cli_json(&duplicate, 11);
    let cancel_out = run_cli(vec![
        "task".into(),
        "batch-cancel".into(),
        batch_id.into(),
        "--port".into(),
        gw.port.to_string(),
        "--abort-inflight".into(),
    ])
    .await;
    let cancel_json = cli_json(&cancel_out, 0);
    let cancelled: HashSet<String> = cancel_json["cancelled_task_ids"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str().map(str::to_owned))
        .collect();
    for tid in &active_ids {
        assert!(
            cancelled.contains(tid),
            "expected cancelled_task_ids to contain {tid}, got {cancelled:?}"
        );
    }

    // Ensure the delegate-batch process exits cleanly without hanging.
    let exit_deadline = Instant::now() + Duration::from_secs(20);
    let exit_status = loop {
        if let Some(status) = batch_child.0.try_wait().unwrap() {
            break status;
        }
        assert!(
            Instant::now() < exit_deadline,
            "delegate-batch hung after batch-cancel"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    assert_eq!(exit_status.code(), Some(6));
    let saved: BatchCheckpoint = get_json(
        gw.port,
        &format!("/local/batches/{batch_id}"),
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    assert_eq!(saved.status, "cancelled");
    assert_eq!(saved.items[2].send_phase, "not_sent");
    assert!(saved.items[2].task_id.is_none());
    assert_eq!(cdp.state.lock().unwrap().total_sends, 2);
}

#[tokio::test]
async fn large_checkpoint_reuses_manifest_and_summary_tracks_live_progress() {
    let gw = GatewayGuard::spawn(false).await;
    let timeout = Duration::from_secs(10);
    let path = "/local/batches/large";
    let tasks: Vec<_> = (0..3)
        .map(|i| json!({"id":format!("t{i}"),"prompt":"x".repeat(800_000)}))
        .collect();
    let mut cp = json!({"schema_version":2, "batch_id":"large", "status":"running",
        "max_parallel":2, "manifest_json":{"tasks": tasks},
        "items":[{"id":"t0","status":"queued"},{"id":"t1","index":1,"status":"queued"},{"id":"t2","index":2,"status":"queued"}]});
    let ack: Value = post_json(gw.port, path, &cp, timeout).await.unwrap();
    let progress = gw.runtime_dir().join("batches/large.json");
    let stored = fs::read(&progress).unwrap();
    assert!(stored.len() < 8192);
    let record: BatchCheckpoint = serde_json::from_slice(&stored).unwrap();
    assert!(record.manifest_external && record.manifest_json.is_none());
    let manifest_path = progress.with_file_name(format!("{}.manifest", record.manifest_hash));
    let mtime = fs::metadata(&manifest_path).unwrap().modified().unwrap();
    let history = "/local/batches?summary=true";
    let list: Value = get_json(gw.port, history, timeout).await.unwrap();
    assert_eq!(list[0]["by_status"]["queued"], 3);
    assert!(list[0].get("manifest_json").is_none());
    let manifest = cp["manifest_json"].take();
    cp["revision"] = ack["revision"].clone();
    cp["items"][0]["status"] = json!("running");
    cp["manifest_hash"] = json!("stale");
    assert!(
        post_json::<Value>(gw.port, path, &cp, timeout)
            .await
            .is_err()
    );
    cp["manifest_hash"] = ack["manifest_hash"].clone();
    post_json::<Value>(gw.port, path, &cp, timeout)
        .await
        .unwrap();
    assert_eq!(
        fs::metadata(&manifest_path).unwrap().modified().unwrap(),
        mtime
    );
    let full: BatchCheckpoint = get_json(gw.port, path, timeout).await.unwrap();
    assert_eq!(full.manifest_json.as_ref(), Some(&manifest));
    assert_eq!(full.saved_manifest_hash(), full.manifest_hash);
    assert!(!full.manifest_external);
    fs::write(progress.with_file_name("broken.json"), "{").unwrap();
    let list: Value = get_json(gw.port, history, timeout).await.unwrap();
    assert_eq!(list[0]["status"], "unreadable");
    assert_eq!(list[1]["by_status"]["running"], 1);
    let output = run_cli(vec![
        "task".into(),
        "batch-status".into(),
        "large".into(),
        "--summary".into(),
        "--port".into(),
        gw.port.to_string(),
    ])
    .await;
    assert_eq!(cli_json(&output, 0), list[1]);
    fs::write(&manifest_path, "{}").unwrap();
    assert!(get_json::<Value>(gw.port, path, timeout).await.is_err());
    fs::remove_file(&manifest_path).unwrap();
    assert!(
        post_json::<Value>(
            gw.port,
            &format!("{path}/item"),
            &json!({"index":0,"send_phase":"sending"}),
            timeout
        )
        .await
        .is_err()
    );
}

#[tokio::test]
async fn swarm_resume_rejects_tampered_v2_manifest() {
    let gw = GatewayGuard::spawn(false).await;
    init_git_repo(gw.root());
    let batch_id = "batch_20261215_tamper";
    let now = Utc::now().to_rfc3339();
    let manifest = json!({"batch_id":batch_id,"max_parallel":2,"tasks":[{"id":"writer","prompt":"original","access":"write"}]});
    let cp = BatchCheckpoint {
        schema_version: BATCH_CHECKPOINT_SCHEMA_VERSION,
        batch_id: batch_id.into(),
        status: "paused".into(),
        max_parallel: 2,
        manifest_json: Some(manifest),
        items: vec![BatchCheckpointItem {
            id: "writer".into(),
            index: 0,
            status: "queued".into(),
            send_phase: "not_sent".into(),
            updated_at: now.clone(),
            ..Default::default()
        }],
        created_at: now.clone(),
        updated_at: now,
        ..Default::default()
    };
    post_json::<Value>(
        gw.port,
        &format!("/local/batches/{batch_id}"),
        &serde_json::to_value(cp).unwrap(),
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    let path = gw
        .runtime_dir()
        .join("batches")
        .join(format!("{batch_id}.json"));
    let mut saved: BatchCheckpoint = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    saved.manifest_json.as_mut().unwrap()["tasks"][0]["prompt"] = json!("tampered");
    fs::write(&path, serde_json::to_vec(&saved).unwrap()).unwrap();
    let output = run_cli(vec![
        "delegate-batch".into(),
        "--resume".into(),
        batch_id.into(),
        "--max-parallel".into(),
        "2".into(),
        "--port".into(),
        gw.port.to_string(),
        "--cdp-port".into(),
        "1".into(),
        "--format".into(),
        "json".into(),
    ])
    .await;
    assert_eq!(cli_json(&output, 1)["reason"], "local_error");
}

#[tokio::test]
async fn swarm_resume_never_replays_crashed_running_item_without_task_id() {
    let gw = GatewayGuard::spawn(false).await;
    let base_sha = init_git_repo(gw.root());

    let approval_active = Arc::new(AtomicBool::new(false));
    let sends_by_prompt = Arc::new(Mutex::new(HashMap::<String, usize>::new()));

    let cdp = MockSwarmCdp::spawn(
        gw.port,
        gw.key.clone(),
        SwarmScenario::PauseAndResume {
            approval_active,
            t1_sent: Arc::new(Notify::new()),
            sends_by_prompt: sends_by_prompt.clone(),
        },
    )
    .await;

    let batch_id = "batch_20261215_crash_resume";
    let now = Utc::now().to_rfc3339();
    let manifest_json = json!({
        "batch_id": batch_id,
        "max_parallel": 2,
        "tasks": [
            { "id": "item_0", "prompt": "ITEM_0_ALREADY_COMPLETED", "access": "write" },
            { "id": "item_1", "prompt": "ITEM_1_CRASHED_RUNNING", "access": "write" },
            { "id": "item_2", "prompt": "ITEM_2_QUEUED_READY", "access": "write" }
        ]
    });
    let seeded = BatchCheckpoint {
        schema_version: 1,
        batch_id: batch_id.into(),
        status: "running".into(),
        max_parallel: 2,
        revision: 1,
        base_head: Some(base_sha),
        workspace_root: Some(gw.root().to_path_buf()),
        manifest_hash: "seeded_crash_hash".into(),
        manifest_json: Some(manifest_json),
        created_at: now.clone(),
        updated_at: now.clone(),
        items: vec![
            BatchCheckpointItem {
                id: "item_0".into(),
                index: 0,
                task_id: Some("task_prior_completed_0".into()),
                status: "completed".into(),
                send_phase: "sent".into(),
                exit_code: Some(0),
                exit_reason: Some("completed".into()),
                updated_at: now.clone(),
                ..Default::default()
            },
            BatchCheckpointItem {
                id: "item_1".into(),
                index: 1,
                task_id: None,
                status: "running".into(),
                send_phase: "not_sent".into(),
                updated_at: now.clone(),
                ..Default::default()
            },
            BatchCheckpointItem {
                id: "item_2".into(),
                index: 2,
                task_id: None,
                status: "queued".into(),
                send_phase: "not_sent".into(),
                updated_at: now,
                ..Default::default()
            },
        ],
        ..Default::default()
    };

    // Emulate a persisted v1 checkpoint without running the new gateway's write path.
    let checkpoint_path = gw
        .runtime_dir()
        .join("batches")
        .join(format!("{batch_id}.json"));
    fs::create_dir_all(checkpoint_path.parent().unwrap()).unwrap();
    fs::write(&checkpoint_path, serde_json::to_vec(&seeded).unwrap()).unwrap();

    let out = run_cli(vec![
        "delegate-batch".into(),
        "--resume".into(),
        batch_id.into(),
        "--max-parallel".into(),
        "2".into(),
        "--port".into(),
        gw.port.to_string(),
        "--cdp-port".into(),
        cdp.cdp_port.to_string(),
        "--format".into(),
        "json".into(),
    ])
    .await;
    // Item 1 becomes send_state_unknown (EXIT_SEND_STATE_UNKNOWN), item 2 completes (0).
    let unknown_send_code = gemlatch::delegate::EXIT_SEND_STATE_UNKNOWN;
    let report = cli_json(&out, unknown_send_code);
    let upgraded: BatchCheckpoint =
        serde_json::from_slice(&fs::read(checkpoint_path).unwrap()).unwrap();
    assert_eq!(upgraded.schema_version, BATCH_CHECKPOINT_SCHEMA_VERSION);
    assert_eq!(upgraded.manifest_hash, upgraded.saved_manifest_hash());
    let items = report["items"].as_array().unwrap();
    assert_eq!(items.len(), 3);

    let item0 = items.iter().find(|i| i["id"] == "item_0").unwrap();
    let item1 = items.iter().find(|i| i["id"] == "item_1").unwrap();
    let item2 = items.iter().find(|i| i["id"] == "item_2").unwrap();

    assert_eq!(item0["status"], "completed");
    assert_eq!(item1["status"], "send_state_unknown");
    assert_eq!(item1["send_phase"], "send_state_unknown");
    assert_eq!(item1["exit_code"], unknown_send_code);
    assert_eq!(item1["exit_reason"], "send_state_unknown");
    assert_eq!(item2["status"], "completed");
    assert_eq!(item2["exit_code"], 0);
    assert_eq!(item2["send_phase"], "sent");
    assert!(item2["task_id"].as_str().is_some());

    {
        let counts = sends_by_prompt.lock().unwrap();
        assert_eq!(
            counts.get("ITEM_0_ALREADY_COMPLETED").copied().unwrap_or(0),
            0,
            "completed item 0 must NOT be re-sent on resume"
        );
        assert_eq!(
            counts.get("ITEM_1_CRASHED_RUNNING").copied().unwrap_or(0),
            0,
            "crashed running item 1 without task_id must NOT be re-sent on resume"
        );
        assert_eq!(
            counts.get("ITEM_2_QUEUED_READY").copied().unwrap_or(0),
            1,
            "queued item 2 must be dispatched exactly once on resume"
        );
    }
    assert_eq!(
        cdp.state.lock().unwrap().total_sends,
        1,
        "only item 2 should be sent to CDP during resume"
    );

    // Verify persisted checkpoint reflects item 1 as send_state_unknown and item 2 updated via /item.
    let final_cp: BatchCheckpoint = get_json(
        gw.port,
        &format!("/local/batches/{batch_id}"),
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    assert_eq!(final_cp.items[1].status, "send_state_unknown");
    assert_eq!(final_cp.items[1].send_phase, "send_state_unknown");
    assert_eq!(final_cp.items[1].exit_code, Some(unknown_send_code));
    assert_eq!(final_cp.items[2].status, "completed");
    assert_eq!(final_cp.items[2].send_phase, "sent");
    assert!(final_cp.items[2].task_id.is_some());
    assert!(final_cp.items[2].worker_pid.is_some());
}

#[tokio::test]
async fn standalone_delegate_concurrent_completes_incrementally_and_requires_isolate_for_writes() {
    let gw = GatewayGuard::spawn(false).await;
    let slow_claimed = Arc::new(Notify::new());
    let release_slow = Arc::new(Notify::new());
    let cdp = MockSwarmCdp::spawn(
        gw.port,
        gw.key.clone(),
        SwarmScenario::StandaloneConcurrentIncremental {
            slow_claimed: slow_claimed.clone(),
            release_slow: release_slow.clone(),
        },
    )
    .await;

    let slow_port = gw.port;
    let slow_cdp_port = cdp.cdp_port;
    let slow_handle = tokio::spawn(async move {
        run_cli(vec![
            "delegate".into(),
            "--prompt".into(),
            "SLOW_RECON inspect architecture".into(),
            "--template".into(),
            "recon".into(),
            "--concurrent".into(),
            "--port".into(),
            slow_port.to_string(),
            "--cdp-port".into(),
            slow_cdp_port.to_string(),
            "--format".into(),
            "json".into(),
        ])
        .await
    });

    tokio::time::timeout(Duration::from_secs(15), slow_claimed.notified())
        .await
        .expect("slow concurrent task should claim and hold active slot");

    // While SLOW_RECON is still running, FAST_RECON runs concurrently and finishes first.
    let fast_out = run_cli(vec![
        "delegate".into(),
        "--prompt".into(),
        "FAST_RECON inspect cli".into(),
        "--template".into(),
        "recon".into(),
        "--concurrent".into(),
        "--port".into(),
        gw.port.to_string(),
        "--cdp-port".into(),
        cdp.cdp_port.to_string(),
        "--format".into(),
        "json".into(),
    ])
    .await;
    let fast_report = cli_json(&fast_out, 0);
    assert_eq!(fast_report["status"], "completed");
    assert!(
        fast_report["summary"]
            .as_str()
            .unwrap_or("")
            .contains("FAST_RECON")
    );
    assert!(
        !slow_handle.is_finished(),
        "fast task must return before slow task finishes"
    );

    // Concurrent write without --isolate must fail closed before touching CDP.
    let bad_write = run_cli(vec![
        "delegate".into(),
        "--prompt".into(),
        "UNSAFE_WRITE edit file".into(),
        "--template".into(),
        "build".into(),
        "--concurrent".into(),
        "--port".into(),
        gw.port.to_string(),
        "--cdp-port".into(),
        cdp.cdp_port.to_string(),
        "--format".into(),
        "json".into(),
    ])
    .await;
    assert_eq!(bad_write.status.code(), Some(1));

    // Release slow task and confirm both finished cleanly on distinct tasks/tabs.
    release_slow.notify_one();
    let slow_out = slow_handle.await.unwrap();
    let slow_report = cli_json(&slow_out, 0);
    assert_eq!(slow_report["status"], "completed");
    assert!(
        slow_report["summary"]
            .as_str()
            .unwrap_or("")
            .contains("SLOW_RECON")
    );
    assert_ne!(fast_report["task_id"], slow_report["task_id"]);
    assert_ne!(fast_report["target_id"], slow_report["target_id"]);
    assert!(
        !cdp.state.lock().unwrap().insert_overlap_detected,
        "concurrent standalone delegates must serialize foreground UI insertion"
    );
}

#[tokio::test]
async fn mcp_batch_submit_wait_status_and_cancel_use_durable_background_runs() {
    let mut gw = GatewayGuard::spawn(false).await;
    fs::write(
        gw.root().join("context.txt"),
        "fixed benchmark context for both workers\n",
    )
    .unwrap();
    let _base = init_git_repo(gw.root());
    let context_path = gw.root().join("context.txt").to_string_lossy().into_owned();
    let cdp = MockSwarmCdp::spawn(
        gw.port,
        gw.key.clone(),
        SwarmScenario::Benchmark {
            expect_context: true,
        },
    )
    .await;

    let submit_args = json!({
        "manifest": {
            "defaults": {
                "isolate": true,
                "context_files": [context_path]
            },
            "tasks": [
                {"id": "one", "prompt": "BENCHMARK_TASK_ONE", "access": "write"},
                {"id": "two", "prompt": "BENCHMARK_TASK_TWO", "access": "write"}
            ]
        },
        "max_parallel": 2,
        "cdp_port": cdp.cdp_port,
        "idempotency_key": "mcp-batch-retry-test"
    });
    // No guarantee which request wins the lock: exactly one submission may
    // create the batch, and the other must replay the same ID.
    let (first, second) = tokio::join!(
        mcp_call(gw.port, &gw.key, 1, "batch_submit", submit_args.clone()),
        mcp_call(gw.port, &gw.key, 99, "batch_submit", submit_args.clone()),
    );
    assert_ne!(first["result"]["isError"], true, "{first}");
    assert_ne!(second["result"]["isError"], true, "{second}");
    let first = &first["result"]["structuredContent"];
    let second = &second["result"]["structuredContent"];
    assert_ne!(first["idempotent_replay"], second["idempotent_replay"]);
    let (submitted, replay) = if first["idempotent_replay"] == false {
        (first, second)
    } else {
        (second, first)
    };
    let batch_id = submitted["batch_id"].as_str().unwrap().to_owned();
    assert_eq!(replay["batch_id"], batch_id);
    assert_eq!(replay["idempotent_replay"], true);
    let collision = mcp_call(
        gw.port,
        &gw.key,
        100,
        "batch_submit",
        json!({
            "manifest": {"tasks": [{"id": "different", "prompt": "OTHER_TASK", "access": "write"}]},
            "max_parallel": 1,
            "cdp_port": cdp.cdp_port,
            "idempotency_key": "mcp-batch-retry-test"
        }),
    )
    .await;
    assert_eq!(collision["result"]["isError"], true, "{collision}");
    let initial_token = submitted["next_token"]
        .as_str()
        .expect("batch_submit must return an initial next_token")
        .to_owned();
    assert_eq!(
        submitted["token"].as_str(),
        Some(initial_token.as_str()),
        "batch_submit should expose the same initial token under token/next_token"
    );
    assert!(submitted["checkpoint_path"].is_string(), "{submitted}");
    let mut token = Some(initial_token);

    let mut completed = None;
    for call_id in 2..16 {
        let mut arguments = json!({"batch_id": batch_id, "timeout_ms": 5_000});
        if let Some(token) = &token {
            arguments["after_token"] = token.clone().into();
        }
        let waited = mcp_call(gw.port, &gw.key, call_id, "batch_wait", arguments).await;
        assert_ne!(waited["result"]["isError"], true, "{waited}");
        let value = &waited["result"]["structuredContent"];
        token = value["next_token"].as_str().map(str::to_owned);
        if value["status"] == "completed" {
            completed = Some(value.clone());
            break;
        }
    }
    let completed = completed.unwrap_or_else(|| {
        panic!(
            "MCP batch_wait should observe completion; last token={token:?}; checkpoint={:?}; scheduler={:?}",
            std::fs::read_to_string(gw.runtime_dir().join("batches").join(format!("{batch_id}.json"))).ok(),
            std::fs::read_to_string(gw.runtime_dir().join("batches").join(format!("{batch_id}.scheduler.stderr.log"))).ok()
        )
    });
    assert_eq!(completed["summary"]["succeeded"], 2);
    assert!(completed["checkpoint_path"].is_string(), "{completed}");
    assert!(
        completed["metrics"]["mcp_tool_calls"]
            .as_u64()
            .is_some_and(|calls| calls > 0),
        "{completed}"
    );
    assert_eq!(completed["results"].as_array().unwrap().len(), 2);
    assert_eq!(completed["results"][0]["summary"], "benchmark-complete");
    assert!(
        completed["results"][0]["metrics"]["generation_ms"]
            .as_u64()
            .is_some()
    );
    let status = mcp_call(
        gw.port,
        &gw.key,
        20,
        "batch_status",
        json!({"batch_id": batch_id}),
    )
    .await;
    assert_eq!(status["result"]["structuredContent"]["status"], "completed");
    assert!(
        status["result"]["structuredContent"]["checkpoint_path"].is_string(),
        "{status}"
    );
    assert_eq!(
        status["result"]["structuredContent"]["next_token"]
            .as_str()
            .unwrap()
            .len(),
        64
    );
    let completed_token = status["result"]["structuredContent"]["next_token"]
        .as_str()
        .unwrap()
        .to_owned();
    let wait_started = tokio::time::Instant::now();
    let terminal_wait = mcp_call(
        gw.port,
        &gw.key,
        21,
        "batch_wait",
        json!({
            "batch_id": batch_id,
            "after_token": completed_token,
            "timeout_ms": 5000
        }),
    )
    .await;
    assert_eq!(
        terminal_wait["result"]["structuredContent"]["timed_out"], false,
        "{terminal_wait}"
    );
    assert!(
        wait_started.elapsed() < Duration::from_secs(2),
        "terminal batch_wait with an unchanged after_token must return immediately"
    );
    let checkpoint: BatchCheckpoint = get_json(
        gw.port,
        &format!("/local/batches/{batch_id}"),
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    let manifest = checkpoint.manifest_json.expect("saved manifest");
    assert_eq!(manifest["tasks"][0]["context_files"][0], "context.txt");
    assert_eq!(manifest["tasks"][1]["context_files"][0], "context.txt");
    assert!(
        cdp.state.lock().unwrap().scenario_errors.is_empty(),
        "{:?}",
        cdp.state.lock().unwrap().scenario_errors
    );

    // Replay the submitted request through a fresh process backed by the
    // same runtime, as a caller would after losing a receipt or reconnecting.
    gw.restart().await;
    let after_restart = mcp_call(gw.port, &gw.key, 23, "batch_submit", submit_args).await;
    assert_ne!(after_restart["result"]["isError"], true, "{after_restart}");
    let after_restart = &after_restart["result"]["structuredContent"];
    assert_eq!(after_restart["idempotent_replay"], true);
    assert_eq!(after_restart["batch_id"], batch_id);
    assert_eq!(after_restart["status"], "completed");

    let slow_cdp = MockSwarmCdp::spawn(gw.port, gw.key.clone(), SwarmScenario::SlowForCancel).await;
    let submitted = mcp_call(
        gw.port,
        &gw.key,
        30,
        "batch_submit",
        json!({
            "manifest": {
                "tasks": [{"id": "slow", "prompt": "BENCHMARK_CANCEL", "access": "write"}]
            },
            "max_parallel": 1,
            "cdp_port": slow_cdp.cdp_port
        }),
    )
    .await;
    let cancel_id = submitted["result"]["structuredContent"]["batch_id"]
        .as_str()
        .unwrap()
        .to_owned();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let cancelled = mcp_call(
        gw.port,
        &gw.key,
        31,
        "batch_cancel",
        json!({"batch_id": cancel_id, "abort_inflight": true}),
    )
    .await;
    assert_ne!(cancelled["result"]["isError"], true, "{cancelled}");
    assert_eq!(
        cancelled["result"]["structuredContent"]["batch"]["status"],
        "cancelled"
    );
}

#[tokio::test]
async fn queued_batch_cancel_immediately_marks_cancelled_without_dispatch() {
    let gw = GatewayGuard::spawn(false).await;
    let base = init_git_repo(gw.root());
    let cdp = MockSwarmCdp::spawn(gw.port, gw.key.clone(), SwarmScenario::SlowForCancel).await;
    let batch_id = "batch_20261215_queued_cancel";
    let now = Utc::now().to_rfc3339();
    let checkpoint = json!({
        "schema_version": BATCH_CHECKPOINT_SCHEMA_VERSION,
        "batch_id": batch_id,
        "status": "queued",
        "max_parallel": 1,
        "workspace_root": gw.root().to_string_lossy(),
        "revision": 0,
        "manifest_json": {
            "batch_id": batch_id,
            "base_ref": base,
            "tasks": [{
                "id": "queued",
                "prompt": "QUEUED_TASK_MUST_NOT_DISPATCH",
                "access": "write",
                "isolate": true
            }]
        },
        "items": [{
            "id": "queued",
            "index": 0,
            "status": "queued",
            "send_phase": "not_sent",
            "updated_at": now
        }],
        "created_at": now,
        "updated_at": now
    });
    let saved: Value = post_json(
        gw.port,
        &format!("/local/batches/{batch_id}"),
        &checkpoint,
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    assert_eq!(saved["status"], "queued");
    assert_eq!(saved["revision"], 1);

    // No delay: cancel while the checkpoint is still queued.
    let cancelled = mcp_call(
        gw.port,
        &gw.key,
        40,
        "batch_cancel",
        json!({"batch_id": batch_id}),
    )
    .await;
    assert_ne!(cancelled["result"]["isError"], true, "{cancelled}");
    let snapshot = &cancelled["result"]["structuredContent"]["batch"];
    assert_eq!(snapshot["status"], "cancelled");
    assert_eq!(snapshot["revision"], 2);

    let resumed = run_cli(vec![
        "delegate-batch".into(),
        "--resume".into(),
        batch_id.into(),
        "--port".into(),
        gw.port.to_string(),
        "--cdp-port".into(),
        cdp.cdp_port.to_string(),
        "--format".into(),
        "json".into(),
    ])
    .await;
    let error = cli_json(&resumed, 1);
    assert!(
        error["detail"].as_str().unwrap_or("").contains("cancelled"),
        "{error}"
    );
    assert_eq!(
        cdp.state.lock().unwrap().total_sends,
        0,
        "a cancelled queued batch must not dispatch a scheduler or worker"
    );
}

#[tokio::test]
async fn mcp_batch_submit_rejects_preset_bypass_and_attach_any() {
    let gw = GatewayGuard::spawn(false).await;
    for (call_id, command) in [" preset:check && echo pwn", "preset:", "\tpreset:foo"]
        .into_iter()
        .enumerate()
    {
        let denied = mcp_call(
            gw.port,
            &gw.key,
            50 + call_id as u64,
            "batch_submit",
            json!({
                "manifest": {
                    "tasks": [{
                        "id": "preset",
                        "prompt": "must not run",
                        "access": "write",
                        "acceptance": [command]
                    }]
                }
            }),
        )
        .await;
        assert_eq!(denied["result"]["isError"], true, "{denied}");
        assert!(
            mcp_result_text(&denied).contains("preset"),
            "command={command:?}, response={denied}"
        );
    }
    let unknown = mcp_call(
        gw.port,
        &gw.key,
        59,
        "batch_submit",
        json!({
            "manifest": {
                "tasks": [{
                    "id": "unknown_preset",
                    "prompt": "must not run",
                    "access": "write",
                    "acceptance": ["preset:not_configured"]
                }]
            }
        }),
    )
    .await;
    assert_eq!(unknown["result"]["isError"], true, "{unknown}");
    assert!(
        mcp_result_text(&unknown).contains("unknown preset"),
        "{unknown}"
    );

    for manifest in [
        json!({
            "defaults": {"attach_any": true},
            "tasks": [{"id": "defaults", "prompt": "must not run", "access": "write"}]
        }),
        json!({
            "tasks": [{
                "id": "item",
                "prompt": "must not run",
                "access": "write",
                "attach_any": true
            }]
        }),
    ] {
        let denied = mcp_call(
            gw.port,
            &gw.key,
            60,
            "batch_submit",
            json!({"manifest": manifest}),
        )
        .await;
        assert_eq!(denied["result"]["isError"], true, "{denied}");
        assert!(mcp_result_text(&denied).contains("attach_any"), "{denied}");
    }
}

#[tokio::test]
async fn gemini_web_origin_cannot_discover_or_call_batch_orchestration_tools() {
    let gw = GatewayGuard::spawn(false).await;
    let list_body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/list"
    })
    .to_string();
    let raw = mcp_post_raw_with_origin(
        gw.port,
        &gw.key,
        &list_body,
        Some("https://gemini.google.com"),
    )
    .await;
    let (_, response) = raw.split_once("\r\n\r\n").unwrap();
    let rpc_text = response
        .lines()
        .find_map(|line| line.strip_prefix("data: "))
        .unwrap_or(response);
    let listed: Value = serde_json::from_str(rpc_text).unwrap();
    let names = listed["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|tool| tool["name"].as_str())
        .collect::<Vec<_>>();
    assert!(names.contains(&"get_pending_task"));
    assert!(!names.iter().any(|name| matches!(
        *name,
        "batch_submit" | "batch_status" | "batch_wait" | "batch_cancel"
    )));

    let call_body = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "batch_submit",
            "arguments": {"manifest": {"tasks": [{"prompt": "must not run"}]}}
        }
    })
    .to_string();
    let raw = mcp_post_raw_with_origin(
        gw.port,
        &gw.key,
        &call_body,
        Some("https://gemini.google.com"),
    )
    .await;
    let (_, response) = raw.split_once("\r\n\r\n").unwrap();
    let rpc_text = response
        .lines()
        .find_map(|line| line.strip_prefix("data: "))
        .unwrap_or(response);
    let denied: Value = serde_json::from_str(rpc_text).unwrap();
    assert_eq!(denied["result"]["isError"], true);
    assert!(mcp_result_text(&denied).contains("host-only"), "{denied}");
}

#[tokio::test]
async fn batch_tools_require_verified_loopback_without_proxy_metadata() {
    let gw = GatewayGuard::spawn(false).await;
    let local_host = format!("127.0.0.1:{}", gw.port);
    let list_body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/list"
    })
    .to_string();
    let call_body = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "batch_status",
            "arguments": {"batch_id": "batch_20261215_missing"}
        }
    })
    .to_string();

    let raw = mcp_post_raw_with_headers(gw.port, &gw.key, &list_body, &local_host, &[]).await;
    let listed = mcp_raw_json(&raw);
    let names = listed["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|tool| tool["name"].as_str())
        .collect::<Vec<_>>();
    for tool in ["batch_submit", "batch_status", "batch_wait", "batch_cancel"] {
        assert!(
            names.contains(&tool),
            "loopback tools/list omitted {tool}: {listed}"
        );
    }

    let raw = mcp_post_raw_with_headers(gw.port, &gw.key, &call_body, &local_host, &[]).await;
    let accepted = mcp_raw_json(&raw);
    assert!(
        !mcp_result_text(&accepted).contains("host-only"),
        "loopback batch_status should reach the batch handler: {accepted}"
    );

    let cases: Vec<(String, Vec<(&str, &str)>)> = vec![
        (
            local_host.clone(),
            vec![("X-Forwarded-For", "203.0.113.10")],
        ),
        (
            local_host.clone(),
            vec![
                ("CF-Connecting-IP", "203.0.113.11"),
                ("X-Forwarded-Proto", "https"),
            ],
        ),
        ("benchmark.example.test".into(), Vec::new()),
    ];
    for (host, headers) in cases {
        let raw = mcp_post_raw_with_headers(gw.port, &gw.key, &list_body, &host, &headers).await;
        let listed = mcp_raw_json(&raw);
        let names = listed["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|tool| tool["name"].as_str())
            .collect::<Vec<_>>();
        for tool in ["batch_submit", "batch_status", "batch_wait", "batch_cancel"] {
            assert!(
                !names.contains(&tool),
                "non-local/forwarded request discovered {tool} (host={host}, headers={headers:?}): {listed}"
            );
        }

        let raw = mcp_post_raw_with_headers(gw.port, &gw.key, &call_body, &host, &headers).await;
        let denied = mcp_raw_json(&raw);
        assert_eq!(denied["result"]["isError"], true, "{denied}");
        assert!(
            mcp_result_text(&denied).contains("host-only"),
            "non-local/forwarded call was not rejected (host={host}, headers={headers:?}): {denied}"
        );
    }
}

fn benchmark_percentile(samples: &mut [u64], percentile: f64) -> u64 {
    samples.sort_unstable();
    let rank = ((percentile / 100.0) * samples.len() as f64).ceil() as usize;
    samples[rank.saturating_sub(1).min(samples.len().saturating_sub(1))]
}

async fn run_mock_benchmark_case(
    parallel: usize,
    repetition: usize,
    include_context: bool,
) -> Value {
    let gw = GatewayGuard::spawn(false).await;
    fs::create_dir_all(gw.root().join("benchmark")).unwrap();
    fs::write(
        gw.root().join("benchmark/context.txt"),
        "Fixed read-only context for the four benchmark tasks.\n",
    )
    .unwrap();
    let mut tasks = Vec::new();
    for number in 1..=4 {
        fs::write(
            gw.root().join(format!("benchmark/result_{number}.txt")),
            "TODO\n",
        )
        .unwrap();
        tasks.push(json!({
            "id": format!("benchmark_{number}"),
            "prompt": format!(
                "BENCHMARK TASK_{number}: replace TODO in benchmark/result_{number}.txt with TASK_{number}_OK, run acceptance, then report completion."
            ),
            "access": "write",
            "template": "build",
            "acceptance": [format!(
                "git grep -q \"TASK_{number}_OK\" -- benchmark/result_{number}.txt"
            )]
        }));
    }
    let base = init_git_repo(gw.root());
    let manifest_path = gw.root().join(format!(
        "benchmark-{parallel}-{repetition}-{}.json",
        if include_context {
            "context"
        } else {
            "baseline"
        }
    ));
    let mut defaults = json!({
        "isolate": true,
        "acceptance_timeout_sec": 30,
        "max_acceptance_retries": 1
    });
    if include_context {
        defaults["context_files"] = json!(["benchmark/context.txt"]);
    }
    fs::write(
        &manifest_path,
        serde_json::to_vec_pretty(&json!({
            "base_ref": base,
            "defaults": defaults,
            "tasks": tasks
        }))
        .unwrap(),
    )
    .unwrap();
    let cdp = MockSwarmCdp::spawn(
        gw.port,
        gw.key.clone(),
        SwarmScenario::Benchmark {
            expect_context: include_context,
        },
    )
    .await;
    let port = gw.port.to_string();
    let cdp_port = cdp.cdp_port.to_string();
    let manifest = manifest_path.to_string_lossy().into_owned();
    let max_parallel = parallel.to_string();
    let output = tokio::task::spawn_blocking(move || {
        Command::new(env!("CARGO_BIN_EXE_gemlatch"))
            .args([
                "delegate-batch",
                "--batch-file",
                &manifest,
                "--port",
                &port,
                "--cdp-port",
                &cdp_port,
                "--max-parallel",
                &max_parallel,
                "--max-stdout-bytes",
                "262144",
                "--format",
                "json",
            ])
            .env("GEMLATCH_NO_NOTIFY", "1")
            .env("GEMLATCH_SWARM_STAGGER_MS", "200")
            .env_remove("GEMLATCH_MENTION")
            .env_remove("GEMLATCH_UI_MODE")
            .env_remove("GEMLATCH_WEB_MODEL")
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    let report = cli_json(&output, 0);
    assert_eq!(report["succeeded"], 4, "{report}");
    let observed_calls = {
        let state = cdp.state.lock().unwrap();
        assert!(
            state.scenario_errors.is_empty(),
            "{:?}",
            state.scenario_errors
        );
        assert_eq!(
            state
                .benchmark_worker_calls
                .iter()
                .filter(|&&name| name == "batch_read")
                .count(),
            if include_context { 0 } else { 4 },
        );
        state.benchmark_worker_calls.len() as u64
    };
    assert_eq!(observed_calls, if include_context { 12 } else { 16 });
    assert_eq!(report["metrics"]["mcp_tool_calls"], observed_calls);
    assert_eq!(benchmark_successful_calls(&report), observed_calls);

    let items = report["items"].as_array().unwrap();
    for metric in [
        "mcp_request_bytes",
        "mcp_response_bytes",
        "worktree_prepare_ms",
    ] {
        let mut sum = 0;
        for item in items {
            let item_value = item["metrics"][metric].as_u64().unwrap();
            assert!(item_value > 0, "{metric} was not measured: {item}");
            sum += item_value;
        }
        assert_eq!(report["metrics"][metric], sum, "mismatched {metric}");
    }
    for item in items {
        let task_id = item["task_id"].as_str().unwrap();
        let task = get_json::<Value>(
            gw.port,
            &format!("/local/tasks/{task_id}"),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        assert_eq!(
            task["mcp_heartbeat"]["completed_calls"],
            if include_context { 3 } else { 4 }
        );
        assert_eq!(
            task["mcp_heartbeat"]["total_calls_for_task"],
            item["metrics"]["mcp_tool_calls"]
        );
        let report_path = item["report_path"].as_str().unwrap();
        let full: Value = serde_json::from_slice(&fs::read(report_path).unwrap()).unwrap();
        for metric in ["mcp_request_bytes", "mcp_response_bytes"] {
            assert_eq!(task["mcp_heartbeat"][metric], item["metrics"][metric]);
            assert_eq!(full["metrics"][metric], item["metrics"][metric]);
        }
        assert_eq!(
            full["metrics"]["worktree_prepare_ms"],
            item["metrics"]["worktree_prepare_ms"]
        );
    }
    report
}

fn benchmark_successful_calls(report: &Value) -> u64 {
    report["items"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|item| item["exit_code"] == 0 && item["status"] != "skipped")
        .filter_map(|item| item["metrics"]["mcp_tool_calls"].as_u64())
        .sum()
}

fn benchmark_gate_mismatches(report: &Value) -> u64 {
    report["items"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|item| item["exit_code"] == 13)
        .count() as u64
}

fn benchmark_manual_interventions(report: &Value) -> u64 {
    let mut hits = report["items"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|item| {
            matches!(item["exit_code"].as_i64(), Some(3 | 4))
                || item["send_phase"] == "send_state_unknown"
                || item["status"] == "paused"
        })
        .count() as u64;
    if hits == 0
        && (report["status"] == "paused"
            || report["paused_reason"]
                .as_str()
                .is_some_and(|reason| !reason.is_empty()))
    {
        hits = 1;
    }
    hits
}

#[test]
fn benchmark_manual_interventions_count_exit_code_four_not_gate_mismatch() {
    let report = json!({
        "status": "completed",
        "items": [
            {"exit_code": 4, "status": "needs_human"},
            {"exit_code": 3, "status": "needs_input"},
            {"exit_code": 13, "status": "failed"},
            {"exit_code": 0, "send_phase": "send_state_unknown"},
            {"exit_code": 1, "status": "paused"}
        ]
    });
    assert_eq!(benchmark_manual_interventions(&report), 4);
    assert_eq!(benchmark_gate_mismatches(&report), 1);

    let batch_pause = json!({
        "status": "paused",
        "paused_reason": "approval",
        "items": [{"exit_code": null, "status": "queued"}]
    });
    assert_eq!(benchmark_manual_interventions(&batch_pause), 1);
}

#[tokio::test]
#[ignore = "repeatable mock-provider benchmark; run explicitly with --ignored --nocapture"]
async fn swarm_benchmark_mock_provider_pipeline_reports_median_p95_and_calls() {
    let repetitions = std::env::var("GEMLATCH_BENCHMARK_REPETITIONS")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(3);
    let parallel_levels = [1usize, 2, 4];
    let source_commit = String::from_utf8(
        gemlatch::process::background_git()
            .args(["rev-parse", "HEAD"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap()
    .trim()
    .to_owned();
    let source_dirty = !gemlatch::process::background_git()
        .args(["status", "--porcelain"])
        .output()
        .unwrap()
        .stdout
        .is_empty();
    let mut rows = Vec::new();
    for parallel in parallel_levels {
        let mut samples = Vec::new();
        let mut succeeded = 0u64;
        let mut total = 0u64;
        let mut interventions = 0u64;
        let mut calls = 0u64;
        let mut mismatches = 0u64;
        let mut stage_samples = Vec::new();
        for repetition in 0..repetitions {
            eprintln!(
                "benchmark mock max_parallel={parallel} repetition={} starting",
                repetition + 1
            );
            let report = run_mock_benchmark_case(parallel, repetition, true).await;
            eprintln!(
                "benchmark mock max_parallel={parallel} repetition={} duration_ms={}",
                repetition + 1,
                report["duration_ms"]
            );
            samples.push(report["duration_ms"].as_u64().unwrap());
            succeeded += report["succeeded"].as_u64().unwrap();
            total += report["total"].as_u64().unwrap();
            calls += benchmark_successful_calls(&report);
            interventions += benchmark_manual_interventions(&report);
            mismatches += benchmark_gate_mismatches(&report);
            stage_samples.push(report["metrics"].clone());
        }
        let median = benchmark_percentile(&mut samples.clone(), 50.0);
        let p95 = benchmark_percentile(&mut samples, 95.0);
        rows.push(json!({
            "max_parallel": parallel,
            "runs": repetitions,
            "wall_duration_ms": {"median": median, "p95": p95},
            "success_rate": succeeded as f64 / total.max(1) as f64,
            "manual_interventions": interventions,
            "gate_mismatches": mismatches,
            "mcp_tool_calls_per_success": calls as f64 / succeeded.max(1) as f64,
            "stage_samples": stage_samples
        }));
    }
    let without_context = run_mock_benchmark_case(1, 999, false).await;
    let without_calls = benchmark_successful_calls(&without_context) as f64
        / without_context["succeeded"].as_u64().unwrap_or(1) as f64;
    let with_calls = rows[0]["mcp_tool_calls_per_success"].as_f64().unwrap();
    let result = json!({
        "schema_version": 1,
        "measured_at": gemlatch::clock::Utc::now().to_rfc3339(),
        "provider": "mock-cdp",
        "source_revision": {"commit": source_commit, "dirty": source_dirty},
        "configuration": {
            "tasks": 4,
            "acceptance": "git grep fixed task content",
            "dispatch_stagger_ms": 200,
            "repetitions": repetitions,
            "parallel_levels": parallel_levels
        },
        "results": rows,
        "context_preview_comparison": {
            "parallel_levels": [1],
            "with_context_mcp_tool_calls_per_success": with_calls,
            "without_context_mcp_tool_calls_per_success": without_calls,
            "calls_avoided_per_success": without_calls - with_calls,
            "note": "The baseline mock worker explicitly performs one extra batch_read to reconstruct the omitted context."
        },
        "note": "Mock-provider results validate the measurement pipeline only and are not evidence of real Gemini Web concurrency or speedup."
    });
    let serialized = serde_json::to_string_pretty(&result).unwrap();
    if let Ok(path) = std::env::var("GEMLATCH_BENCHMARK_OUTPUT")
        && !path.trim().is_empty()
    {
        fs::write(path, format!("{serialized}\n")).unwrap();
    }
    println!("GEMLATCH_BENCHMARK_JSON={serialized}");
}

#[tokio::test]
async fn web_lead_default_off_role_isolation_and_secret_protection() {
    // 1. Default-off security: gateway WITHOUT --enable-web-lead.
    let default_gw = GatewayGuard::spawn(false).await;
    let default_host = format!("127.0.0.1:{}", default_gw.port);
    for path in [
        "/mcp/lead/any-key".to_owned(),
        format!("/mcp/lead/{}", default_gw.key),
    ] {
        for method in ["GET", "POST", "DELETE"] {
            let body = if method == "POST" {
                json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}).to_string()
            } else {
                String::new()
            };
            let raw = http_request_raw(
                default_gw.port,
                method,
                &path,
                &default_host,
                TUNNEL_HEADERS,
                &body,
            )
            .await;
            let (status, resp_body) = http_status_and_body(&raw);
            assert_eq!(
                status, 404,
                "{method} {path} should return 404 when web_lead is disabled: {raw}"
            );
            assert!(
                resp_body.is_empty(),
                "{method} {path} should return an empty body: {raw}"
            );
        }
    }
    let default_health: Value = get_json(default_gw.port, "/health", Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(default_health["web_lead"], false, "{default_health}");
    assert_eq!(default_health["max_global_workers"], 4, "{default_health}");
    drop(default_gw);

    // 2. Web Lead enabled gateway with --unrestricted-fs and --enable-shell-exec.
    let gw = GatewayGuard::spawn_with_options(GatewayOptions {
        unrestricted_fs: true,
        enable_web_lead: true,
        enable_shell_exec: true,
        max_global_workers: Some(3),
    })
    .await;
    let secret_key = gw.key.clone();
    let lead_key = gw.lead_key().to_owned();
    assert!(gw.lead_key_file().is_file(), "lead.key must exist on disk");
    assert_eq!(lead_key.len(), 43, "lead.key must be 43 chars");
    assert_ne!(lead_key, secret_key, "lead.key must differ from secret.key");

    let health: Value = get_json(gw.port, "/health", Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(health["web_lead"], true, "{health}");
    assert_eq!(health["max_global_workers"], 3, "{health}");
    let health_raw = health.to_string();
    assert!(
        !health_raw.contains(&secret_key),
        "/health must never contain secret_key"
    );
    assert!(
        !health_raw.contains(&lead_key),
        "/health must never contain lead_key"
    );

    // Cross-key endpoint isolation: secret_key on /mcp/lead/* and lead_key on /mcp/* both 404.
    let host = format!("127.0.0.1:{}", gw.port);
    let list_body = json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}).to_string();
    for wrong_path in [
        format!("/mcp/lead/{secret_key}"),
        format!("/mcp/{lead_key}"),
    ] {
        let raw = http_request_raw(
            gw.port,
            "POST",
            &wrong_path,
            &host,
            TUNNEL_HEADERS,
            &list_body,
        )
        .await;
        let (status, _) = http_status_and_body(&raw);
        assert_eq!(status, 404, "mismatched key path {wrong_path} must 404");
    }

    // Worker anti-recursion isolation (tunnel headers on /mcp/<secret_key>).
    let worker_path = format!("/mcp/{secret_key}");
    let worker_tools = mcp_list_tools(gw.port, &worker_path, 10, TUNNEL_HEADERS).await;
    for forbidden in [
        "batch_submit",
        "batch_status",
        "batch_wait",
        "batch_cancel",
        "batch_list",
        "workspace_switch",
    ] {
        assert!(
            !worker_tools.iter().any(|t| t == forbidden),
            "Worker tools/list must not contain {forbidden}: {worker_tools:?}"
        );
    }
    for required in ["get_pending_task", "report_task_done"] {
        assert!(
            worker_tools.iter().any(|t| t == required),
            "Worker tools/list must contain {required}: {worker_tools:?}"
        );
    }
    for (call_id, tool_name, args) in [
        (
            11,
            "batch_submit",
            json!({"manifest": {"tasks": [{"prompt": "worker must not submit"}]}}),
        ),
        (12, "batch_list", json!({})),
        (
            13,
            "workspace_switch",
            json!({"root": gw.root().to_str().unwrap()}),
        ),
    ] {
        let denied = mcp_call_path(
            gw.port,
            &worker_path,
            call_id,
            tool_name,
            args,
            TUNNEL_HEADERS,
        )
        .await;
        assert_eq!(
            denied["result"]["isError"], true,
            "Worker direct call to {tool_name} must fail: {denied}"
        );
        assert!(
            !mcp_result_text(&denied).trim().is_empty(),
            "Worker rejection for {tool_name} must include a message: {denied}"
        );
    }

    // Secret leakage defense under --unrestricted-fs.
    let runtime_parent = gw.base_dir().join(".runtime");
    fs::create_dir_all(&runtime_parent).unwrap();
    let lead_url_file = runtime_parent.join("current-lead-mcp-url.txt");
    fs::write(
        &lead_url_file,
        format!("https://example.test/mcp/lead/{lead_key}\n"),
    )
    .unwrap();

    for (idx, protected_target) in [gw.lead_key_file(), lead_url_file.as_path()]
        .into_iter()
        .enumerate()
    {
        let target_str = protected_target.to_str().unwrap();
        let read_rpc = mcp_call_path(
            gw.port,
            &worker_path,
            20 + idx as u64,
            "batch_read",
            json!({"items": [{"path": target_str, "start_line": 1, "end_line": 10}]}),
            TUNNEL_HEADERS,
        )
        .await;
        let read_str = read_rpc.to_string();
        assert_eq!(
            read_rpc["result"]["isError"], true,
            "Worker batch_read on protected path {target_str} must be blocked: {read_rpc}"
        );
        assert!(
            !read_str.contains(&lead_key),
            "Worker batch_read leaked lead_key for {target_str}"
        );

        let search_rpc = mcp_call_path(
            gw.port,
            &worker_path,
            30 + idx as u64,
            "code_search",
            json!({"pattern": ".*", "subpath": target_str}),
            TUNNEL_HEADERS,
        )
        .await;
        let search_str = search_rpc.to_string();
        assert_eq!(
            search_rpc["result"]["isError"], true,
            "Worker code_search on protected path {target_str} must be blocked: {search_rpc}"
        );
        assert!(
            !search_str.contains(&lead_key),
            "Worker code_search leaked lead_key for {target_str}"
        );
    }

    // shell_exec echoing lead_key must be completely scrubbed by Redactor.
    let shell_rpc = mcp_call_path(
        gw.port,
        &worker_path,
        40,
        "shell_exec",
        json!({"command": format!("echo {lead_key}")}),
        TUNNEL_HEADERS,
    )
    .await;
    assert_ne!(shell_rpc["result"]["isError"], true, "{shell_rpc}");
    assert!(
        !shell_rpc.to_string().contains(&lead_key),
        "shell_exec output must never contain lead_key after redaction"
    );

    // WebLead anti-claim isolation (tunnel headers on /mcp/lead/<lead_key>).
    let lead_path = format!("/mcp/lead/{lead_key}");
    let (init_status, init_rpc) = mcp_initialize(gw.port, &lead_path, 50, TUNNEL_HEADERS).await;
    assert_eq!(
        init_status, 200,
        "WebLead initialize must return 200: {init_rpc}"
    );
    let instructions = init_rpc["result"]["instructions"].as_str().unwrap_or("");
    assert!(
        instructions.contains("Web Lead orchestrator"),
        "WebLead initialize must include Web Lead instructions: {instructions}"
    );

    let lead_tools = mcp_list_tools(gw.port, &lead_path, 51, TUNNEL_HEADERS).await;
    for required in [
        "batch_submit",
        "batch_status",
        "batch_wait",
        "batch_cancel",
        "batch_list",
        "workspace_switch",
    ] {
        assert!(
            lead_tools.iter().any(|t| t == required),
            "WebLead tools/list must contain {required}: {lead_tools:?}"
        );
    }
    for forbidden in ["get_pending_task", "report_task_done"] {
        assert!(
            !lead_tools.iter().any(|t| t == forbidden),
            "WebLead tools/list must not contain {forbidden}: {lead_tools:?}"
        );
    }
    for (call_id, tool_name, args) in [
        (52, "get_pending_task", json!({})),
        (
            53,
            "report_task_done",
            json!({"task_id": "t_fake", "status": "completed", "summary": "nope"}),
        ),
    ] {
        let denied = mcp_call_path(
            gw.port,
            &lead_path,
            call_id,
            tool_name,
            args,
            TUNNEL_HEADERS,
        )
        .await;
        assert_eq!(
            denied["result"]["isError"], true,
            "WebLead direct call to {tool_name} must fail: {denied}"
        );
        assert!(
            !mcp_result_text(&denied).trim().is_empty(),
            "WebLead rejection for {tool_name} must include a message: {denied}"
        );
    }

    // Anti-recursion depth guard: WebLead batch_submit with depth: 1 is rejected.
    let depth_denied = mcp_call_path(
        gw.port,
        &lead_path,
        54,
        "batch_submit",
        json!({
            "depth": 1,
            "manifest": {"tasks": [{"id": "nested", "prompt": "must not run", "access": "write"}]}
        }),
        TUNNEL_HEADERS,
    )
    .await;
    assert_eq!(
        depth_denied["result"]["isError"], true,
        "WebLead batch_submit with depth=1 must be rejected: {depth_denied}"
    );
    assert_eq!(
        depth_denied["result"]["structuredContent"]["error"], "recursion_blocked",
        "{depth_denied}"
    );
}

#[tokio::test]
async fn web_lead_swarm_inspection_lease_conflict_and_workspace_switch() {
    let gw = GatewayGuard::spawn_with_options(GatewayOptions {
        unrestricted_fs: true,
        enable_web_lead: true,
        ..Default::default()
    })
    .await;
    let _base = init_git_repo(gw.root());
    let worker_path = format!("/mcp/{}", gw.key);
    let lead_path = format!("/mcp/lead/{}", gw.lead_key());

    // 1. Non-isolated active worker blocks WebLead main-repo mutation, allows read-only.
    let non_iso: Value = post_json(
        gw.port,
        "/local/tasks",
        &json!({
            "prompt": "non-isolated worker task",
            "allow_concurrent": false
        }),
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    let non_iso_id = non_iso["task_id"].as_str().unwrap().to_owned();

    let conflict_rpc = mcp_call_path(
        gw.port,
        &lead_path,
        10,
        "safe_patch",
        json!({
            "edits": [{
                "path": "file.txt",
                "old_str": "base content",
                "new_str": "blocked lead edit"
            }]
        }),
        TUNNEL_HEADERS,
    )
    .await;
    assert_eq!(
        conflict_rpc["result"]["isError"], true,
        "WebLead safe_patch must fail while non-isolated worker is active: {conflict_rpc}"
    );
    let conflict_body = &conflict_rpc["result"]["structuredContent"];
    assert_eq!(
        conflict_body["error"], "workspace_lease_conflict",
        "{conflict_rpc}"
    );
    let conflicting_ids: Vec<&str> = conflict_body["conflicting_task_ids"]
        .as_array()
        .unwrap_or_else(|| panic!("missing conflicting_task_ids: {conflict_rpc}"))
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        conflicting_ids.contains(&non_iso_id.as_str()),
        "conflicting_task_ids must include {non_iso_id}: {conflict_rpc}"
    );
    assert_eq!(
        fs::read_to_string(gw.root().join("file.txt")).unwrap(),
        "base content\n",
        "target file must not be modified on lease conflict"
    );

    let snap_rpc = mcp_call_path(
        gw.port,
        &lead_path,
        11,
        "workspace_snapshot",
        json!({}),
        TUNNEL_HEADERS,
    )
    .await;
    assert_ne!(
        snap_rpc["result"]["isError"], true,
        "WebLead workspace_snapshot must succeed while non-isolated worker is active: {snap_rpc}"
    );
    let read_rpc = mcp_call_path(
        gw.port,
        &lead_path,
        12,
        "batch_read",
        json!({"items": [{"path": "file.txt", "start_line": 1, "end_line": 5}]}),
        TUNNEL_HEADERS,
    )
    .await;
    assert_ne!(
        read_rpc["result"]["isError"], true,
        "WebLead batch_read must succeed while non-isolated worker is active: {read_rpc}"
    );
    assert!(mcp_result_text(&read_rpc).contains("base content"));

    let _: Value = post_json(
        gw.port,
        &format!("/local/tasks/{non_iso_id}/cancel"),
        &json!({"abort_inflight": true}),
        Duration::from_secs(5),
    )
    .await
    .unwrap();

    // 2. Two isolated active swarm workers:
    //    - Worker without task_id rejected
    //    - WebLead read-only without task_id succeeds on main repo
    //    - WebLead read-only WITH worker task_id reads isolated worktree
    //    - WebLead safe_patch WITH worker task_id rejected
    //    - WebLead safe_patch WITHOUT task_id succeeds on main repo
    //    - WebLead batch_submit with active worker caller_task_id rejected
    let iso1: Value = post_json(
        gw.port,
        "/local/tasks",
        &json!({
            "prompt": "isolated worker 1",
            "allow_concurrent": true,
            "managed": { "isolate": true, "timeout_sec": 300 }
        }),
        Duration::from_secs(10),
    )
    .await
    .unwrap();
    let w1_id = iso1["task_id"].as_str().unwrap().to_owned();

    let iso2: Value = post_json(
        gw.port,
        "/local/tasks",
        &json!({
            "prompt": "isolated worker 2",
            "allow_concurrent": true,
            "managed": { "isolate": true, "timeout_sec": 300 }
        }),
        Duration::from_secs(10),
    )
    .await
    .unwrap();
    let w2_id = iso2["task_id"].as_str().unwrap().to_owned();

    // Worker calling batch_read WITHOUT task_id must still be rejected.
    let worker_missing_tid = mcp_call_path(
        gw.port,
        &worker_path,
        20,
        "batch_read",
        json!({"items": [{"path": "file.txt", "start_line": 1, "end_line": 5}]}),
        TUNNEL_HEADERS,
    )
    .await;
    assert_eq!(
        worker_missing_tid["result"]["isError"], true,
        "Worker batch_read without task_id must be rejected: {worker_missing_tid}"
    );
    assert!(
        mcp_result_text(&worker_missing_tid).contains("task_id"),
        "{worker_missing_tid}"
    );

    // WebLead calling batch_read WITHOUT task_id succeeds on main repo.
    let lead_main_read = mcp_call_path(
        gw.port,
        &lead_path,
        21,
        "batch_read",
        json!({"items": [{"path": "file.txt", "start_line": 1, "end_line": 5}]}),
        TUNNEL_HEADERS,
    )
    .await;
    assert_ne!(
        lead_main_read["result"]["isError"], true,
        "{lead_main_read}"
    );
    assert!(mcp_result_text(&lead_main_read).contains("base content"));

    // Modify a file inside Worker 1's isolated worktree via Worker 1's task_id.
    let w1_patch = mcp_call_path(
        gw.port,
        &worker_path,
        22,
        "safe_patch",
        json!({
            "task_id": w1_id,
            "edits": [{
                "path": "worker1_only.txt",
                "old_str": "",
                "new_str": "isolated content from worker 1\n",
                "create": true
            }]
        }),
        TUNNEL_HEADERS,
    )
    .await;
    assert_ne!(w1_patch["result"]["isError"], true, "{w1_patch}");
    assert!(
        !gw.root().join("worker1_only.txt").exists(),
        "worker 1 write must remain isolated from main repo"
    );

    // WebLead calling batch_read WITH Worker 1's task_id reads Worker 1's isolated worktree.
    let lead_w1_read = mcp_call_path(
        gw.port,
        &lead_path,
        23,
        "batch_read",
        json!({
            "task_id": w1_id,
            "items": [{"path": "worker1_only.txt", "start_line": 1, "end_line": 5}]
        }),
        TUNNEL_HEADERS,
    )
    .await;
    assert_ne!(lead_w1_read["result"]["isError"], true, "{lead_w1_read}");
    assert!(
        mcp_result_text(&lead_w1_read).contains("isolated content from worker 1"),
        "{lead_w1_read}"
    );

    // WebLead calling safe_patch WITH Worker 1's task_id is REJECTED.
    let lead_w1_mutate = mcp_call_path(
        gw.port,
        &lead_path,
        24,
        "safe_patch",
        json!({
            "task_id": w1_id,
            "edits": [{
                "path": "worker1_only.txt",
                "old_str": "isolated content from worker 1",
                "new_str": "lead tampered"
            }]
        }),
        TUNNEL_HEADERS,
    )
    .await;
    assert_eq!(
        lead_w1_mutate["result"]["isError"], true,
        "WebLead safe_patch with worker task_id must be rejected: {lead_w1_mutate}"
    );

    // WebLead calling safe_patch WITHOUT task_id SUCCEEDS on main repo (all workers are isolated).
    let lead_main_patch = mcp_call_path(
        gw.port,
        &lead_path,
        25,
        "safe_patch",
        json!({
            "edits": [{
                "path": "lead_main_note.txt",
                "old_str": "",
                "new_str": "written by web lead while isolated workers run\n",
                "create": true
            }]
        }),
        TUNNEL_HEADERS,
    )
    .await;
    assert_ne!(
        lead_main_patch["result"]["isError"], true,
        "WebLead main-repo safe_patch must succeed when all active workers are isolated: {lead_main_patch}"
    );
    assert_eq!(
        fs::read_to_string(gw.root().join("lead_main_note.txt")).unwrap(),
        "written by web lead while isolated workers run\n"
    );

    // WebLead calling batch_submit with caller_task_id equal to active Worker 1 is REJECTED.
    let caller_denied = mcp_call_path(
        gw.port,
        &lead_path,
        26,
        "batch_submit",
        json!({
            "caller_task_id": w1_id,
            "manifest": {"tasks": [{"id": "nested", "prompt": "must not run", "access": "write"}]}
        }),
        TUNNEL_HEADERS,
    )
    .await;
    assert_eq!(
        caller_denied["result"]["isError"], true,
        "WebLead batch_submit with active worker caller_task_id must be rejected: {caller_denied}"
    );
    assert_eq!(
        caller_denied["result"]["structuredContent"]["error"], "recursion_blocked",
        "{caller_denied}"
    );

    // Recover/release both isolated tasks so gateway returns to idle.
    for tid in [&w1_id, &w2_id] {
        let _: Value = post_json(
            gw.port,
            &format!("/local/tasks/{tid}/recover"),
            &json!({}),
            Duration::from_secs(10),
        )
        .await
        .unwrap();
    }

    // 3. Lead workspace_switch tool when idle (must not self-deadlock on in_flight_calls).
    let other_repo_dir = tempdir().unwrap();
    let other_repo = other_repo_dir.path().to_path_buf();
    let _ = init_git_repo(&other_repo);
    let switched = mcp_call_path(
        gw.port,
        &lead_path,
        30,
        "workspace_switch",
        json!({"root": other_repo.to_str().unwrap()}),
        TUNNEL_HEADERS,
    )
    .await;
    assert_ne!(
        switched["result"]["isError"], true,
        "WebLead workspace_switch must succeed when idle: {switched}"
    );
    assert_eq!(switched["result"]["structuredContent"]["ok"], true);

    let health_after: Value = get_json(gw.port, "/health", Duration::from_secs(5))
        .await
        .unwrap();
    let expected_root =
        gemlatch::sandbox::strip_verbatim_prefix(fs::canonicalize(&other_repo).unwrap());
    let actual_root = gemlatch::sandbox::strip_verbatim_prefix(
        fs::canonicalize(health_after["root"].as_str().unwrap()).unwrap(),
    );
    assert_eq!(
        actual_root, expected_root,
        "/health root must reflect switched workspace: {health_after}"
    );
}

#[tokio::test]
async fn dual_lead_concurrent_batches_respect_global_worker_cap_and_origin() {
    let gw = GatewayGuard::spawn_with_options(GatewayOptions {
        unrestricted_fs: true,
        enable_web_lead: true,
        max_global_workers: Some(2),
        ..Default::default()
    })
    .await;
    let base_a = init_git_repo(gw.root());

    let repo_b_dir = tempdir().unwrap();
    let repo_b = repo_b_dir.path().to_path_buf();
    fs::write(repo_b.join("repo_b_only.txt"), "repo B base\n").unwrap();
    let base_b = init_git_repo(&repo_b);
    assert_ne!(base_a, base_b, "repo_a and repo_b must have distinct HEADs");

    let active_now = Arc::new(AtomicUsize::new(0));
    let peak_active = Arc::new(AtomicUsize::new(0));
    let cdp = MockSwarmCdp::spawn(
        gw.port,
        gw.key.clone(),
        SwarmScenario::DualLeadGlobalCap {
            active_now: active_now.clone(),
            peak_active: peak_active.clone(),
        },
    )
    .await;

    let local_path = format!("/mcp/{}", gw.key);
    let lead_path = format!("/mcp/lead/{}", gw.lead_key());

    // Simultaneously submit two 2-item parallel batches competing for --max-global-workers 2.
    let (sub_a_rpc, sub_b_rpc) = tokio::join!(
        mcp_call_path(
            gw.port,
            &local_path,
            1,
            "batch_submit",
            json!({
                "manifest": {
                    "defaults": {"isolate": true},
                    "tasks": [
                        {"id": "a1", "prompt": "batch_a_one", "access": "write"},
                        {"id": "a2", "prompt": "batch_a_two", "access": "write"}
                    ]
                },
                "max_parallel": 2,
                "cdp_port": cdp.cdp_port
            }),
            &[],
        ),
        mcp_call_path(
            gw.port,
            &lead_path,
            2,
            "batch_submit",
            json!({
                "workspace_root": repo_b.to_str().unwrap(),
                "manifest": {
                    "defaults": {"isolate": true},
                    "tasks": [
                        {"id": "b1", "prompt": "batch_b_one", "access": "write"},
                        {"id": "b2", "prompt": "batch_b_two", "access": "write"}
                    ]
                },
                "max_parallel": 2,
                "cdp_port": cdp.cdp_port
            }),
            TUNNEL_HEADERS,
        )
    );
    assert_ne!(sub_a_rpc["result"]["isError"], true, "{sub_a_rpc}");
    assert_ne!(sub_b_rpc["result"]["isError"], true, "{sub_b_rpc}");
    let sub_a = &sub_a_rpc["result"]["structuredContent"];
    let sub_b = &sub_b_rpc["result"]["structuredContent"];
    assert_eq!(sub_a["origin"], "local_host", "{sub_a}");
    assert_eq!(sub_b["origin"], "web_lead", "{sub_b}");
    let batch_a_id = sub_a["batch_id"].as_str().unwrap().to_owned();
    let batch_b_id = sub_b["batch_id"].as_str().unwrap().to_owned();

    // batch_list via WebLead discovers both batches with accurate origin, and origin filter works.
    let all_listed = mcp_call_path(
        gw.port,
        &lead_path,
        3,
        "batch_list",
        json!({}),
        TUNNEL_HEADERS,
    )
    .await;
    assert_ne!(all_listed["result"]["isError"], true, "{all_listed}");
    let all_batches = all_listed["result"]["structuredContent"]["batches"]
        .as_array()
        .unwrap();
    let found_a = all_batches
        .iter()
        .find(|b| b["batch_id"].as_str() == Some(batch_a_id.as_str()))
        .unwrap_or_else(|| panic!("batch_list missing Batch A: {all_listed}"));
    let found_b = all_batches
        .iter()
        .find(|b| b["batch_id"].as_str() == Some(batch_b_id.as_str()))
        .unwrap_or_else(|| panic!("batch_list missing Batch B: {all_listed}"));
    assert_eq!(found_a["origin"], "local_host");
    assert_eq!(found_b["origin"], "web_lead");

    let web_only = mcp_call_path(
        gw.port,
        &lead_path,
        4,
        "batch_list",
        json!({"origin": "web_lead"}),
        TUNNEL_HEADERS,
    )
    .await;
    assert_ne!(web_only["result"]["isError"], true, "{web_only}");
    let web_batches = web_only["result"]["structuredContent"]["batches"]
        .as_array()
        .unwrap();
    assert_eq!(web_batches.len(), 1, "{web_only}");
    assert_eq!(web_batches[0]["batch_id"], batch_b_id);
    assert_eq!(web_batches[0]["origin"], "web_lead");

    // Drive batch_wait on both batches until both converge to "completed".
    let wait_until_done = |path: String,
                           headers: &'static [(&'static str, &'static str)],
                           batch_id: String,
                           initial_token: Option<String>,
                           id_base: u64| async move {
        let mut token = initial_token;
        for step in 0..30u64 {
            let mut args = json!({"batch_id": batch_id, "timeout_ms": 5_000});
            if let Some(t) = &token {
                args["after_token"] = t.clone().into();
            }
            let waited =
                mcp_call_path(gw.port, &path, id_base + step, "batch_wait", args, headers).await;
            assert_ne!(waited["result"]["isError"], true, "{waited}");
            let sc = waited["result"]["structuredContent"].clone();
            token = sc["next_token"].as_str().map(str::to_owned);
            if sc["status"] == "completed" {
                return sc;
            }
        }
        panic!("batch {batch_id} did not converge to completed");
    };

    let (done_a, done_b) = tokio::join!(
        wait_until_done(
            local_path.clone(),
            &[],
            batch_a_id.clone(),
            sub_a["next_token"].as_str().map(str::to_owned),
            100,
        ),
        wait_until_done(
            lead_path.clone(),
            TUNNEL_HEADERS,
            batch_b_id.clone(),
            sub_b["next_token"].as_str().map(str::to_owned),
            200,
        )
    );

    for (label, done, expected_origin) in [
        ("Batch A", &done_a, "local_host"),
        ("Batch B", &done_b, "web_lead"),
    ] {
        assert_eq!(done["origin"], expected_origin, "{label}: {done}");
        assert_eq!(done["completed_count"], 2, "{label}: {done}");
        assert_eq!(done["running_count"], 0, "{label}: {done}");
        assert_eq!(done["failed_count"], 0, "{label}: {done}");
        assert_eq!(
            done["recommended_next_action"], "inspect_results",
            "{label}: {done}"
        );
    }

    let peak = peak_active.load(Ordering::SeqCst);
    assert!(
        (1..=2).contains(&peak),
        "peak concurrent active workers must stay within 1..=2 (max_global_workers=2), got {peak}"
    );
    assert!(
        !cdp.insert_overlap_detected(),
        "CDP target lease overlap detected"
    );
    assert!(
        cdp.state.lock().unwrap().scenario_errors.is_empty(),
        "{:?}",
        cdp.state.lock().unwrap().scenario_errors
    );

    // Gateway /health root must STILL be repo_a (cross-repo workspace_root must not mutate default root).
    let health: Value = get_json(gw.port, "/health", Duration::from_secs(5))
        .await
        .unwrap();
    let expected_repo_a =
        gemlatch::sandbox::strip_verbatim_prefix(fs::canonicalize(gw.root()).unwrap());
    let actual_root = gemlatch::sandbox::strip_verbatim_prefix(
        fs::canonicalize(health["root"].as_str().unwrap()).unwrap(),
    );
    assert_eq!(
        actual_root, expected_repo_a,
        "gateway default root must remain repo_a: {health}"
    );

    // Verify Batch B's isolated commits were created against repo_b's HEAD (not repo_a's).
    let b_results = done_b["results"].as_array().unwrap();
    assert_eq!(b_results.len(), 2, "{done_b}");
    for res in b_results {
        let artifacts = &res["artifacts"];
        let commit_sha = artifacts["commit_sha"]
            .as_str()
            .unwrap_or_else(|| panic!("Batch B result missing commit_sha: {res}"));
        let branch = artifacts["isolation_branch"]
            .as_str()
            .unwrap_or_else(|| panic!("Batch B result missing isolation_branch: {res}"));
        let parent_sha =
            String::from_utf8(git_in(&repo_b, &["rev-parse", &format!("{commit_sha}^")]))
                .unwrap()
                .trim()
                .to_owned();
        assert_eq!(
            parent_sha, base_b,
            "Batch B isolated commit {commit_sha} (branch {branch}) must be based on repo_b HEAD ({base_b}), not repo_a ({base_a})"
        );
    }

    // Cross-lead batch_cancel: submit slow batch from WebLead, cancel via LocalHost.
    let slow_cdp = MockSwarmCdp::spawn(gw.port, gw.key.clone(), SwarmScenario::SlowForCancel).await;
    let slow_sub = mcp_call_path(
        gw.port,
        &lead_path,
        300,
        "batch_submit",
        json!({
            "manifest": {
                "defaults": {"isolate": true},
                "tasks": [{"id": "slow", "prompt": "SLOW_WEB_LEAD_CANCEL", "access": "write"}]
            },
            "max_parallel": 1,
            "cdp_port": slow_cdp.cdp_port
        }),
        TUNNEL_HEADERS,
    )
    .await;
    assert_ne!(slow_sub["result"]["isError"], true, "{slow_sub}");
    let slow_batch_id = slow_sub["result"]["structuredContent"]["batch_id"]
        .as_str()
        .unwrap()
        .to_owned();
    tokio::time::sleep(Duration::from_millis(400)).await;

    let cancel_rpc = mcp_call_path(
        gw.port,
        &local_path,
        301,
        "batch_cancel",
        json!({"batch_id": slow_batch_id, "abort_inflight": true}),
        &[],
    )
    .await;
    assert_ne!(cancel_rpc["result"]["isError"], true, "{cancel_rpc}");
    let cancel_sc = &cancel_rpc["result"]["structuredContent"];
    assert_eq!(cancel_sc["origin"], "web_lead", "{cancel_rpc}");
    assert_eq!(cancel_sc["cancelled_by"], "local_host", "{cancel_rpc}");
    assert_eq!(cancel_sc["batch"]["status"], "cancelled", "{cancel_rpc}");
}

#[tokio::test]
async fn web_lead_cross_workspace_max_parallel_one_sandbox_switch_and_wait_timeout() {
    // 1. Unrestricted WebLead gateway: cross-workspace batch_submit with max_parallel = 1
    // must route worker edits to repo_b (not repo_a), not leak task_tools, and allow workspace_switch afterwards.
    let gw = GatewayGuard::spawn_with_options(GatewayOptions {
        unrestricted_fs: true,
        enable_web_lead: true,
        ..Default::default()
    })
    .await;
    let base_a = init_git_repo(gw.root());

    let repo_b_dir = tempdir().unwrap();
    let repo_b = repo_b_dir.path().to_path_buf();
    fs::write(repo_b.join("repo_b_only.txt"), "repo B base\n").unwrap();
    let base_b = init_git_repo(&repo_b);
    assert_ne!(base_a, base_b);

    let active_now = Arc::new(AtomicUsize::new(0));
    let peak_active = Arc::new(AtomicUsize::new(0));
    let cdp = MockSwarmCdp::spawn(
        gw.port,
        gw.key.clone(),
        SwarmScenario::DualLeadGlobalCap {
            active_now: active_now.clone(),
            peak_active: peak_active.clone(),
        },
    )
    .await;
    let lead_path = format!("/mcp/lead/{}", gw.lead_key());

    let sub_rpc = mcp_call_path(
        gw.port,
        &lead_path,
        1,
        "batch_submit",
        json!({
            "workspace_root": repo_b.to_str().unwrap(),
            "manifest": {
                "tasks": [
                    {"id": "b_single", "prompt": "cross_single_work", "access": "write"}
                ]
            },
            "max_parallel": 1,
            "cdp_port": cdp.cdp_port
        }),
        TUNNEL_HEADERS,
    )
    .await;
    assert_ne!(sub_rpc["result"]["isError"], true, "{sub_rpc}");
    let sub_sc = &sub_rpc["result"]["structuredContent"];
    let batch_id = sub_sc["batch_id"].as_str().unwrap().to_owned();
    let mut token = sub_sc["next_token"].as_str().map(str::to_owned);
    let mut done_sc = None;
    for step in 0..30u64 {
        let mut args = json!({"batch_id": batch_id, "timeout_ms": 5_000});
        if let Some(t) = &token {
            args["after_token"] = t.clone().into();
        }
        let waited = mcp_call_path(
            gw.port,
            &lead_path,
            10 + step,
            "batch_wait",
            args,
            TUNNEL_HEADERS,
        )
        .await;
        assert_ne!(waited["result"]["isError"], true, "{waited}");
        let sc = waited["result"]["structuredContent"].clone();
        token = sc["next_token"].as_str().map(str::to_owned);
        if sc["status"] == "completed" {
            done_sc = Some(sc);
            break;
        }
    }
    let done_sc = done_sc.expect("cross-workspace max_parallel=1 batch must complete");
    assert_eq!(done_sc["completed_count"], 1, "{done_sc}");
    assert!(
        cdp.state.lock().unwrap().scenario_errors.is_empty(),
        "{:?}",
        cdp.state.lock().unwrap().scenario_errors
    );
    let res = &done_sc["results"][0];
    let commit_sha = res["artifacts"]["commit_sha"]
        .as_str()
        .unwrap_or_else(|| panic!("expected isolated commit_sha in {done_sc}"));
    let parent_sha = String::from_utf8(git_in(&repo_b, &["rev-parse", &format!("{commit_sha}^")]))
        .unwrap()
        .trim()
        .to_owned();
    assert_eq!(
        parent_sha, base_b,
        "max_parallel=1 cross-workspace commit must be based on repo_b ({base_b}), not repo_a ({base_a})"
    );
    assert!(
        !gw.root().join("cross_single_work.txt").exists(),
        "repo_a must not be modified by repo_b worker"
    );

    // workspace_switch must succeed immediately afterwards (no leaked task_tools or lease).
    let repo_c_dir = tempdir().unwrap();
    let switched = mcp_call_path(
        gw.port,
        &lead_path,
        50,
        "workspace_switch",
        json!({"root": repo_c_dir.path().to_str().unwrap()}),
        TUNNEL_HEADERS,
    )
    .await;
    assert_ne!(
        switched["result"]["isError"], true,
        "workspace_switch after cross-workspace max_parallel=1 batch must succeed: {switched}"
    );
    assert_eq!(switched["result"]["structuredContent"]["ok"], true);

    // 2. Healthy active batches continue polling after an ordinary batch_wait timeout.
    let slow_cdp = MockSwarmCdp::spawn(gw.port, gw.key.clone(), SwarmScenario::SlowForCancel).await;
    let slow_sub = mcp_call_path(
        gw.port,
        &lead_path,
        60,
        "batch_submit",
        json!({
            "workspace_root": repo_b.to_str().unwrap(),
            "manifest": {
                "defaults": {"isolate": true},
                "tasks": [{"id": "slow_wait", "prompt": "SLOW_WAIT_TIMEOUT", "access": "write"}]
            },
            "max_parallel": 1,
            "cdp_port": slow_cdp.cdp_port
        }),
        TUNNEL_HEADERS,
    )
    .await;
    assert_ne!(slow_sub["result"]["isError"], true, "{slow_sub}");
    let slow_batch_id = slow_sub["result"]["structuredContent"]["batch_id"]
        .as_str()
        .unwrap()
        .to_owned();
    // Wait briefly so the batch enters running state, then wait with unchanged token and short timeout.
    tokio::time::sleep(Duration::from_millis(350)).await;
    let status_rpc = mcp_call_path(
        gw.port,
        &lead_path,
        61,
        "batch_status",
        json!({"batch_id": slow_batch_id}),
        TUNNEL_HEADERS,
    )
    .await;
    let current_token = status_rpc["result"]["structuredContent"]["next_token"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut timed_out_sc = None;
    let mut poll_token = current_token;
    for attempt in 0..5u64 {
        let wait_rpc = mcp_call_path(
            gw.port,
            &lead_path,
            62 + attempt,
            "batch_wait",
            json!({
                "batch_id": slow_batch_id,
                "after_token": poll_token,
                "timeout_ms": 400
            }),
            TUNNEL_HEADERS,
        )
        .await;
        assert_ne!(wait_rpc["result"]["isError"], true, "{wait_rpc}");
        let sc = wait_rpc["result"]["structuredContent"].clone();
        if sc["timed_out"] == true {
            timed_out_sc = Some(sc);
            break;
        }
        if let Some(next) = sc["next_token"].as_str() {
            poll_token = next.to_owned();
        }
    }
    let timed_out_sc = timed_out_sc.expect("batch_wait must report timed_out=true on slow batch");
    assert_eq!(timed_out_sc["timed_out"], true, "{timed_out_sc}");
    assert_eq!(
        timed_out_sc["recommended_next_action"], "continue_wait",
        "{timed_out_sc}"
    );
    let _ = mcp_call_path(
        gw.port,
        &lead_path,
        70,
        "batch_cancel",
        json!({"batch_id": slow_batch_id, "abort_inflight": true}),
        TUNNEL_HEADERS,
    )
    .await;

    // 3. Sandbox gateway (without --unrestricted-fs) rejects WebLead workspace_switch.
    let sandbox_gw = GatewayGuard::spawn_with_options(GatewayOptions {
        unrestricted_fs: false,
        enable_web_lead: true,
        ..Default::default()
    })
    .await;
    let sandbox_lead_path = format!("/mcp/lead/{}", sandbox_gw.lead_key());
    let denied_switch = mcp_call_path(
        sandbox_gw.port,
        &sandbox_lead_path,
        80,
        "workspace_switch",
        json!({"root": repo_c_dir.path().to_str().unwrap()}),
        TUNNEL_HEADERS,
    )
    .await;
    assert_eq!(
        denied_switch["result"]["isError"], true,
        "sandbox WebLead workspace_switch must be rejected: {denied_switch}"
    );
    assert_eq!(
        denied_switch["result"]["structuredContent"]["error"], "workspace_switch_forbidden",
        "{denied_switch}"
    );
}
