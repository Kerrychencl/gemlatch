use schemars::JsonSchema;
use serde::Deserialize;

use crate::shell::Shell;
use crate::task_bus::ReportStatus;
#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceSnapshotArgs {
    pub subpath: Option<String>,
    pub depth: Option<u8>,
    pub max_entries: Option<usize>,
    /// Include a bounded read-only Git, manifest, and CI preflight summary.
    pub include_preflight: Option<bool>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum OutlineMode {
    #[default]
    Outline,
    Skeleton,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CodeOutlineArgs {
    pub subpath: Option<String>,
    pub max_files: Option<usize>,
    /// Output format: "outline" (default symbol lines) or "skeleton" (signature-only code skeleton).
    #[serde(default)]
    pub mode: Option<OutlineMode>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CodeSearchArgs {
    pub pattern: String,
    pub subpath: Option<String>,
    pub glob: Option<String>,
    pub context: Option<u8>,
    pub max_hits: Option<usize>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CodeContextArgs {
    /// Explicit regular-expression anchors. Natural-language questions are
    /// intentionally not accepted because they cannot be searched
    /// deterministically.
    pub patterns: Option<Vec<String>>,
    /// Explicit symbol names to locate in Rust/TypeScript/TSX outlines.
    pub symbols: Option<Vec<String>>,
    /// Optional workspace-relative files or directories. A path may carry a
    /// fragment anchor such as `src/auth.rs:18-72` or
    /// `src/auth.rs#authenticate`.
    pub paths: Option<Vec<String>>,
    pub subpath: Option<String>,
    pub include: Option<Vec<String>>,
    pub max_bytes: Option<usize>,
    pub cursor: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReadItem {
    pub path: String,
    pub start_line: Option<usize>,
    pub end_line: Option<usize>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BatchReadArgs {
    pub items: Vec<ReadItem>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReadImageArgs {
    pub path: String,
    /// Maximum image bytes to read (default 2 MiB, hard cap 8 MiB).
    pub max_bytes: Option<usize>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PatchEdit {
    pub path: String,
    pub old_str: String,
    pub new_str: String,
    pub expect: Option<usize>,
    /// SHA-256 of the original on-disk bytes, as an 8–64 digit hexadecimal prefix.
    pub expected_sha256: Option<String>,
    /// Set to true to create a brand-new file (requires empty `old_str`, omitted `expect`, and a non-existent target path).
    #[serde(default)]
    pub create: bool,
    /// Optional 1-based inclusive start line bound for matching `old_str`.
    #[serde(default)]
    pub start_line: Option<usize>,
    /// Optional 1-based inclusive end line bound for matching `old_str`.
    #[serde(default)]
    pub end_line: Option<usize>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SafePatchArgs {
    pub edits: Vec<PatchEdit>,
    pub verify: Option<String>,
    /// Preview patch diffs without writing files or creating snapshots.
    #[serde(default)]
    pub dry_run: bool,
    /// Apply non-failing edits and report failures separately instead of aborting the batch.
    #[serde(default)]
    pub best_effort: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ScopedExecArgs {
    pub preset: String,
    pub args: Option<Vec<String>>,
    pub timeout_ms: Option<u64>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ShellExecArgs {
    /// Unrestricted shell code, not confined to the workspace by the OS.
    pub command: String,
    /// Relative working directory, default workspace root.
    pub subpath: Option<String>,
    #[cfg_attr(windows, doc = "powershell (default), cmd, or sh.")]
    #[cfg_attr(not(windows), doc = "sh (default) or powershell (requires pwsh).")]
    pub shell: Option<Shell>,
    /// Default 60000; values above 300000 are capped; zero is rejected.
    pub timeout_ms: Option<u64>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RollbackLastArgs {
    pub snapshot_id: Option<String>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetPendingTaskArgs {
    /// Optional task ID; for example `task_id="task_20261215_000001_aabbcc"`. Omit to retrieve the active pending task.
    pub task_id: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReportTaskDoneArgs {
    /// Delegated task ID, for example `task_id="task_20261215_000001_aabbcc"`.
    pub task_id: String,
    /// One-based acceptance attempt. Repeat the same number to retrieve its result. Defaults to 1.
    pub acceptance_attempt: Option<u32>,
    /// "completed" | "failed" | "needs_input"
    pub status: ReportStatus,
    /// Concise summary of results (truncated safely at 8 KiB).
    pub summary: String,
    #[serde(default)]
    pub changed_files: Vec<String>,
    /// Verification commands/results performed (e.g. cargo check / cargo test).
    pub verification: Option<String>,
    #[serde(default)]
    pub blockers: Vec<String>,
    #[serde(default)]
    pub questions: Vec<String>,
    #[serde(default)]
    pub risk_points: Vec<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BatchSubmitArgs {
    /// Inline batch manifest object. Supply task prompts directly; task_file and
    /// non-@ attachments are rejected by this MCP submission path.
    pub manifest: serde_json::Value,
    /// Override manifest.max_parallel (1..=8).
    pub max_parallel: Option<usize>,
    /// Override the manifest base_ref used to pin isolated task worktrees.
    pub base_ref: Option<String>,
    /// Stop launching independent work after a non-blocking task failure.
    pub stop_on_error: Option<bool>,
    /// Local Chrome DevTools Protocol port for the background scheduler (default 9222).
    pub cdp_port: Option<u16>,
    /// Optional caller supplied key used to safely replay a timed out submission.
    pub idempotency_key: Option<String>,
    /// Optional top-level target workspace root override (avoids switching the gateway root).
    #[serde(default)]
    pub workspace_root: Option<String>,
    /// Optional caller task ID for anti-recursion protection.
    #[serde(default)]
    pub caller_task_id: Option<String>,
    /// Optional delegation depth for anti-recursion protection.
    #[serde(default)]
    pub depth: Option<u32>,
    /// Optional task ID; rejected by anti-recursion guard if supplied by a worker.
    #[serde(default)]
    #[schemars(skip)]
    pub task_id: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BatchStatusArgs {
    /// Batch ID returned by batch_submit.
    pub batch_id: String,
    /// Include bounded summaries and artifact paths for finished tasks (default true).
    pub include_results: Option<bool>,
    /// Opaque next_page_cursor from a truncated response. If the batch changes,
    /// a continuation expires; start a new status request without a cursor.
    pub page_cursor: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BatchConcurrencyAdviceArgs {
    /// Inline batch manifest object to validate and analyze without submitting it.
    pub manifest: serde_json::Value,
    /// Optional proposed parallelism cap (1..=8). The advice never changes it.
    pub max_parallel: Option<usize>,
    /// Optional base_ref considered by manifest validation.
    pub base_ref: Option<String>,
    /// Optional target workspace root, resolved with the same boundary checks as batch_submit.
    #[serde(default)]
    pub workspace_root: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BatchWaitArgs {
    /// Batch ID returned by batch_submit.
    pub batch_id: String,
    /// Omit on the first call. Pass the returned token on later calls to wait for the next state change.
    pub after_token: Option<String>,
    /// Maximum long-poll duration. Defaults to 60000 ms when the host negotiates
    /// MCP Progress (heartbeat every 10s) and 14000 ms otherwise.
    pub timeout_ms: Option<u64>,
    /// "terminal" (default) wakes only for terminal subtasks, human attention,
    /// pause, or batch completion; "any_change" wakes on any state change.
    #[serde(default)]
    pub wake_on: Option<BatchWakeOn>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum BatchWakeOn {
    #[default]
    Terminal,
    AnyChange,
}

impl BatchWakeOn {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Terminal => "terminal",
            Self::AnyChange => "any_change",
        }
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BatchCancelArgs {
    /// Batch ID to cancel.
    pub batch_id: String,
    /// Also cancel in-flight MCP tool executions belonging to the batch.
    pub abort_inflight: Option<bool>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BatchListArgs {
    /// Maximum number of batches to return (default 20, clamped 1..=100).
    #[serde(default)]
    pub limit: Option<usize>,
    /// Optional status filter (e.g. "running", "queued", "paused", "completed", "failed", "cancelled").
    #[serde(default)]
    pub status: Option<String>,
    /// Optional origin filter: "local_host" or "web_lead".
    #[serde(default)]
    pub origin: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceSwitchArgs {
    /// Target workspace directory path.
    pub root: String,
}
