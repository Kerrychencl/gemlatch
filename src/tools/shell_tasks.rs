//! Supervised background shell task manager and `shell_task` tool.
//!
//! Background jobs run through `crate::shell::execute_configured` ->
//! `crate::process::run`, preserving GemLatch's `TreeGuard` process supervision
//! (Windows Job Object / Unix process group), bounded Head+Tail capture, and
//! secret redaction before storage or compaction.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use serde::Serialize;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

use super::args::{ShellTaskAction, ShellTaskArgs};
use super::helpers::{poisoned, problem};
use super::{AgentTools, ToolResult};
use crate::clock::Utc;
use crate::output_compactor::{CompactOptions, OutputFramework, compact_output};
use crate::process::ProcessResult;
use crate::redact::{Redactor, TextKind};
use crate::sandbox::SandboxPath;
use crate::shell::Shell;
use crate::state::CommandRecord;

pub(crate) const MAX_SMART_HOLD_MS: u64 = 45_000;
const MAX_TRACKED_JOBS: usize = 32;
const MAX_RUNNING_JOBS: usize = 8;
const CANCEL_REAP_GRACE_MS: u64 = 4_000;
const COMPACT_STREAM_MAX_BYTES: usize = 16 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ShellJobStatus {
    Running,
    Completed,
    Failed,
    TimedOut,
    Cancelled,
    Error,
}

/// Cloneable mirror of `crate::process::ProcessResult` with identical JSON fields.
#[derive(Clone, Debug, Serialize)]
pub(crate) struct CapturedProcessOutput {
    pub(crate) exit_code: Option<i32>,
    pub(crate) stdout: String,
    pub(crate) stderr: String,
    pub(crate) duration_ms: u64,
    pub(crate) timed_out: bool,
    pub(crate) cancelled: bool,
    pub(crate) truncated: bool,
    pub(crate) stdout_truncated: bool,
    pub(crate) stderr_truncated: bool,
    pub(crate) stdout_total_bytes: u64,
    pub(crate) stderr_total_bytes: u64,
    pub(crate) stdout_omitted_bytes: u64,
    pub(crate) stderr_omitted_bytes: u64,
}

impl From<ProcessResult> for CapturedProcessOutput {
    fn from(res: ProcessResult) -> Self {
        Self {
            exit_code: res.exit_code,
            stdout: res.stdout,
            stderr: res.stderr,
            duration_ms: res.duration_ms,
            timed_out: res.timed_out,
            cancelled: res.cancelled,
            truncated: res.truncated,
            stdout_truncated: res.stdout_truncated,
            stderr_truncated: res.stderr_truncated,
            stdout_total_bytes: res.stdout_total_bytes,
            stderr_total_bytes: res.stderr_total_bytes,
            stdout_omitted_bytes: res.stdout_omitted_bytes,
            stderr_omitted_bytes: res.stderr_omitted_bytes,
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct FinishedShellJob {
    pub(crate) status: ShellJobStatus,
    pub(crate) output: Option<CapturedProcessOutput>,
    pub(crate) error: Option<String>,
    pub(crate) redacted_secrets: usize,
    pub(crate) finished_at: String,
    pub(crate) duration_ms: u64,
    pub(crate) ledger_recorded: bool,
}

#[derive(Debug)]
enum ShellJobState {
    Running,
    Finished(FinishedShellJob),
}

#[derive(Debug)]
pub(crate) struct ShellJobEntry {
    pub(crate) job_id: String,
    pub(crate) command_redacted: String,
    pub(crate) command_kind: TextKind,
    pub(crate) subpath_redacted: String,
    pub(crate) shell: &'static str,
    pub(crate) started_at: String,
    pub(crate) started_instant: Instant,
    cancel: CancellationToken,
    done_rx: watch::Receiver<bool>,
    state: Mutex<ShellJobState>,
}

fn lock_unpoisoned<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Await background job completion without holding `watch::Ref` across `.await`.
pub(crate) async fn wait_until_done(rx: &mut watch::Receiver<bool>) -> bool {
    loop {
        if *rx.borrow_and_update() {
            return true;
        }
        if rx.changed().await.is_err() {
            return false;
        }
    }
}

impl ShellJobEntry {
    pub(crate) fn subscribe_done(&self) -> watch::Receiver<bool> {
        self.done_rx.clone()
    }

    pub(crate) fn is_running(&self) -> bool {
        matches!(*lock_unpoisoned(&self.state), ShellJobState::Running)
    }

    pub(crate) fn status(&self) -> ShellJobStatus {
        match &*lock_unpoisoned(&self.state) {
            ShellJobState::Running => ShellJobStatus::Running,
            ShellJobState::Finished(fin) => fin.status,
        }
    }

    pub(crate) fn finished_snapshot(&self) -> Option<FinishedShellJob> {
        match &*lock_unpoisoned(&self.state) {
            ShellJobState::Running => None,
            ShellJobState::Finished(fin) => Some(fin.clone()),
        }
    }

    pub(crate) fn mark_ledger_recorded(&self) -> bool {
        let mut guard = lock_unpoisoned(&self.state);
        if let ShellJobState::Finished(fin) = &mut *guard
            && !fin.ledger_recorded
        {
            fin.ledger_recorded = true;
            return true;
        }
        false
    }

    pub(crate) fn elapsed_ms(&self) -> u64 {
        match &*lock_unpoisoned(&self.state) {
            ShellJobState::Running => {
                u64::try_from(self.started_instant.elapsed().as_millis()).unwrap_or(u64::MAX)
            }
            ShellJobState::Finished(fin) => fin.duration_ms,
        }
    }
}

pub(crate) struct SpawnShellJobSpec {
    pub(crate) sandbox: SandboxPath,
    pub(crate) raw_command: String,
    pub(crate) command_redacted: String,
    pub(crate) command_kind: TextKind,
    pub(crate) raw_subpath: Option<String>,
    pub(crate) subpath_redacted: String,
    pub(crate) shell: Shell,
    pub(crate) shell_name: &'static str,
    pub(crate) timeout_ms: Option<u64>,
    pub(crate) cargo_target_dir: Option<PathBuf>,
    pub(crate) redactor: Arc<Redactor>,
    pub(crate) initial_redacted_hits: usize,
}

/// Tracks supervised background shell processes promoted after Smart Hold.
#[derive(Debug)]
pub(crate) struct ShellTaskManager {
    shutdown_token: CancellationToken,
    next_id: AtomicU64,
    jobs: Mutex<BTreeMap<String, Arc<ShellJobEntry>>>,
}

impl Default for ShellTaskManager {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for ShellTaskManager {
    fn drop(&mut self) {
        self.shutdown();
    }
}

impl ShellTaskManager {
    pub(crate) fn new() -> Self {
        Self {
            shutdown_token: CancellationToken::new(),
            next_id: AtomicU64::new(1),
            jobs: Mutex::new(BTreeMap::new()),
        }
    }

    /// Terminate every running supervised shell task cleanly via `TreeGuard`.
    pub(crate) fn shutdown(&self) {
        self.shutdown_token.cancel();
    }

    pub(crate) fn spawn_job(&self, spec: SpawnShellJobSpec) -> Result<Arc<ShellJobEntry>, String> {
        if self.shutdown_token.is_cancelled() {
            return Err(
                "workspace is shutting down; cannot start background shell task".to_owned(),
            );
        }

        let SpawnShellJobSpec {
            sandbox,
            raw_command,
            command_redacted,
            command_kind,
            raw_subpath,
            subpath_redacted,
            shell,
            shell_name,
            timeout_ms,
            cargo_target_dir,
            redactor,
            initial_redacted_hits,
        } = spec;

        let job_cancel = self.shutdown_token.child_token();
        let (done_tx, done_rx) = watch::channel(false);
        let id_num = self.next_id.fetch_add(1, Ordering::Relaxed);
        let job_id = format!("sh_{id_num:04}");
        let started_instant = Instant::now();
        let started_at = Utc::now().to_rfc3339();

        let entry = Arc::new(ShellJobEntry {
            job_id: job_id.clone(),
            command_redacted,
            command_kind,
            subpath_redacted,
            shell: shell_name,
            started_at,
            started_instant,
            cancel: job_cancel.clone(),
            done_rx,
            state: Mutex::new(ShellJobState::Running),
        });

        {
            let mut jobs = lock_unpoisoned(&self.jobs);
            let running = jobs.values().filter(|job| job.is_running()).count();
            if running >= MAX_RUNNING_JOBS {
                return Err(format!(
                    "too many concurrent background shell tasks ({MAX_RUNNING_JOBS} active); wait for or cancel an existing job with shell_task"
                ));
            }
            while jobs.len() >= MAX_TRACKED_JOBS {
                let evict_key = jobs
                    .iter()
                    .filter(|(_, job)| !job.is_running())
                    .min_by_key(|(_, job)| job.started_instant)
                    .map(|(k, _)| k.clone());
                match evict_key {
                    Some(key) => {
                        jobs.remove(&key);
                    }
                    None => break,
                }
            }
            jobs.insert(job_id, Arc::clone(&entry));
        }

        let worker_entry = Arc::clone(&entry);
        tokio::spawn(async move {
            let result = crate::shell::execute_configured(
                &sandbox,
                &raw_command,
                raw_subpath.as_deref(),
                shell,
                (timeout_ms, crate::shell::MAX_TIMEOUT_MS),
                job_cancel,
                cargo_target_dir.as_deref(),
            )
            .await;

            let finished = match result {
                Ok(mut proc_res) => {
                    let hits = initial_redacted_hits
                        + redactor.filter_process(command_kind, &mut proc_res);
                    let status = if proc_res.cancelled {
                        ShellJobStatus::Cancelled
                    } else if proc_res.timed_out {
                        ShellJobStatus::TimedOut
                    } else if proc_res.exit_code == Some(0) {
                        ShellJobStatus::Completed
                    } else {
                        ShellJobStatus::Failed
                    };
                    let duration_ms = proc_res.duration_ms;
                    FinishedShellJob {
                        status,
                        output: Some(CapturedProcessOutput::from(proc_res)),
                        error: None,
                        redacted_secrets: hits,
                        finished_at: Utc::now().to_rfc3339(),
                        duration_ms,
                        ledger_recorded: false,
                    }
                }
                Err(error) => {
                    let (safe_error, err_hits) =
                        redactor.redact_counted(command_kind, &error.to_string());
                    FinishedShellJob {
                        status: ShellJobStatus::Error,
                        output: None,
                        error: Some(safe_error),
                        redacted_secrets: initial_redacted_hits + err_hits,
                        finished_at: Utc::now().to_rfc3339(),
                        duration_ms: u64::try_from(started_instant.elapsed().as_millis())
                            .unwrap_or(u64::MAX),
                        ledger_recorded: false,
                    }
                }
            };

            {
                let mut state = lock_unpoisoned(&worker_entry.state);
                *state = ShellJobState::Finished(finished);
            }
            let _ = done_tx.send(true);
        });

        Ok(entry)
    }

    pub(crate) fn take_if_finished(&self, job_id: &str) -> Option<FinishedShellJob> {
        let mut jobs = lock_unpoisoned(&self.jobs);
        let is_done = jobs.get(job_id).is_some_and(|job| !job.is_running());
        if !is_done {
            return None;
        }
        let entry = jobs.remove(job_id)?;
        entry.finished_snapshot()
    }

    pub(crate) async fn cancel_and_remove(&self, job_id: &str) {
        let entry = {
            let mut jobs = lock_unpoisoned(&self.jobs);
            jobs.remove(job_id)
        };
        if let Some(entry) = entry {
            entry.cancel.cancel();
            let mut rx = entry.subscribe_done();
            let _ = tokio::time::timeout(
                Duration::from_millis(CANCEL_REAP_GRACE_MS),
                wait_until_done(&mut rx),
            )
            .await;
        }
    }

    pub(crate) fn get(&self, job_id: &str) -> Option<Arc<ShellJobEntry>> {
        lock_unpoisoned(&self.jobs).get(job_id).cloned()
    }

    pub(crate) fn list(&self) -> Vec<Arc<ShellJobEntry>> {
        lock_unpoisoned(&self.jobs).values().cloned().collect()
    }
}

/// Apply framework-aware compaction to a serialized `ProcessResult` JSON object.
/// Redaction has already been applied to streams; `compact_output` redacts again
/// as defense-in-depth before any compaction or truncation.
pub(crate) fn compact_process_json(
    value: &mut serde_json::Value,
    command: &str,
    exit_code: Option<i32>,
    redactor: &Redactor,
    kind: TextKind,
) -> usize {
    let mut extra_hits = 0usize;
    let mut detected = OutputFramework::Generic;

    if let Some(stdout) = value.get("stdout").and_then(serde_json::Value::as_str)
        && !stdout.is_empty()
    {
        let res = compact_output(
            stdout,
            redactor,
            kind,
            CompactOptions {
                command: Some(command),
                exit_code,
                max_bytes: COMPACT_STREAM_MAX_BYTES,
            },
        );
        extra_hits += res.redacted;
        if res.framework != OutputFramework::Generic {
            detected = res.framework;
        }
        value["stdout"] = serde_json::Value::String(res.text);
    }

    if let Some(stderr) = value.get("stderr").and_then(serde_json::Value::as_str)
        && !stderr.is_empty()
    {
        let res = compact_output(
            stderr,
            redactor,
            kind,
            CompactOptions {
                command: Some(command),
                exit_code,
                max_bytes: COMPACT_STREAM_MAX_BYTES,
            },
        );
        extra_hits += res.redacted;
        if res.framework != OutputFramework::Generic {
            detected = res.framework;
        }
        value["stderr"] = serde_json::Value::String(res.text);
    }

    value["compacted"] = serde_json::json!(true);
    value["compacted_framework"] = serde_json::json!(detected.as_str());
    extra_hits
}

impl AgentTools {
    pub async fn shell_task(&self, args: ShellTaskArgs, cancel: CancellationToken) -> String {
        self.shell_task_with_lead(args, cancel, false).await
    }

    pub(super) async fn shell_task_with_lead(
        &self,
        args: ShellTaskArgs,
        cancel: CancellationToken,
        lead_main_repo: bool,
    ) -> String {
        if !self.allow_shell_exec {
            return "[ERROR] shell_task is disabled in safe mode; restart with --enable-shell-exec or set allow_shell_exec = true".to_owned();
        }
        match self.shell_task_inner(args, cancel, lead_main_repo).await {
            Ok(text) => text,
            Err(error) => {
                let mut value = serde_json::json!({ "error": error.to_string() });
                let count = self.redactor.redact_value(&mut value);
                if count > 0 {
                    value["redacted_secrets"] = count.into();
                }
                value.to_string()
            }
        }
    }

    pub(super) async fn shell_task_inner(
        &self,
        args: ShellTaskArgs,
        cancel: CancellationToken,
        lead_main_repo: bool,
    ) -> ToolResult<String> {
        if cancel.is_cancelled() {
            return Err(problem("execution was cancelled"));
        }
        self.check_mutation_with_lead(lead_main_repo)?;

        match args.action {
            ShellTaskAction::List => {
                let entries = self.shell_tasks.list();
                let running_count = entries.iter().filter(|job| job.is_running()).count();
                let jobs: Vec<serde_json::Value> = entries
                    .iter()
                    .map(|job| {
                        let exit_code = job
                            .finished_snapshot()
                            .and_then(|fin| fin.output.and_then(|out| out.exit_code));
                        serde_json::json!({
                            "job_id": job.job_id,
                            "status": job.status(),
                            "command": job.command_redacted,
                            "subpath": job.subpath_redacted,
                            "shell": job.shell,
                            "started_at": job.started_at,
                            "elapsed_ms": job.elapsed_ms(),
                            "exit_code": exit_code,
                        })
                    })
                    .collect();
                Ok(serde_json::json!({
                    "running_count": running_count,
                    "total_count": jobs.len(),
                    "jobs": jobs,
                })
                .to_string())
            }
            ShellTaskAction::Status => {
                let job_id = args
                    .job_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| problem("job_id is required for shell_task status"))?;
                let entry = self
                    .shell_tasks
                    .get(job_id)
                    .ok_or_else(|| problem(format!("unknown shell job_id '{job_id}'")))?;

                let waited_start = Instant::now();
                let wait_ms = args.wait_ms.unwrap_or(0).min(MAX_SMART_HOLD_MS);
                if wait_ms > 0 && entry.is_running() {
                    let mut rx = entry.subscribe_done();
                    tokio::select! {
                        biased;
                        _ = cancel.cancelled() => {
                            return Err(problem(
                                "execution was cancelled while waiting for shell job",
                            ));
                        }
                        _ = wait_until_done(&mut rx) => {}
                        _ = tokio::time::sleep(Duration::from_millis(wait_ms)) => {}
                    }
                }
                let waited_ms =
                    u64::try_from(waited_start.elapsed().as_millis()).unwrap_or(u64::MAX);

                if let Some(finished) = entry.finished_snapshot() {
                    if entry.mark_ledger_recorded() {
                        let _ = self.record_background_completion(&entry, &finished);
                    }
                    let mut value = match &finished.output {
                        Some(output) => serde_json::to_value(output)?,
                        None => serde_json::json!({}),
                    };
                    value["job_id"] = serde_json::json!(entry.job_id);
                    value["status"] = serde_json::json!(finished.status);
                    value["command"] = serde_json::json!(entry.command_redacted);
                    value["subpath"] = serde_json::json!(entry.subpath_redacted);
                    value["shell"] = serde_json::json!(entry.shell);
                    value["started_at"] = serde_json::json!(entry.started_at);
                    value["finished_at"] = serde_json::json!(finished.finished_at);
                    value["duration_ms"] = serde_json::json!(finished.duration_ms);
                    if let Some(err) = &finished.error {
                        value["error"] = serde_json::json!(err);
                    }
                    let mut hits = finished.redacted_secrets;
                    if args.compact && finished.output.is_some() {
                        let exit_code = finished.output.as_ref().and_then(|out| out.exit_code);
                        hits += compact_process_json(
                            &mut value,
                            &entry.command_redacted,
                            exit_code,
                            &self.redactor,
                            entry.command_kind,
                        );
                    }
                    if hits > 0 {
                        value["redacted_secrets"] = hits.into();
                    }
                    Ok(value.to_string())
                } else {
                    Ok(serde_json::json!({
                        "job_id": entry.job_id,
                        "status": ShellJobStatus::Running,
                        "command": entry.command_redacted,
                        "subpath": entry.subpath_redacted,
                        "shell": entry.shell,
                        "started_at": entry.started_at,
                        "elapsed_ms": entry.elapsed_ms(),
                        "waited_ms": waited_ms,
                        "message": "Background shell job is still running. Poll again with wait_ms (up to 45000) or cancel with action=\"cancel\".",
                    })
                    .to_string())
                }
            }
            ShellTaskAction::Cancel => {
                let job_id = args
                    .job_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| problem("job_id is required for shell_task cancel"))?;
                let entry = self
                    .shell_tasks
                    .get(job_id)
                    .ok_or_else(|| problem(format!("unknown shell job_id '{job_id}'")))?;

                let was_running = entry.is_running();
                if was_running {
                    entry.cancel.cancel();
                    let mut rx = entry.subscribe_done();
                    let _ = tokio::time::timeout(
                        Duration::from_millis(CANCEL_REAP_GRACE_MS),
                        wait_until_done(&mut rx),
                    )
                    .await;
                }
                if let Some(finished) = entry.finished_snapshot()
                    && entry.mark_ledger_recorded()
                {
                    let _ = self.record_background_completion(&entry, &finished);
                }

                let status = entry.status();
                Ok(serde_json::json!({
                    "job_id": entry.job_id,
                    "status": status,
                    "cancelled": was_running || status == ShellJobStatus::Cancelled,
                    "command": entry.command_redacted,
                    "elapsed_ms": entry.elapsed_ms(),
                })
                .to_string())
            }
        }
    }

    fn record_background_completion(
        &self,
        entry: &ShellJobEntry,
        finished: &FinishedShellJob,
    ) -> ToolResult<()> {
        let record = CommandRecord {
            command: entry.command_redacted.clone(),
            subpath: entry.subpath_redacted.clone(),
            shell: entry.shell.to_owned(),
            timestamp: String::new(),
            duration_ms: finished.duration_ms,
            exit_code: finished.output.as_ref().and_then(|out| out.exit_code),
            timed_out: finished.status == ShellJobStatus::TimedOut,
            cancelled: finished.status == ShellJobStatus::Cancelled,
            error: finished.error.clone(),
        };
        self.ledger
            .lock()
            .map_err(poisoned)?
            .record_command(record)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn poisoned_shell_task_locks_recover_without_panicking() {
        let (_done_tx, done_rx) = watch::channel(true);
        let entry = Arc::new(ShellJobEntry {
            job_id: "sh_0001".to_owned(),
            command_redacted: "echo ok".to_owned(),
            command_kind: TextKind::Output,
            subpath_redacted: ".".to_owned(),
            shell: "sh",
            started_at: "2026-01-01T00:00:00Z".to_owned(),
            started_instant: Instant::now(),
            cancel: CancellationToken::new(),
            done_rx,
            state: Mutex::new(ShellJobState::Finished(FinishedShellJob {
                status: ShellJobStatus::Completed,
                output: None,
                error: None,
                redacted_secrets: 0,
                finished_at: "2026-01-01T00:00:01Z".to_owned(),
                duration_ms: 42,
                ledger_recorded: false,
            })),
        });

        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = entry.state.lock().unwrap();
            panic!("poison shell job state");
        }));
        assert!(entry.state.is_poisoned());

        let manager = ShellTaskManager::new();
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut jobs = manager.jobs.lock().unwrap();
            jobs.insert(entry.job_id.clone(), Arc::clone(&entry));
            panic!("poison shell task registry");
        }));
        assert!(manager.jobs.is_poisoned());

        assert_eq!(manager.list().len(), 1);
        let fetched = manager
            .get("sh_0001")
            .expect("entry should remain accessible");
        assert!(!fetched.is_running());
        assert_eq!(fetched.status(), ShellJobStatus::Completed);
        assert_eq!(fetched.elapsed_ms(), 42);
        assert!(fetched.mark_ledger_recorded());
        assert!(!fetched.mark_ledger_recorded());

        let taken = manager
            .take_if_finished("sh_0001")
            .expect("finished job should be taken after poison recovery");
        assert_eq!(taken.status, ShellJobStatus::Completed);
        assert!(taken.ledger_recorded);
        assert!(manager.list().is_empty());
    }
}
