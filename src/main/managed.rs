use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use axum::http::StatusCode;
use axum::{Json, Router};
use gemlatch::delegate::{DelegateReport, EXIT_COMPLETED, EXIT_LOCAL_ERROR, worktree};
use gemlatch::exec::AllowlistExecutor;
use gemlatch::git_diff::resolve_git_head;
use gemlatch::guard::ExecutionGuard;
use gemlatch::redact::TextKind;
use gemlatch::runtime_state::{
    BatchCheckpoint, BatchOrigin, Lease, RuntimeState, WorkerHealth, new_managed_id,
    process_identity, unix_now, worker_may_be_alive,
};
use gemlatch::sandbox::strip_verbatim_prefix;
use gemlatch::task_bus::{
    FinalizeTaskRequest, SubmitTaskRequest, TaskSnapshot, TaskStatus, TaskTemplate,
};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

use super::server::{LocalAppState, WorkspaceManager, task_bus_status};

#[path = "managed/routes_batches_state.rs"]
mod routes_batches_state;
#[path = "managed/routes_batches_submit.rs"]
mod routes_batches_submit;
#[path = "managed/routes_leases.rs"]
mod routes_leases;

type HttpError = (StatusCode, Json<Value>);
type HttpResult<T> = Result<T, HttpError>;

fn error(status: StatusCode, code: &str, message: impl std::fmt::Display) -> HttpError {
    (
        status,
        Json(json!({"error": code, "message": message.to_string()})),
    )
}

fn internal(message: impl std::fmt::Display) -> HttpError {
    error(StatusCode::INTERNAL_SERVER_ERROR, "runtime_error", message)
}

pub(super) fn workspace_conflict(message: impl std::fmt::Display) -> HttpError {
    error(StatusCode::CONFLICT, "workspace_conflict", message)
}

impl WorkspaceManager {
    fn is_legacy_lease(runtime: &RuntimeState, task_id: &str) -> std::io::Result<bool> {
        Ok(runtime
            .legacy_lease()?
            .is_some_and(|lease| lease.task_id == task_id))
    }

    fn save_lease(runtime: &RuntimeState, lease: &Lease, legacy: bool) -> std::io::Result<()> {
        if legacy {
            runtime.set_lease(lease)
        } else {
            runtime.set_lease_for(lease)
        }
    }

    fn save_worker_health(
        runtime: &RuntimeState,
        health: &WorkerHealth,
        legacy: bool,
    ) -> std::io::Result<()> {
        if legacy {
            runtime.set_worker_health(health)
        } else {
            runtime.set_worker_health_for(health)
        }
    }

    fn record_recovery_or_log(
        &self,
        runtime: &RuntimeState,
        task_id: Option<&str>,
        status: &str,
        reason: &str,
    ) {
        let current = self.current_tools();
        let reason = current.redactor().redact(TextKind::Source, reason);
        let result = match task_id {
            Some(id) => {
                if Self::is_legacy_lease(runtime, id).unwrap_or(false) {
                    runtime.record_recovery(Some(id), status, &reason)
                } else {
                    runtime.record_recovery_for(id, status, &reason)
                }
            }
            None => runtime.record_recovery(None, status, &reason),
        };
        if let Err(error) = result {
            let error = current
                .redactor()
                .redact(TextKind::Source, &error.to_string());
            eprintln!(
                "managed recovery diagnostic persistence failed for {}: {error}; status={status}; reason={reason}; worktree retained",
                task_id.unwrap_or("unknown task")
            );
        }
    }

    pub(super) fn all_managed_leases(&self) -> HttpResult<Vec<Lease>> {
        self.runtime
            .as_ref()
            .map_or(Ok(Vec::new()), |runtime| runtime.all_leases())
            .map_err(internal)
    }

    #[allow(dead_code)]
    pub(super) fn managed_lease(&self) -> HttpResult<Option<Lease>> {
        self.all_managed_leases()
            .map(|leases| leases.into_iter().next())
    }

    fn runtime(&self) -> HttpResult<&Arc<RuntimeState>> {
        self.runtime.as_ref().ok_or_else(|| {
            error(
                StatusCode::FORBIDDEN,
                "delegate_disabled",
                "managed tasks require --enable-delegate",
            )
        })
    }

    pub(super) fn validate_batch_workspace_root(
        &self,
        candidate: &Path,
        read_only: bool,
    ) -> HttpResult<PathBuf> {
        if candidate.as_os_str().is_empty() || !candidate.is_dir() {
            return Err(error(
                StatusCode::BAD_REQUEST,
                "invalid_workspace_root",
                format!(
                    "workspace_root must be an existing directory: {}",
                    candidate.display()
                ),
            ));
        }
        let canonical = std::fs::canonicalize(candidate).map_err(|err| {
            error(
                StatusCode::BAD_REQUEST,
                "invalid_workspace_root",
                format!(
                    "cannot resolve workspace_root {}: {err}",
                    candidate.display()
                ),
            )
        })?;
        for protected in &self.protected_paths {
            let resolved_protected = std::fs::canonicalize(protected).unwrap_or_else(|_| {
                protected
                    .parent()
                    .and_then(|parent| std::fs::canonicalize(parent).ok())
                    .and_then(|parent| protected.file_name().map(|name| parent.join(name)))
                    .unwrap_or_else(|| protected.clone())
            });
            if canonical.starts_with(&resolved_protected)
                || resolved_protected.starts_with(&canonical)
            {
                return Err(error(
                    StatusCode::FORBIDDEN,
                    "workspace_root_forbidden",
                    "workspace_root overlaps a protected gateway path",
                ));
            }
        }
        if !self.unrestricted_fs {
            if let Err(err) =
                AllowlistExecutor::ensure_outside_root(&canonical, &self.allowlist_path)
            {
                return Err(error(
                    StatusCode::FORBIDDEN,
                    "workspace_root_forbidden",
                    format!("allowlist.toml cannot reside inside workspace_root: {err}"),
                ));
            }
            if self.key_file_path.exists()
                && let Err(err) =
                    AllowlistExecutor::ensure_outside_root(&canonical, &self.key_file_path)
            {
                return Err(error(
                    StatusCode::FORBIDDEN,
                    "workspace_root_forbidden",
                    format!("secret.key cannot reside inside workspace_root: {err}"),
                ));
            }
            if self.lead_key_file_path.exists()
                && let Err(err) =
                    AllowlistExecutor::ensure_outside_root(&canonical, &self.lead_key_file_path)
            {
                return Err(error(
                    StatusCode::FORBIDDEN,
                    "workspace_root_forbidden",
                    format!("lead.key cannot reside inside workspace_root: {err}"),
                ));
            }
        }
        let current = self.current_tools();
        if canonical == current.root() {
            return Ok(canonical);
        }
        if self.unrestricted_fs {
            return Ok(canonical);
        }
        if read_only
            && self.cli_read_roots.iter().any(|rr| {
                std::fs::canonicalize(&rr.path)
                    .ok()
                    .is_some_and(|root| canonical.starts_with(&root))
            })
        {
            return Ok(canonical);
        }
        Err(error(
            StatusCode::FORBIDDEN,
            "workspace_root_forbidden",
            "cross-workspace batch submission requires --unrestricted-fs or an allowed root",
        ))
    }

    pub(super) async fn submit_task(&self, mut req: SubmitTaskRequest) -> HttpResult<Value> {
        let is_concurrent_or_batch = req.allow_concurrent || req.batch_id.is_some();
        if req.batch_id.is_some() && req.depth == 0 {
            req.depth = 1;
        }
        let slot_deadline = if is_concurrent_or_batch && req.wait_for_global_slot {
            tokio::time::Instant::now() + Duration::from_millis(2_500)
        } else {
            tokio::time::Instant::now()
        };
        let (_switch, current, bus, batch_checkpoint) = loop {
            let switch = self.switch_lock.lock().await;
            let current = self.current_tools();
            let bus = current.task_bus().ok_or_else(|| {
                error(
                    StatusCode::FORBIDDEN,
                    "delegate_disabled",
                    "restart with --enable-delegate",
                )
            })?;
            let batch_checkpoint = if let Some(batch_id) = req.batch_id.as_deref() {
                let batch = self
                    .runtime()?
                    .batch_progress(batch_id)
                    .map_err(internal)?
                    .ok_or_else(|| workspace_conflict("batch checkpoint not found"))?;
                if batch.status != "running" || batch.paused_reason.is_some() {
                    return Err(workspace_conflict(format!(
                        "batch '{batch_id}' is {}",
                        batch.status
                    )));
                }
                if batch.max_parallel > 1 && !req.allow_concurrent {
                    return Err(workspace_conflict(
                        "parallel batch requires a concurrent worker",
                    ));
                }
                Some(batch)
            } else {
                None
            };
            if req.allow_concurrent
                && let Some(runtime) = &self.runtime
                && runtime.legacy_lease().map_err(internal)?.is_some()
            {
                return Err(workspace_conflict(
                    "legacy single-task lease is active; wait for it to finish or recover before starting swarm mode",
                ));
            }
            if is_concurrent_or_batch {
                let limit = self
                    .max_global_workers
                    .clamp(1, gemlatch::task_bus::MAX_CONCURRENT_TASKS);
                let mut bus_rx = bus.subscribe();
                let mut batch_rx = self
                    .runtime
                    .as_ref()
                    .map(|runtime| runtime.subscribe_batch_changes());
                let active = bus.active_task_count();
                if active >= limit {
                    drop(switch);
                    if !req.wait_for_global_slot || tokio::time::Instant::now() >= slot_deadline {
                        if req.wait_for_global_slot {
                            return Err((
                                StatusCode::TOO_MANY_REQUESTS,
                                Json(json!({
                                    "error": "global_worker_limit",
                                    "message": format!("maximum global workers ({limit}) already active"),
                                    "max_global_workers": limit,
                                    "active_workers": active,
                                })),
                            ));
                        }
                        return Err(workspace_conflict(format!(
                            "maximum global workers ({limit}) already active"
                        )));
                    }
                    tokio::select! {
                        _ = bus_rx.changed() => {}
                        _ = async {
                            match batch_rx.as_mut() {
                                Some(rx) => {
                                    let _ = rx.changed().await;
                                }
                                None => std::future::pending::<()>().await,
                            }
                        } => {}
                        _ = tokio::time::sleep_until(slot_deadline) => {}
                    }
                    continue;
                }
            }
            break (switch, current, bus, batch_checkpoint);
        };
        let is_read_only = req.template.is_some_and(TaskTemplate::is_read_only);
        let effective_root = if let Some(expected) = &req.workspace_root {
            let validated = self.validate_batch_workspace_root(expected, is_read_only)?;
            if let Some(batch) = &batch_checkpoint {
                let item_root = req
                    .batch_index
                    .and_then(|idx| batch.items.get(idx))
                    .and_then(|item| item.workspace_root.as_deref())
                    .and_then(|p| std::fs::canonicalize(p).ok());
                let batch_root = batch
                    .workspace_root
                    .as_deref()
                    .and_then(|p| std::fs::canonicalize(p).ok());
                let allowed = item_root.as_deref() == Some(validated.as_path())
                    || (item_root.is_none() && batch_root.as_deref() == Some(validated.as_path()))
                    || validated.as_path() == current.root();
                if !allowed {
                    return Err(error(
                        StatusCode::FORBIDDEN,
                        "workspace_root_mismatch",
                        "task workspace_root does not match the batch checkpoint workspace_root",
                    ));
                }
            }
            validated
        } else {
            current.root().to_path_buf()
        };
        let map_bus = |e: gemlatch::task_bus::TaskBusError| {
            // Keep the original task-bus error shape for callers.
            let text = current.redactor().redact(TextKind::Source, &e.to_string());
            (task_bus_status(&e), Json(json!({"error": text})))
        };

        if req.allow_concurrent {
            req.require_task_id = true;
            if req.force {
                return Err(error(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "force cannot be combined with allow_concurrent",
                ));
            }
            if !is_read_only && !req.managed.as_ref().is_some_and(|m| m.isolate) {
                return Err(error(
                    StatusCode::BAD_REQUEST,
                    "invalid_isolation",
                    "concurrent write tasks require an isolated worktree",
                ));
            }
            if req.lease_owner.is_some()
                && (req.template != Some(TaskTemplate::Review) || req.managed.is_some())
            {
                return Err(workspace_conflict(
                    "only a read-only review can use a task lease",
                ));
            }
            let Some(request) = req.managed.clone() else {
                let review_lease = if let Some(owner) = &req.lease_owner {
                    let primary = bus.get_task(owner).map_err(map_bus)?.task;
                    if primary.status != TaskStatus::Completed
                        || primary.batch_id != req.batch_id
                        || primary.batch_index != req.batch_index
                    {
                        return Err(workspace_conflict(
                            "review must match its completed primary task",
                        ));
                    }
                    Some(
                        self.runtime()?
                            .lease_for(owner)
                            .map_err(internal)?
                            .ok_or_else(|| {
                                workspace_conflict("review worktree is no longer leased")
                            })?,
                    )
                } else {
                    None
                };
                let root = review_lease
                    .as_ref()
                    .map_or(effective_root.as_path(), |lease| {
                        lease.active_root.as_path()
                    });
                let mut tools = self
                    .build_tools(root)
                    .map_err(internal)?
                    .with_shell_exec(false);
                if let Some(isolation) = review_lease
                    .as_ref()
                    .and_then(|lease| lease.isolation.as_ref())
                {
                    tools = tools.with_isolation(
                        isolation.branch.clone(),
                        isolation.cargo_target_dir.clone(),
                    );
                }
                if req.base_head.is_none() {
                    req.base_head = resolve_git_head(root).await;
                }
                let record = bus
                    .submit_checked(req, tools.sandbox(), None, None, |record| {
                        tools.task_payload(record, false).map(drop)
                    })
                    .map_err(map_bus)?;
                let tools = tools.with_bound_task(record.task_id.clone());
                self.task_tools
                    .write()
                    .expect("task_tools lock")
                    .insert(record.task_id.clone(), Arc::new(tools));
                let mut response = json!({
                    "task_id": record.task_id,
                    "prompt_truncated_bytes": record.prompt_truncated_bytes,
                    "status": record.status,
                    "seq": record.seq,
                    "base_head": record.base_head,
                });
                if review_lease.is_some() {
                    let path = self
                        .runtime()?
                        .full_report_path(&record.task_id)
                        .map_err(internal)?;
                    response["report_path"] = json!(strip_verbatim_prefix(path));
                }
                return Ok(response);
            };

            let runtime = self.runtime()?;
            gemlatch::task_bus::TaskBus::validate_submission(&req).map_err(map_bus)?;
            let reports = Arc::clone(runtime);
            tokio::task::spawn_blocking(move || reports.ensure_report_capacity())
                .await
                .map_err(internal)?
                .map_err(internal)?;
            let id = new_managed_id();
            let worktree_started = std::time::Instant::now();
            let mut lease = worktree::prepare(&effective_root, &id, &request)
                .await
                .map_err(|e| error(StatusCode::BAD_REQUEST, "invalid_isolation", e))?;
            runtime.set_lease_for(&lease).map_err(internal)?;
            let mut created = false;
            let prepared = async {
                worktree::create(&lease, runtime).await.map_err(internal)?;
                created = true;
                worktree::validate_checkout(&lease).map_err(internal)?;
                if let Some(isolation) = lease.isolation.as_mut() {
                    isolation.worktree_prepare_ms =
                        worktree_started.elapsed().as_millis() as u64;
                }
                runtime.set_lease_for(&lease).map_err(internal)?;
                self.claim_workspace(&lease.original_root).map_err(internal)?;
                self.claim_workspace(&lease.active_root).map_err(internal)?;
                let mut tools = self
                    .build_tools(&lease.active_root)
                    .map_err(internal)?
                    .with_bound_task(id.clone());
                if let Some(isolation) = &lease.isolation {
                    tools = tools.with_isolation(
                        isolation.branch.clone(),
                        isolation.cargo_target_dir.clone(),
                    );
                }
                if is_read_only {
                    tools = tools.with_shell_exec(false);
                }
                req.base_head = match &lease.isolation {
                    Some(isolation) => Some(isolation.base.clone()),
                    None => resolve_git_head(&effective_root).await,
                };
                let sandbox = tools.sandbox();
                let branch = lease.isolation.as_ref().map(|iso| iso.branch.clone());
                let record = bus
                    .submit_checked(req, sandbox, Some(id.clone()), branch, |record| {
                        tools.task_payload(record, false).map(drop)
                    })
                    .map_err(map_bus)?;
                self.task_tools
                    .write()
                    .expect("task_tools lock")
                    .insert(id.clone(), Arc::new(tools));
                Ok(json!({
                    "task_id": record.task_id,
                    "prompt_truncated_bytes": record.prompt_truncated_bytes,
                    "status": record.status,
                    "seq": record.seq,
                    "base_head": record.base_head,
                    "report_path": strip_verbatim_prefix(runtime.full_report_path(&id).map_err(internal)?),
                    "root": strip_verbatim_prefix(&lease.active_root),
                    "isolation_branch": record.isolation_branch,
                }))
            }
            .await;
            if prepared.is_err() {
                if worktree::remove(&lease, runtime).await.is_ok() {
                    if created
                        && let Err(error) =
                            worktree::discard_unsubmitted_branch(&lease, runtime).await
                    {
                        eprintln!("isolation setup failed, branch retained: {error}");
                    }
                    runtime.clear_lease_for(&id).map_err(internal)?;
                    self.sync_workspace_locks().map_err(internal)?;
                } else {
                    let mut lease = lease;
                    lease.worker_pid = None;
                    lease.expires_at = gemlatch::clock::Utc::now();
                    runtime.set_lease_for(&lease).map_err(internal)?;
                }
            }
            return prepared;
        }

        let cross_workspace = effective_root != current.root();
        if cross_workspace {
            req.require_task_id = true;
        }
        let leases = self.all_managed_leases()?;
        match leases.as_slice() {
            [lease]
                if req.lease_owner.as_deref() == Some(&lease.task_id)
                    && req.template == Some(TaskTemplate::Review)
                    && req.managed.is_none()
                    && !req.force
                    && bus
                        .get_task(&lease.task_id)
                        .is_ok_and(|snapshot| snapshot.task.status == TaskStatus::Completed) => {}
            [lease, ..] => {
                return Err(workspace_conflict(format!(
                    "workspace is leased to task {}",
                    lease.task_id
                )));
            }
            [] if req.lease_owner.is_some() => {
                return Err(workspace_conflict("managed task lease is no longer active"));
            }
            [] => {}
        }
        let Some(request) = req.managed.clone() else {
            if req.base_head.is_none() {
                req.base_head = resolve_git_head(&effective_root).await;
            }
            let runtime = req
                .lease_owner
                .as_ref()
                .map(|_| self.runtime())
                .transpose()?;
            let record = if cross_workspace {
                let mut tools = self.build_tools(&effective_root).map_err(internal)?;
                if is_read_only {
                    tools = tools.with_shell_exec(false);
                }
                let record = bus
                    .submit_checked(req, tools.sandbox(), None, None, |record| {
                        tools.task_payload(record, false).map(drop)
                    })
                    .map_err(map_bus)?;
                let tools = tools.with_bound_task(record.task_id.clone());
                self.task_tools
                    .write()
                    .expect("task_tools lock")
                    .insert(record.task_id.clone(), Arc::new(tools));
                record
            } else {
                bus.submit_checked(req, current.sandbox(), None, None, |record| {
                    current.task_payload(record, false).map(drop)
                })
                .map_err(map_bus)?
            };
            let mut response = json!({
                "task_id": record.task_id,"prompt_truncated_bytes":record.prompt_truncated_bytes,
                "status": record.status,
                "seq": record.seq,
                "base_head": record.base_head,
            });
            if let Some(runtime) = runtime {
                // The review report must survive removal of the leased worktree.
                let path = runtime
                    .full_report_path(&record.task_id)
                    .map_err(internal)?;
                response["report_path"] = json!(strip_verbatim_prefix(path));
            }
            return Ok(response);
        };

        let runtime = self.runtime()?;
        let _mutation = current
            .mutation_lock()
            .try_lock()
            .map_err(|_| workspace_conflict("a workspace mutation is in progress"))?;
        if bus.in_flight_calls() != 0 || bus.active_task_id().is_some_and(|_| !req.force) {
            return Err(workspace_conflict(
                "a delegated task or tool call is in progress",
            ));
        }
        gemlatch::task_bus::TaskBus::validate_submission(&req).map_err(map_bus)?;
        let reports = Arc::clone(runtime);
        tokio::task::spawn_blocking(move || reports.ensure_report_capacity())
            .await
            .map_err(internal)?
            .map_err(internal)?;
        let id = new_managed_id();
        let worktree_started = std::time::Instant::now();
        let mut lease = worktree::prepare(&effective_root, &id, &request)
            .await
            .map_err(|e| error(StatusCode::BAD_REQUEST, "invalid_isolation", e))?;
        if cross_workspace {
            runtime.set_lease_for(&lease).map_err(internal)?;
        } else {
            runtime.set_lease(&lease).map_err(internal)?;
        }
        let mut created = false;
        let prepared = async {
            worktree::create(&lease, runtime).await.map_err(internal)?;
            created = true;
            worktree::validate_checkout(&lease).map_err(internal)?;
            if let Some(isolation) = lease.isolation.as_mut() {
                isolation.worktree_prepare_ms = worktree_started.elapsed().as_millis() as u64;
            }
            if cross_workspace {
                runtime.set_lease_for(&lease).map_err(internal)?;
            } else {
                runtime.set_lease(&lease).map_err(internal)?;
            }
            self.claim_workspace(&lease.original_root).map_err(internal)?;
            self.claim_workspace(&lease.active_root).map_err(internal)?;
            let tools = if cross_workspace {
                let mut tools = self
                    .build_tools(&lease.active_root)
                    .map_err(internal)?
                    .with_bound_task(id.clone());
                if let Some(isolation) = &lease.isolation {
                    tools = tools.with_isolation(
                        isolation.branch.clone(),
                        isolation.cargo_target_dir.clone(),
                    );
                }
                if is_read_only {
                    tools = tools.with_shell_exec(false);
                }
                Some(tools)
            } else {
                match &lease.isolation {
                    Some(isolation) => Some(
                        self.build_tools(&lease.active_root)
                            .map_err(internal)?
                            .with_isolation(
                                isolation.branch.clone(),
                                isolation.cargo_target_dir.clone(),
                            ),
                    ),
                    None => None,
                }
            };
            req.base_head = match &lease.isolation {
                Some(isolation) => Some(isolation.base.clone()),
                None => resolve_git_head(&effective_root).await,
            };
            let sandbox = tools
                .as_ref()
                .map_or(current.sandbox(), |tools| tools.sandbox());
            let branch = lease
                .isolation
                .as_ref()
                .map(|isolation| isolation.branch.clone());
            let record = bus
                .submit_checked(req, sandbox, Some(id.clone()), branch, |record| {
                    if let Some(t) = &tools {
                        t.task_payload(record, false).map(drop)
                    } else {
                        current.task_payload(record, false).map(drop)
                    }
                })
                .map_err(map_bus)?;
            if let Some(tools) = tools {
                if cross_workspace {
                    self.task_tools
                        .write()
                        .expect("task_tools lock")
                        .insert(id.clone(), Arc::new(tools));
                } else {
                    self.replace_tools(tools);
                }
            }
            Ok(json!({
                "task_id": record.task_id,"prompt_truncated_bytes":record.prompt_truncated_bytes, "status": record.status, "seq": record.seq, "base_head": record.base_head,
                "report_path": strip_verbatim_prefix(runtime.full_report_path(&id).map_err(internal)?),
                "root": strip_verbatim_prefix(&lease.active_root),
                "isolation_branch": record.isolation_branch,
            }))
        }
        .await;
        if prepared.is_err() {
            // Keep the lease on disk if Git is temporarily unable to remove
            // the checkout. The recovery loop will retry once it expires.
            if worktree::remove(&lease, runtime).await.is_ok() {
                if created
                    && let Err(error) = worktree::discard_unsubmitted_branch(&lease, runtime).await
                {
                    eprintln!("isolation setup failed, branch retained: {error}");
                }
                if cross_workspace {
                    runtime.clear_lease_for(&id).map_err(internal)?;
                } else {
                    runtime.clear_lease().map_err(internal)?;
                }
                self.sync_workspace_locks().map_err(internal)?;
            } else {
                let mut lease = lease;
                lease.worker_pid = None;
                lease.expires_at = gemlatch::clock::Utc::now();
                if cross_workspace {
                    runtime.set_lease_for(&lease).map_err(internal)?;
                } else {
                    runtime.set_lease(&lease).map_err(internal)?;
                }
            }
        }
        prepared
    }

    pub(super) fn task_response(
        &self,
        snapshot: TaskSnapshot,
        ledger_summary: String,
    ) -> HttpResult<Value> {
        let report = if snapshot.task.managed && snapshot.task.status.is_terminal() {
            let saved = self
                .runtime()?
                .completed_report(&snapshot.task.task_id)
                .map_err(internal)?;
            let cleanup_pending = self
                .runtime()?
                .lease_for(&snapshot.task.task_id)
                .map_err(internal)?
                .is_some();
            saved.filter(|report| {
                !cleanup_pending
                    || report
                        .isolation
                        .as_ref()
                        .is_some_and(|i| i.retained_worktree.is_some())
            })
        } else {
            None
        };
        Ok(json!({
            "task": snapshot.task, "mcp_heartbeat": snapshot.mcp_heartbeat,
            "seq": snapshot.seq, "ledger_summary": ledger_summary, "delegate_report": report
        }))
    }

    pub(super) async fn resume_managed_workspace(&self) -> super::AppResult<()> {
        let Some(runtime) = &self.runtime else {
            return Ok(());
        };
        let bus = self.current_tools().task_bus();
        for lease in runtime.all_leases()? {
            self.claim_workspace(&lease.original_root)?;
            if lease.active_root.is_dir() {
                self.claim_workspace(&lease.active_root)?;
            }
            if Self::is_legacy_lease(runtime, &lease.task_id)? {
                let (root, isolation) =
                    if lease.active_root.is_dir() && !self.recovery_needed(&lease)? {
                        (&lease.active_root, lease.isolation.as_ref())
                    } else {
                        (&lease.original_root, None)
                    };
                let mut tools = self.build_tools(root)?;
                if let Some(isolation) = isolation {
                    tools = tools.with_isolation(
                        isolation.branch.clone(),
                        isolation.cargo_target_dir.clone(),
                    );
                }
                self.replace_tools(tools);
            } else if lease.active_root.is_dir() && !self.recovery_needed(&lease)? {
                let mut tools = self
                    .build_tools(&lease.active_root)?
                    .with_bound_task(lease.task_id.clone());
                if let Some(isolation) = &lease.isolation {
                    tools = tools.with_isolation(
                        isolation.branch.clone(),
                        isolation.cargo_target_dir.clone(),
                    );
                }
                if bus
                    .as_ref()
                    .and_then(|b| b.get_task(&lease.task_id).ok())
                    .is_some_and(|s| s.task.template.is_some_and(TaskTemplate::is_read_only))
                {
                    tools = tools.with_shell_exec(false);
                }
                self.task_tools
                    .write()
                    .expect("task_tools lock")
                    .insert(lease.task_id.clone(), Arc::new(tools));
            }
        }
        Ok(())
    }

    pub(super) fn monitor_managed_tasks(
        self: &Arc<Self>,
        guard: ExecutionGuard,
        shutdown: CancellationToken,
    ) {
        if self.runtime.is_none() {
            return;
        }
        let manager = Arc::clone(self);
        tokio::spawn(async move {
            let mut timer = tokio::time::interval(Duration::from_secs(2));
            loop {
                tokio::select! {
                    _ = shutdown.cancelled() => return,
                    _ = timer.tick() => {
                        let _switch = manager.switch_lock.lock().await;
                        let Some(runtime) = &manager.runtime else { continue; };
                        let leases = match runtime.all_leases() {
                            Ok(leases) => leases,
                            Err(error) => {
                                manager.record_recovery_or_log(runtime, None, "blocked", &error.to_string());
                                continue;
                            }
                        };
                        for lease in leases {
                            match runtime.recovery_diagnostic_for(&lease.task_id) {
                                Ok(Some(record)) if record.next_retry_unix > unix_now() => continue,
                                Err(error) => {
                                    eprintln!(
                                        "managed recovery record unreadable for {}; preserved for inspection: {error}",
                                        lease.task_id
                                    );
                                    continue;
                                }
                                _ => {}
                            }
                            match manager.recovery_needed(&lease) {
                                Ok(false) => continue,
                                Err(error) => {
                                    manager.record_recovery_or_log(runtime, Some(&lease.task_id), "blocked", &error.to_string());
                                    continue;
                                }
                                Ok(true) => {}
                            }
                            guard.cancel_task(&lease.task_id);
                            let legacy = Self::is_legacy_lease(runtime, &lease.task_id).unwrap_or(false);
                            let cancellation = runtime.worker_health_for(&lease.task_id).and_then(|health| {
                                if let Some(mut health) = health {
                                    health.cancellation_unix.get_or_insert(unix_now());
                                    Self::save_worker_health(runtime, &health, legacy)?;
                                }
                                Ok(())
                            });
                            if let Err(error) = cancellation {
                                manager.record_recovery_or_log(
                                    runtime,
                                    Some(&lease.task_id),
                                    "blocked",
                                    &format!("cannot persist worker cancellation: {error}"),
                                );
                                continue;
                            }
                            let current = manager.current_tools();
                            if let Some(bus) = current.task_bus() {
                                if let Ok(snap) = bus.get_task(&lease.task_id)
                                    && !snap.task.status.is_terminal()
                                    && let Err(error) = bus.finalize_task(
                                        &lease.task_id,
                                        FinalizeTaskRequest {
                                            status: TaskStatus::TimedOut,
                                            summary: Some("managed execution deadline or worker health failed".into()),
                                            changed_files: vec![],
                                            verification: None,
                                            blockers: vec![],
                                            questions: vec![],
                                            risk_points: vec![],
                                            abort_inflight: true,
                                            approval_card: false,
                                            actual_model: None,
                                            error_code: Some("timed_out".into()),
                                            duration_ms: None,
                                            approval_tool: None,
                                        },
                                    )
                                {
                                    manager.record_recovery_or_log(
                                        runtime,
                                        Some(&lease.task_id),
                                        "blocked",
                                        &format!("cannot persist task cancellation: {error}"),
                                    );
                                    continue;
                                }
                                if bus.in_flight_calls_for_task(&lease.task_id) > 0 {
                                    manager.record_recovery_or_log(
                                        runtime,
                                        Some(&lease.task_id),
                                        "cancelling",
                                        "waiting for in-flight tools to exit; worktree retained",
                                    );
                                    continue;
                                }
                            }
                            // Never clean a worktree while an identifiable worker may still own it.
                            let identity = runtime
                                .worker_health_for(&lease.task_id)
                                .ok()
                                .flatten()
                                .and_then(|h| h.process_identity);
                            if lease.worker_pid.is_some_and(|pid| worker_may_be_alive(pid, identity.as_deref())) {
                                manager.record_recovery_or_log(
                                    runtime,
                                    Some(&lease.task_id),
                                    "blocked",
                                    "worker did not exit after cancellation; stop the recorded worker, then recovery will retry; worktree retained",
                                );
                                continue;
                            }
                            match tokio::time::timeout(Duration::from_secs(120), manager.recover(&lease)).await {
                                Ok(Ok(())) => {}
                                Ok(Err((_, body))) => {
                                    manager.record_recovery_or_log(runtime, Some(&lease.task_id), "blocked", &body.0.to_string());
                                }
                                Err(_) => {
                                    manager.record_recovery_or_log(
                                        runtime,
                                        Some(&lease.task_id),
                                        "blocked",
                                        "recovery exceeded 120 seconds; preserved for retry",
                                    );
                                }
                            }
                        }
                    }
                }
            }
        });
    }

    fn recovery_needed(&self, lease: &Lease) -> std::io::Result<bool> {
        if lease.orphaned() {
            return Ok(true);
        }
        let runtime = self.runtime.as_ref().expect("managed runtime");
        let Some(mut health) = runtime
            .worker_health_for(&lease.task_id)?
            .filter(|h| h.task_id == lease.task_id)
        else {
            // Legacy workers have a hard deadline, never an indefinite PID-only lease.
            return Ok(lease.expires_at <= gemlatch::clock::Utc::now());
        };
        let previous = health.clone();
        let now = unix_now();
        if let Some(pid) = lease.worker_pid
            && health.process_identity.is_some()
            && process_identity(pid)
                .is_some_and(|current| health.process_identity.as_deref() != Some(current.as_str()))
        {
            return Ok(true);
        }
        let snapshot = self
            .current_tools()
            .task_bus()
            .and_then(|b| b.get_task(&lease.task_id).ok());
        let accepting = snapshot
            .as_ref()
            .is_some_and(|s| s.mcp_heartbeat.acceptance_in_flight > 0);
        let phase = if accepting { "acceptance" } else { "executing" };
        if health.phase != phase {
            health.phase = phase.into();
            health.phase_started_unix = now;
        }
        if let Some(snapshot) = &snapshot {
            if snapshot.seq != health.progress_seq
                || snapshot.mcp_heartbeat.completed_calls != health.completed_calls
            {
                health.progress_seq = snapshot.seq;
                health.completed_calls = snapshot.mcp_heartbeat.completed_calls;
                health.progress_unix = now;
            }
            if accepting {
                health.phase_started_unix = snapshot.mcp_heartbeat.acceptance_started_unix;
            }
        }
        if health != previous {
            let legacy = Self::is_legacy_lease(runtime, &lease.task_id)?;
            Self::save_worker_health(runtime, &health, legacy)?;
        }
        let stale_heartbeat = now.saturating_sub(health.heartbeat_unix) > 30;
        let stalled = now.saturating_sub(health.progress_unix) > 900;
        let expired = if accepting {
            let allowance = snapshot
                .as_ref()
                .map_or(600, |s| {
                    s.task
                        .acceptance_timeout_sec
                        .saturating_mul(s.task.acceptance_commands.len().clamp(1, 16) as u64)
                })
                .min(3600)
                .saturating_add(30);
            let overdue_seconds = (gemlatch::clock::Utc::now() - lease.expires_at)
                .num_milliseconds()
                .max(0) as u64
                / 1000;
            let started_before_deadline =
                health.phase_started_unix <= now.saturating_sub(overdue_seconds);
            !started_before_deadline || now.saturating_sub(health.phase_started_unix) > allowance
        } else {
            lease.expires_at <= gemlatch::clock::Utc::now() || stalled
        };
        Ok(expired || stale_heartbeat || health.cancellation_unix.is_some())
    }

    async fn recover(&self, lease: &Lease) -> HttpResult<()> {
        let runtime = self.runtime()?;
        let current = self.current_tools();
        let bus = current
            .task_bus()
            .ok_or_else(|| internal("task bus is unavailable"))?;
        if let Some(saved) = runtime.completed_report(&lease.task_id).map_err(internal)? {
            if saved
                .isolation
                .as_ref()
                .is_some_and(|i| i.retained_worktree.is_some())
            {
                self.finish(lease, saved).await?;
                return Ok(());
            }
            return self.release(lease, runtime).await;
        }
        let snapshot = match bus.get_task(&lease.task_id) {
            Ok(snapshot) => bus.public_snapshot(snapshot),
            Err(gemlatch::task_bus::TaskBusError::NotFound(_)) => {
                return self.release(lease, runtime).await;
            }
            Err(error) => return Err(internal(error)),
        };
        let mut report = DelegateReport::from_task(&snapshot.task);
        if !report.status.is_terminal() {
            report.status = TaskStatus::TimedOut;
            report.summary =
                "The gateway recovered the managed task lease with no active worker.".into();
        }
        report.partial_output = true;
        report.worker_error =
            Some("Worker report missing. Recovered from the saved task record.".into());
        self.finish(lease, report).await?;
        Ok(())
    }

    fn restore_current_if_leased(&self, lease: &Lease) -> HttpResult<()> {
        let current_root = self.current_tools().root().to_path_buf();
        let active_matches = current_root == lease.active_root
            || std::fs::canonicalize(&lease.active_root)
                .ok()
                .is_some_and(|p| p == current_root);
        let original_matches = current_root == lease.original_root
            || std::fs::canonicalize(&lease.original_root)
                .ok()
                .is_some_and(|p| p == current_root);
        if active_matches && !original_matches {
            let tools = self.build_tools(&lease.original_root).map_err(internal)?;
            self.replace_tools(tools);
        }
        Ok(())
    }

    async fn finish(
        &self,
        lease: &Lease,
        mut report: DelegateReport,
    ) -> HttpResult<DelegateReport> {
        let runtime = self.runtime()?;
        let current = self.current_tools();
        let bus = current
            .task_bus()
            .ok_or_else(|| internal("task bus is unavailable"))?;
        let lock_tools = self
            .task_tools
            .read()
            .expect("task_tools lock")
            .get(&lease.task_id)
            .cloned()
            .unwrap_or_else(|| current.clone());
        let _mutation = lock_tools.mutation_lock().lock().await;
        let mut value = serde_json::to_value(&report).map_err(internal)?;
        // Preserve identifiers used by the runtime protocol.
        for field in [
            "summary",
            "worker_error",
            "report_copy_error",
            "changed_files",
            "git_diff_stat",
            "acceptance_summary",
            "blockers",
            "questions",
            "risk_points",
            "review",
            "web_reply_excerpt",
            "action_required",
        ] {
            if let Some(field) = value.get_mut(field) {
                current.redactor().redact_value(field);
            }
        }
        report = serde_json::from_value(value).map_err(internal)?;
        if !report.status.is_terminal() {
            return Err(error(
                StatusCode::BAD_REQUEST,
                "invalid_status",
                "terminal report required",
            ));
        }
        let snapshot = bus.get_task(&lease.task_id).map_err(internal)?;
        let telemetry_error_code = (report.status != TaskStatus::Completed)
            .then(|| report.exit_reason.clone())
            .filter(|code| !code.is_empty());
        let telemetry_duration_ms = (report.duration_ms > 0).then_some(report.duration_ms);
        let task = if snapshot.task.status.is_terminal() {
            let _ = bus.record_telemetry(
                &lease.task_id,
                report.web_model.clone(),
                telemetry_error_code,
                telemetry_duration_ms,
                None,
            );
            let latest = bus.get_task(&lease.task_id).unwrap_or(snapshot);
            bus.public_snapshot(latest).task
        } else {
            bus.finalize_task(
                &lease.task_id,
                FinalizeTaskRequest {
                    status: report.status,
                    summary: Some(report.summary.clone()),
                    changed_files: report.changed_files.clone(),
                    verification: None,
                    blockers: report.blockers.clone(),
                    questions: report.questions.clone(),
                    risk_points: report.risk_points.clone(),
                    abort_inflight: false,
                    approval_card: false,
                    actual_model: report.web_model.clone(),
                    error_code: telemetry_error_code,
                    duration_ms: telemetry_duration_ms,
                    approval_tool: None,
                },
            )
            .map_err(internal)?;
            bus.public_snapshot(bus.get_task(&lease.task_id).map_err(internal)?)
                .task
        };
        report.reconcile_task(&task);
        let success = report.status == TaskStatus::Completed && report.exit_code == EXIT_COMPLETED;
        report.isolation = worktree::collect(lease, runtime, success, current.redactor())
            .await
            .map_err(internal)?;
        if let Some(isolation) = &report.isolation {
            report.metrics.worktree_prepare_ms = isolation.worktree_prepare_ms;
        }
        if let Some(isolation) = &report.isolation
            && (isolation.retained_worktree.is_some() || isolation.preservation_error.is_some())
        {
            report.partial_output = true;
            if report.exit_code == EXIT_COMPLETED {
                report.exit_code = EXIT_LOCAL_ERROR;
                report.exit_reason = "delivery_incomplete".into();
            }
            report.action_required=Some("Delivery incomplete. Inspect preservation_error and the retained worktree before recovery.".into());
        }
        if report.report_copy_pending_since.is_some() {
            report.report_copy_pending_since = Some(unix_now());
        }
        if report.task_id == lease.task_id
            && let Ok(snapshot) = bus.get_task(&lease.task_id)
        {
            // The watchdog may have seen terminal state before the terminal call's
            // response was serialized. Treat persisted metrics as the best observed
            // counters for this task, not a completeness guarantee if calls are still
            // in flight or a gateway restart reset its in-memory heartbeat.
            let heartbeat = snapshot.mcp_heartbeat;
            report.mcp_tool_calls = report.mcp_tool_calls.max(heartbeat.total_calls_for_task);
            report.metrics.mcp_tool_calls = report.mcp_tool_calls;
            report.metrics.mcp_tool_time_ms = report
                .metrics
                .mcp_tool_time_ms
                .max(heartbeat.total_tool_duration_ms);
            report.metrics.mcp_request_bytes = report
                .metrics
                .mcp_request_bytes
                .max(heartbeat.mcp_request_bytes);
            report.metrics.mcp_response_bytes = report
                .metrics
                .mcp_response_bytes
                .max(heartbeat.mcp_response_bytes);
        }
        let full_path = runtime.full_report_path(&lease.task_id).map_err(internal)?;
        gemlatch::delegate::update_managed_full_report(&full_path, &report).map_err(internal)?;
        report.report_path = Some(strip_verbatim_prefix(&full_path).display().to_string());
        report = runtime.set_completed_report(&report).map_err(internal)?;
        if report
            .isolation
            .as_ref()
            .is_some_and(|i| i.retained_worktree.is_some())
        {
            let reason = "artifact preservation incomplete; worktree retained; inspect report and retry recovery";
            if Self::is_legacy_lease(runtime, &lease.task_id).unwrap_or(false) {
                runtime
                    .record_recovery(Some(&lease.task_id), "blocked", reason)
                    .map_err(internal)?;
            } else {
                runtime
                    .record_recovery_for(&lease.task_id, "blocked", reason)
                    .map_err(internal)?;
            }
            if let Some(removed) = self
                .task_tools
                .write()
                .expect("task_tools lock")
                .remove(&lease.task_id)
            {
                removed.retire();
            }
            self.restore_current_if_leased(lease)?;
        } else {
            self.release(lease, runtime).await?;
        }
        Ok(report)
    }

    async fn release(&self, lease: &Lease, runtime: &RuntimeState) -> HttpResult<()> {
        if let Some(removed) = self
            .task_tools
            .write()
            .expect("task_tools lock")
            .remove(&lease.task_id)
        {
            removed.retire();
        }
        self.restore_current_if_leased(lease)?;
        if runtime
            .completed_report(&lease.task_id)
            .map_err(internal)?
            .is_some_and(|report| {
                report
                    .isolation
                    .as_ref()
                    .is_some_and(|i| i.retained_worktree.is_some())
            })
        {
            return Err(workspace_conflict(
                "recovery artifact is incomplete; worktree retained",
            ));
        }
        worktree::remove(lease, runtime).await.map_err(internal)?;
        runtime.clear_lease_for(&lease.task_id).map_err(internal)?;
        self.sync_workspace_locks().map_err(internal)?;
        Ok(())
    }
}

#[derive(Deserialize)]
struct WorkerRequest {
    pid: u32,
}

#[derive(Deserialize)]
struct CopyResult {
    error: Option<String>,
}

#[derive(Deserialize)]
struct CooldownRequest {
    model: String,
    retry_after_sec: u64,
}

#[derive(Debug, Default, Deserialize)]
struct BatchItemPatchRequest {
    index: usize,
    #[serde(default)]
    check_review_dispatch: bool,
    #[serde(default)]
    task_id: Option<String>,
    #[serde(default)]
    target_id: Option<String>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    send_phase: Option<String>,
    #[serde(default)]
    worker_pid: Option<u32>,
    #[serde(default)]
    process_identity: Option<String>,
}

fn send_phase_rank(phase: &str) -> u8 {
    match phase {
        "" | "not_sent" => 0,
        "sending" => 1,
        "sent" => 2,
        "send_state_unknown" => 3,
        _ => 1,
    }
}

#[derive(Deserialize)]
struct BatchQuery {
    #[serde(default)]
    summary: bool,
    #[serde(default)]
    progress: bool,
}

#[derive(Deserialize)]
struct BatchSubmitRequest {
    manifest: Value,
    #[serde(default)]
    max_parallel: Option<usize>,
    #[serde(default)]
    base_ref: Option<String>,
    #[serde(default)]
    stop_on_error: Option<bool>,
    #[serde(default)]
    cdp_port: Option<u16>,
    #[serde(default)]
    idempotency_key: Option<String>,
    #[serde(default)]
    origin: BatchOrigin,
    #[serde(default)]
    workspace_root: Option<PathBuf>,
    #[serde(default)]
    caller_task_id: Option<String>,
    #[serde(default)]
    depth: Option<u32>,
}

#[derive(Deserialize)]
struct BatchAdviceRequest {
    manifest: Value,
    #[serde(default)]
    max_parallel: Option<usize>,
    #[serde(default)]
    base_ref: Option<String>,
    #[serde(default)]
    workspace_root: Option<PathBuf>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct BatchCancelRequest {
    #[serde(default)]
    abort_inflight: bool,
    #[serde(default)]
    cancelled_by: Option<BatchOrigin>,
}

#[derive(Deserialize)]
struct BatchWaitQuery {
    #[serde(default)]
    after_token: Option<String>,
    #[serde(default)]
    timeout_ms: Option<u64>,
    #[serde(default)]
    wake_on: Option<String>,
}

fn batch_readiness_for_response(mut checkpoint: BatchCheckpoint) -> BatchCheckpoint {
    if let Some(readiness) = checkpoint.merge_readiness.as_mut() {
        gemlatch::delegate::merge::invalidate_stale_targets(
            readiness,
            checkpoint.workspace_root.as_deref(),
            &checkpoint.items,
        );
    }
    checkpoint
}

fn batch_terminal_status(status: &str) -> bool {
    matches!(
        status,
        "completed" | "partial" | "failed" | "aborted" | "cancelled"
    )
}

fn batch_item_wakes_terminal(status: &str) -> bool {
    matches!(
        status,
        "completed"
            | "failed"
            | "needs_human"
            | "needs_input"
            | "timed_out"
            | "cancelled"
            | "skipped"
            | "rate_limited"
            | "completed_unreported"
            | "paused"
    )
}

fn spawn_batch_scheduler(
    batch_id: &str,
    gateway_port: u16,
    cdp_port: u16,
    log_path: &std::path::Path,
) -> std::io::Result<std::process::Child> {
    use std::process::{Command, Stdio};

    let log_file = std::fs::File::create(log_path)?;
    let mut command = Command::new(std::env::current_exe()?);
    command
        .args([
            "delegate-batch",
            "--resume",
            batch_id,
            "--port",
            &gateway_port.to_string(),
            "--cdp-port",
            &cdp_port.to_string(),
            "--max-stdout-bytes",
            "65536",
            "--format",
            "json",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(log_file));
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

        command.creation_flags(CREATE_NO_WINDOW);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        unsafe {
            command.pre_exec(|| {
                if libc::setsid() == -1 {
                    Err(std::io::Error::last_os_error())
                } else {
                    Ok(())
                }
            });
        }
    }
    command.env_remove("GEMLATCH_CONTEXT_FILES_BYTES");
    command.env_remove("GEMLATCH_CARGO_TARGET_POOL_SIZE");
    command.env_remove("GEMLATCH_VERIFICATION_CACHE");
    command.env_remove("GEMLATCH_VERIFICATION_CACHE_DIR");
    command.spawn()
}

pub(super) async fn monitor_batch_scheduler(
    mut child: std::process::Child,
    runtime: Arc<RuntimeState>,
    batch_id: String,
    log_path: std::path::PathBuf,
) {
    let wait_result = tokio::task::spawn_blocking(move || child.wait()).await;
    let reason = match wait_result {
        Ok(Ok(status)) if status.success() => {
            "scheduler exited before completing the batch".to_owned()
        }
        Ok(Ok(status)) => format!("scheduler exited with {status}"),
        Ok(Err(error)) => format!("failed to wait for scheduler: {error}"),
        Err(error) => format!("scheduler wait task failed: {error}"),
    };
    let _update = runtime.batch_update.lock().await;
    let Ok(Some(mut checkpoint)) = runtime.batch_progress(&batch_id) else {
        return;
    };
    if !matches!(checkpoint.status.as_str(), "queued" | "running") {
        return;
    }
    checkpoint.status = "failed".into();
    checkpoint.paused_reason = Some(format!(
        "{reason}; scheduler stderr: {}",
        log_path.display()
    ));
    checkpoint.updated_at = gemlatch::clock::Utc::now().to_rfc3339();
    checkpoint.revision = checkpoint.revision.saturating_add(1);
    let _ = runtime.set_batch_checkpoint(&checkpoint);
}

async fn launch_batch_scheduler(
    state: &LocalAppState,
    runtime: Arc<RuntimeState>,
    batch_id: &str,
    cdp_port: u16,
) -> HttpResult<()> {
    if !state
        .batch_scheduler_launches
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .insert(batch_id.to_owned())
    {
        return Ok(());
    }
    let log_path = runtime
        .batch_scheduler_log_path(batch_id)
        .map_err(internal)?;
    let child = match spawn_batch_scheduler(batch_id, state.port, cdp_port, &log_path) {
        Ok(child) => child,
        Err(spawn_error) => {
            state
                .batch_scheduler_launches
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .remove(batch_id);
            if let Ok(Some(mut failed)) = runtime.batch_progress(batch_id) {
                failed.status = "failed".into();
                failed.paused_reason = Some("scheduler_spawn_failed".into());
                failed.updated_at = gemlatch::clock::Utc::now().to_rfc3339();
                failed.revision = failed.revision.saturating_add(1);
                let _ = runtime.set_batch_checkpoint(&failed);
            }
            return Err(error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "batch_scheduler_spawn_failed",
                spawn_error,
            ));
        }
    };
    let monitor_runtime = runtime.clone();
    let monitor_batch_id = batch_id.to_owned();
    let scheduler_launches = state.batch_scheduler_launches.clone();
    let monitor_key = monitor_batch_id.clone();
    tokio::spawn(async move {
        monitor_batch_scheduler(child, monitor_runtime, monitor_batch_id, log_path).await;
        scheduler_launches
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&monitor_key);
    });
    Ok(())
}

fn valid_batch_token(token: &str) -> bool {
    token.len() == 64 && token.bytes().all(|byte| byte.is_ascii_hexdigit())
}

pub(super) fn routes() -> Router<LocalAppState> {
    Router::new()
        .merge(routes_leases::routes())
        .merge(routes_batches_submit::routes())
        .merge(routes_batches_state::routes())
}

#[cfg(test)]
mod recovery_tests {
    use super::*;
    use gemlatch::clock::{TimeDelta, Utc};
    use gemlatch::tools::AgentTools;
    fn fixture() -> (tempfile::TempDir, WorkspaceManager, Lease) {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("root");
        std::fs::create_dir(&root).unwrap();
        let allowlist = temp.path().join("allowlist.toml");
        std::fs::write(&allowlist, include_str!("../../allowlist.toml")).unwrap();
        let tools = AgentTools::new_with_options(&root, &allowlist, false, vec![allowlist.clone()])
            .unwrap()
            .with_delegate(true)
            .unwrap();
        let runtime = Arc::new(RuntimeState::open(temp.path(), 3011).unwrap());
        let manager = WorkspaceManager {
            workspace_lock: std::sync::Mutex::new(std::collections::HashMap::new()),
            current: Arc::new(std::sync::RwLock::new(Arc::new(tools))),
            task_tools: Arc::new(std::sync::RwLock::new(std::collections::HashMap::new())),
            switch_lock: tokio::sync::Mutex::new(()),
            allowlist_path: allowlist,
            key_file_path: temp.path().join("key"),
            lead_key_file_path: temp.path().join("lead.key"),
            allow_shell_exec: false,
            enable_delegate: true,
            enable_web_lead: false,
            max_global_workers: 4,
            allow_read_image: false,
            unrestricted_fs: false,
            protected_paths: vec![],
            cli_read_roots: vec![],
            allow_broad_read_root: false,
            no_redact: false,
            redaction_keys: vec![],
            runtime: Some(runtime),
        };
        let lease = Lease {
            task_id: "t_abc".into(),
            original_root: root.clone(),
            active_root: root,
            worker_pid: Some(std::process::id()),
            expires_at: Utc::now() + TimeDelta::seconds(600),
            isolation: None,
        };
        (temp, manager, lease)
    }

    #[tokio::test]
    async fn oversized_worker_report_is_readable_and_preserves_the_saved_terminal_state() {
        let (_temp, manager, _) = fixture();
        let req = serde_json::from_value(json!({"prompt":"start", "managed":{}})).unwrap();
        manager.submit_task(req).await.unwrap();
        let lease = manager.managed_lease().unwrap().unwrap();
        let id = &lease.task_id;
        manager
            .current_tools()
            .task_bus()
            .unwrap()
            .cancel_task(id)
            .unwrap();
        let stat = "文\n\"\\".repeat(200_000);
        let report = DelegateReport {
            task_id: id.clone(),
            status: TaskStatus::Failed,
            summary: "late worker failure".into(),
            git_diff_stat: stat.clone(),
            ..Default::default()
        };
        let finished = manager.finish(&lease, report).await.unwrap();
        assert!(finished.partial_output);
        assert_eq!(finished.status, TaskStatus::Cancelled);
        assert!(
            finished
                .worker_error
                .as_deref()
                .unwrap()
                .contains("late worker failure")
        );
        let runtime = manager.runtime().unwrap();
        let saved = runtime.completed_report(id).unwrap().unwrap();
        assert_eq!(saved.status, finished.status);
        assert!(serde_json::to_vec(&saved).unwrap().len() <= 1024 * 1024);
        let full: Value =
            serde_json::from_slice(&std::fs::read(runtime.full_report_path(id).unwrap()).unwrap())
                .unwrap();
        assert_eq!(full["status"], "cancelled");
        assert_eq!(full["git_diff_stat"], stat);
        assert!(manager.managed_lease().unwrap().is_none());
    }

    #[tokio::test]
    async fn recovery_without_worker_report_preserves_completion_and_risks() {
        let (_temp, manager, _) = fixture();
        let req = serde_json::from_value(json!({"prompt":"start", "managed":{}})).unwrap();
        manager.submit_task(req).await.unwrap();
        let lease = manager.managed_lease().unwrap().unwrap();
        let req =
            serde_json::from_value(json!({"status":"completed", "risk_points":["follow up"]}))
                .unwrap();
        manager
            .current_tools()
            .task_bus()
            .unwrap()
            .finalize_task(&lease.task_id, req)
            .unwrap();
        manager.recover(&lease).await.unwrap();
        let saved = manager
            .runtime()
            .unwrap()
            .completed_report(&lease.task_id)
            .unwrap()
            .unwrap();
        assert_eq!(saved.status, TaskStatus::Completed);
        assert_eq!(saved.exit_code, EXIT_COMPLETED);
        assert_eq!(saved.risk_points, ["follow up"]);
        assert!(saved.worker_error.is_some());
    }

    #[tokio::test]
    async fn workspace_switch_claim_is_transactional_across_instances() {
        use gemlatch::runtime_state::WorkspaceLock;
        let (temp, manager, lease) = fixture();
        let target = temp.path().join("target");
        std::fs::create_dir(&target).unwrap();
        manager.claim_workspace(&lease.original_root).unwrap();
        let current = manager.current_tools();

        let competing_owner = WorkspaceLock::acquire(&target).unwrap();
        assert_eq!(
            manager.switch_root(&target).await.unwrap_err().0,
            StatusCode::CONFLICT
        );
        assert!(Arc::ptr_eq(&current, &manager.current_tools()));
        drop(competing_owner);

        // Loading the candidate can fail after its lock has been acquired.
        let config = std::fs::read(&manager.allowlist_path).unwrap();
        std::fs::write(&manager.allowlist_path, "invalid = [").unwrap();
        assert_eq!(
            manager.switch_root(&target).await.unwrap_err().0,
            StatusCode::BAD_REQUEST
        );
        assert!(Arc::ptr_eq(&current, &manager.current_tools()));
        assert!(WorkspaceLock::acquire(&lease.original_root).is_err());
        drop(WorkspaceLock::acquire(&target).expect("failed switch leaked target lock"));

        std::fs::write(&manager.allowlist_path, config).unwrap();
        manager.switch_root(&target).await.unwrap();
        assert_eq!(
            manager.current_tools().root(),
            std::fs::canonicalize(&target).unwrap()
        );
        assert!(WorkspaceLock::acquire(&target).is_err());
        drop(WorkspaceLock::acquire(&lease.original_root).expect("old workspace remained locked"));
        drop(manager);
        drop(WorkspaceLock::acquire(&target).expect("shutdown did not release workspace"));
    }

    #[tokio::test]
    async fn restart_reclaims_both_managed_roots_only_after_previous_owner_exits() {
        use gemlatch::runtime_state::WorkspaceLock;
        let (temp, manager, mut lease) = fixture();
        lease.active_root = temp.path().join("active");
        std::fs::create_dir(&lease.active_root).unwrap();
        manager.runtime.as_ref().unwrap().set_lease(&lease).unwrap();
        manager.resume_managed_workspace().await.unwrap();
        assert_eq!(
            manager.current_tools().root(),
            std::fs::canonicalize(&lease.active_root).unwrap()
        );
        assert!(WorkspaceLock::acquire(&lease.original_root).is_err());
        assert!(WorkspaceLock::acquire(&lease.active_root).is_err());

        let (_other_temp, mut restarted, _) = fixture();
        restarted.runtime = Some(Arc::new(RuntimeState::open(temp.path(), 3011).unwrap()));
        assert!(restarted.resume_managed_workspace().await.is_err());
        drop(manager);
        restarted.resume_managed_workspace().await.unwrap();
        assert!(WorkspaceLock::acquire(&lease.original_root).is_err());
        assert!(WorkspaceLock::acquire(&lease.active_root).is_err());
        assert!(restarted.switch_root(&lease.original_root).await.is_err());
        drop(restarted);
        drop(WorkspaceLock::acquire(&lease.original_root).unwrap());
        drop(WorkspaceLock::acquire(&lease.active_root).unwrap());
    }

    #[test]
    fn task_report_waits_for_cleanup_but_exposes_retained_worktree() {
        use gemlatch::runtime_state::IsolationResult;
        let (_temp, manager, mut lease) = fixture();
        let bus = manager.current_tools().task_bus().unwrap();
        let task = bus
            .submit_task(serde_json::from_value(json!({"prompt":"build"})).unwrap())
            .unwrap();
        bus.cancel_task(&task.task_id).unwrap();
        let mut snapshot = bus.get_task(&task.task_id).unwrap();
        snapshot.task.managed = true;
        lease.task_id = task.task_id.clone();
        let runtime = manager.runtime.as_ref().unwrap();
        runtime.set_lease(&lease).unwrap();
        let mut report = DelegateReport {
            task_id: task.task_id,
            status: TaskStatus::Cancelled,
            isolation: Some(IsolationResult {
                artifact_status: Some("verified".into()),
                ..Default::default()
            }),
            ..Default::default()
        };
        runtime.set_completed_report(&report).unwrap();
        assert!(
            manager
                .task_response(snapshot.clone(), String::new())
                .unwrap()["delegate_report"]
                .is_null()
        );

        report.isolation.as_mut().unwrap().artifact_status = Some("worktree_retained".into());
        report.isolation.as_mut().unwrap().retained_worktree = Some(lease.active_root.clone());
        runtime.set_completed_report(&report).unwrap();
        let visible = manager
            .task_response(snapshot.clone(), String::new())
            .unwrap();
        assert_eq!(
            visible["delegate_report"]["artifact_status"],
            "worktree_retained"
        );
        assert_eq!(
            visible["delegate_report"]["retained_worktree"],
            json!(lease.active_root)
        );

        report.isolation.as_mut().unwrap().retained_worktree = None;
        runtime.set_completed_report(&report).unwrap();
        runtime.clear_lease().unwrap();
        assert!(
            manager
                .task_response(snapshot.clone(), String::new())
                .unwrap()["delegate_report"]
                .is_object()
        );
        lease.task_id = "t_def".into();
        runtime.set_lease(&lease).unwrap();
        assert!(
            manager.task_response(snapshot, String::new()).unwrap()["delegate_report"].is_object()
        );
    }

    #[test]
    fn acceptance_is_independent_of_other_tools_and_has_own_deadline() {
        let (_temp, manager, mut lease) = fixture();
        let bus = manager.current_tools().task_bus().unwrap();
        let request: SubmitTaskRequest = serde_json::from_value(json!({"prompt":"build", "acceptance_commands":["check"], "acceptance_timeout_sec":600})).unwrap();
        let task = bus.submit_task(request).unwrap();
        lease.task_id = task.task_id.clone();
        bus.claim_pending_task(Some(&task.task_id)).unwrap();
        bus.on_tool_start("report_task_done");
        let acceptance = bus.begin_acceptance(&task.task_id, 1).unwrap();
        bus.on_tool_start("batch_read");
        bus.on_tool_finish("batch_read", true, 1);
        lease.expires_at = Utc::now();
        let now = unix_now();
        manager
            .runtime
            .as_ref()
            .unwrap()
            .set_worker_health(&WorkerHealth {
                task_id: lease.task_id.clone(),
                process_identity: process_identity(std::process::id()),
                heartbeat_unix: now,
                progress_unix: now,
                ..Default::default()
            })
            .unwrap();
        assert!(!manager.recovery_needed(&lease).unwrap());
        drop(acceptance);
        bus.on_tool_finish("report_task_done", true, 1);
        assert!(manager.recovery_needed(&lease).unwrap());
    }
    #[tokio::test]
    async fn monitor_keeps_lease_when_cancellation_record_is_unreadable() {
        let (temp, manager, mut lease) = fixture();
        lease.worker_pid = None;
        lease.expires_at = Utc::now() - TimeDelta::seconds(1);
        let runtime = manager.runtime.as_ref().unwrap().clone();
        runtime.set_lease(&lease).unwrap();
        std::fs::write(
            temp.path().join(".runtime/3011/worker_health.json"),
            "broken health record",
        )
        .unwrap();
        let manager = Arc::new(manager);
        let guard = ExecutionGuard::new();
        let active_call = guard.register("in-flight").unwrap();
        let shutdown = CancellationToken::new();
        manager.monitor_managed_tasks(guard, shutdown.clone());
        let diagnostic = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if let Some(record) = runtime.recovery_diagnostic().unwrap() {
                    break record;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        shutdown.cancel();
        assert_eq!(diagnostic.status, "blocked");
        assert!(
            diagnostic
                .reason
                .contains("cannot persist worker cancellation")
        );
        assert!(!active_call.is_cancelled());
        assert!(runtime.lease().unwrap().is_some());
        assert!(lease.active_root.is_dir());
    }
    #[test]
    fn completed_tools_refresh_progress_without_task_sequence_changes() {
        let (_temp, manager, mut lease) = fixture();
        let bus = manager.current_tools().task_bus().unwrap();
        let task = bus
            .submit_task(serde_json::from_value(json!({"prompt":"build"})).unwrap())
            .unwrap();
        lease.task_id = task.task_id.clone();
        let now = unix_now();
        manager
            .runtime
            .as_ref()
            .unwrap()
            .set_worker_health(&WorkerHealth {
                task_id: task.task_id.clone(),
                process_identity: process_identity(std::process::id()),
                heartbeat_unix: now,
                progress_unix: now - 901,
                progress_seq: bus.get_task(&task.task_id).unwrap().seq,
                ..Default::default()
            })
            .unwrap();
        bus.on_tool_start("safe_patch");
        bus.on_tool_finish("safe_patch", true, 1);
        assert!(!manager.recovery_needed(&lease).unwrap());
    }
    #[test]
    fn live_pid_does_not_keep_expired_legacy_lease_forever() {
        let (_temp, manager, mut lease) = fixture();
        lease.expires_at = Utc::now() - TimeDelta::seconds(1);
        assert!(manager.recovery_needed(&lease).unwrap());
    }
    #[test]
    fn stale_heartbeat_pid_reuse_and_restart_are_detected() {
        let (_temp, manager, lease) = fixture();
        let runtime = manager.runtime.as_ref().unwrap();
        let now = unix_now();
        let mut health = WorkerHealth {
            task_id: lease.task_id.clone(),
            process_identity: process_identity(std::process::id()),
            heartbeat_unix: now,
            progress_unix: now,
            phase: "executing".into(),
            ..Default::default()
        };
        runtime.set_worker_health(&health).unwrap();
        assert!(!manager.recovery_needed(&lease).unwrap());
        health.heartbeat_unix = now - 31;
        runtime.set_worker_health(&health).unwrap();
        assert!(manager.recovery_needed(&lease).unwrap());
        health.heartbeat_unix = now;
        health.process_identity = Some("previous-process-start".into());
        runtime.set_worker_health(&health).unwrap();
        assert!(manager.recovery_needed(&lease).unwrap());
        let reopened = RuntimeState::open(_temp.path(), 3011).unwrap();
        assert_eq!(
            reopened.worker_health().unwrap().unwrap().process_identity,
            health.process_identity
        );
    }

    fn git_fixture() -> (tempfile::TempDir, WorkspaceManager, std::path::PathBuf) {
        let (temp, manager, lease) = fixture();
        let root = lease.original_root;
        std::fs::write(root.join("README.md"), "hello\n").unwrap();
        let run_git = |args: &[&str]| {
            let status = gemlatch::process::background_git()
                .args(args)
                .current_dir(&root)
                .status()
                .unwrap();
            assert!(status.success(), "git {args:?} failed");
        };
        run_git(&["init", "-q"]);
        run_git(&["config", "user.email", "test@example.com"]);
        run_git(&["config", "user.name", "Test"]);
        run_git(&["add", "README.md"]);
        run_git(&["commit", "-q", "-m", "init"]);
        manager.claim_workspace(&root).unwrap();
        (temp, manager, root)
    }

    #[tokio::test]
    async fn concurrent_review_uses_completed_writer_worktree() {
        let (_temp, manager, _) = git_fixture();
        let writer = manager
            .submit_task(
                serde_json::from_value(json!({
                    "prompt":"write", "allow_concurrent":true, "managed":{"isolate":true}
                }))
                .unwrap(),
            )
            .await
            .unwrap();
        let owner = writer["task_id"].as_str().unwrap();
        let second = manager
            .submit_task(
                serde_json::from_value(json!({
                    "prompt":"other write", "allow_concurrent":true, "managed":{"isolate":true}
                }))
                .unwrap(),
            )
            .await
            .unwrap();
        let other_owner = second["task_id"].as_str().unwrap();
        let review = json!({"prompt":"review", "template":"review", "allow_concurrent":true, "lease_owner":owner});
        assert!(
            manager
                .submit_task(serde_json::from_value(review.clone()).unwrap())
                .await
                .is_err()
        );
        let bus = manager.current_tools().task_bus().unwrap();
        bus.finalize_task(
            owner,
            serde_json::from_value(json!({"status":"completed"})).unwrap(),
        )
        .unwrap();
        let result = manager
            .submit_task(serde_json::from_value(review).unwrap())
            .await
            .unwrap();
        let reviewer = result["task_id"].as_str().unwrap();
        assert_ne!(reviewer, owner);
        {
            let registry = manager.task_tools.read().unwrap();
            assert_eq!(registry[reviewer].root(), registry[owner].root());
            assert_ne!(registry[reviewer].root(), registry[other_owner].root());
            assert_ne!(registry[reviewer].root(), manager.current_tools().root());
        }
        assert!(result["report_path"].is_string());
        bus.cancel_with_transition(reviewer).unwrap();
        let lease = manager
            .runtime()
            .unwrap()
            .lease_for(owner)
            .unwrap()
            .unwrap();
        manager.recover(&lease).await.unwrap();
        bus.cancel_with_transition(other_owner).unwrap();
        let other_lease = manager
            .runtime()
            .unwrap()
            .lease_for(other_owner)
            .unwrap()
            .unwrap();
        manager.recover(&other_lease).await.unwrap();
    }

    #[tokio::test]
    async fn concurrent_writers_must_request_isolation() {
        let (_temp, manager, _) = git_fixture();
        for managed in [Value::Null, json!({"isolate": false})] {
            let request = serde_json::from_value(
                json!({"prompt":"write", "allow_concurrent":true, "managed":managed}),
            )
            .unwrap();
            let (status, _) = manager.submit_task(request).await.unwrap_err();
            assert_eq!(status, StatusCode::BAD_REQUEST);
        }
        assert!(manager.all_managed_leases().unwrap().is_empty());
    }

    #[tokio::test]
    async fn concurrent_isolated_tasks_keep_independent_leases_locks_and_recovery() {
        use gemlatch::runtime_state::WorkspaceLock;
        let (_temp, manager, root) = git_fixture();
        let canonical_root = std::fs::canonicalize(&root).unwrap();
        let req_a: SubmitTaskRequest = serde_json::from_value(json!({
            "prompt": "concurrent A",
            "allow_concurrent": true,
            "managed": { "isolate": true }
        }))
        .unwrap();
        let req_b: SubmitTaskRequest = serde_json::from_value(json!({
            "prompt": "concurrent B",
            "allow_concurrent": true,
            "managed": { "isolate": true }
        }))
        .unwrap();

        let resp_a = manager.submit_task(req_a).await.unwrap();
        let resp_b = manager.submit_task(req_b).await.unwrap();
        let id_a = resp_a["task_id"].as_str().unwrap().to_owned();
        let id_b = resp_b["task_id"].as_str().unwrap().to_owned();
        assert_ne!(id_a, id_b);
        assert_eq!(manager.current_tools().root(), canonical_root);
        assert_eq!(manager.all_managed_leases().unwrap().len(), 2);
        assert_eq!(manager.task_tools.read().unwrap().len(), 2);

        let runtime = manager.runtime().unwrap().clone();
        let mut lease_a = runtime.lease_for(&id_a).unwrap().unwrap();
        let mut lease_b = runtime.lease_for(&id_b).unwrap().unwrap();
        assert_ne!(lease_a.active_root, lease_b.active_root);
        assert!(WorkspaceLock::acquire(&lease_a.active_root).is_err());
        assert!(WorkspaceLock::acquire(&lease_b.active_root).is_err());

        // Expire task A (no worker), keep task B healthy and alive.
        lease_a.worker_pid = None;
        lease_a.expires_at = Utc::now() - TimeDelta::seconds(5);
        runtime.set_lease_for(&lease_a).unwrap();

        lease_b.worker_pid = Some(std::process::id());
        lease_b.expires_at = Utc::now() + TimeDelta::seconds(600);
        runtime.set_lease_for(&lease_b).unwrap();
        let now = unix_now();
        runtime
            .set_worker_health_for(&WorkerHealth {
                task_id: id_b.clone(),
                process_identity: process_identity(std::process::id()),
                heartbeat_unix: now,
                progress_unix: now,
                phase: "executing".into(),
                phase_started_unix: now,
                ..Default::default()
            })
            .unwrap();

        let manager = Arc::new(manager);
        let guard = ExecutionGuard::new();
        let shutdown = CancellationToken::new();
        manager.monitor_managed_tasks(guard, shutdown.clone());

        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if runtime.lease_for(&id_a).unwrap().is_none() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap();
        shutdown.cancel();

        let bus = manager.current_tools().task_bus().unwrap();
        assert_eq!(
            bus.get_task(&id_a).unwrap().task.status,
            TaskStatus::TimedOut
        );
        assert!(!bus.get_task(&id_b).unwrap().task.status.is_terminal());
        assert!(runtime.lease_for(&id_b).unwrap().is_some());
        assert!(!manager.task_tools.read().unwrap().contains_key(&id_a));
        assert!(manager.task_tools.read().unwrap().contains_key(&id_b));
        assert!(WorkspaceLock::acquire(&root).is_err());
        assert!(WorkspaceLock::acquire(&lease_b.active_root).is_err());

        // Cleanup task B so temp dir deletes cleanly on Windows.
        manager.release(&lease_b, &runtime).await.unwrap();
    }

    #[tokio::test]
    async fn legacy_lease_rejects_concurrent_submission_with_conflict() {
        let (_temp, manager, lease) = fixture();
        manager.runtime.as_ref().unwrap().set_lease(&lease).unwrap();
        let req: SubmitTaskRequest = serde_json::from_value(json!({
            "prompt": "swarm task",
            "allow_concurrent": true
        }))
        .unwrap();
        let err = manager.submit_task(req).await.unwrap_err();
        assert_eq!(err.0, StatusCode::CONFLICT);
        assert!(
            err.1.0["message"]
                .as_str()
                .unwrap()
                .contains("legacy single-task lease is active")
        );
    }

    #[tokio::test]
    async fn local_batches_checkpoint_and_cancel_roundtrip() {
        use gemlatch::local_http::{get_json, post_json};
        use gemlatch::tools::{McpServer, ToolOptions};

        let (temp, manager, _) = fixture();
        let key_file = temp.path().join("secret.key");
        let key = crate::auth::load_key(&key_file, false).unwrap();
        let server = McpServer::from_shared_with_registry(
            manager.current.clone(),
            manager.task_tools.clone(),
            ExecutionGuard::new(),
            ToolOptions {
                allow_shell_exec: false,
                enable_delegate: true,
                allow_read_image: false,
            },
        );
        let manager = Arc::new(manager);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let port = addr.port();
        let shutdown = CancellationToken::new();
        let router = crate::server::app(server, manager.clone(), key, None, port, shutdown.clone());
        let handle = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await;
        });

        let batch_id = "batch_stage2_01";
        let cp = BatchCheckpoint {
            schema_version: 1,
            batch_id: batch_id.into(),
            status: "running".into(),
            max_parallel: 2,
            ..Default::default()
        };
        let timeout = Duration::from_secs(5);
        let saved: Value = post_json(
            port,
            &format!("/local/batches/{batch_id}"),
            &serde_json::to_value(&cp).unwrap(),
            timeout,
        )
        .await
        .unwrap();
        assert_eq!(saved["batch_id"], batch_id);
        assert!(saved["checkpoint_path"].as_str().is_some());

        for idx in 0..2 {
            let req: SubmitTaskRequest = serde_json::from_value(json!({
                "prompt": format!("batch item {idx}"),
                "template": "recon",
                "allow_concurrent": true,
                "batch_id": batch_id,
                "batch_index": idx
            }))
            .unwrap();
            manager.submit_task(req).await.unwrap();
        }

        let fetched: BatchCheckpoint =
            get_json(port, &format!("/local/batches/{batch_id}"), timeout)
                .await
                .unwrap();
        assert_eq!(fetched.batch_id, batch_id);
        assert_eq!(fetched.status, "running");

        let listed: Vec<BatchCheckpoint> = get_json(port, "/local/batches", timeout).await.unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].batch_id, batch_id);

        let cancelled: Value = post_json(
            port,
            &format!("/local/batches/{batch_id}/cancel"),
            &json!({"abort_inflight": true}),
            timeout,
        )
        .await
        .unwrap();
        assert_eq!(cancelled["batch_id"], batch_id);
        assert_eq!(cancelled["cancelled_task_ids"].as_array().unwrap().len(), 2);

        let after: BatchCheckpoint = get_json(port, &format!("/local/batches/{batch_id}"), timeout)
            .await
            .unwrap();
        assert_eq!(after.status, "cancelled");
        assert!(manager.task_tools.read().unwrap().is_empty());

        shutdown.cancel();
        handle.abort();
    }

    #[tokio::test]
    async fn batch_wait_wake_on_filters_intermediate_changes_and_returns_terminal_attention() {
        use gemlatch::local_http::{get_json, post_json};
        use gemlatch::tools::{McpServer, ToolOptions};

        let (temp, manager, _) = fixture();
        let key_file = temp.path().join("secret.key");
        let key = crate::auth::load_key(&key_file, false).unwrap();
        let server = McpServer::from_shared_with_registry(
            manager.current.clone(),
            manager.task_tools.clone(),
            ExecutionGuard::new(),
            ToolOptions {
                allow_shell_exec: false,
                enable_delegate: true,
                allow_read_image: false,
            },
        );
        let manager = Arc::new(manager);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let shutdown = CancellationToken::new();
        let router = crate::server::app(server, manager.clone(), key, None, port, shutdown.clone());
        let handle = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await;
        });

        let batch_id = "batch_wait_wake";
        let timeout = Duration::from_secs(5);
        let mut checkpoint = BatchCheckpoint {
            schema_version: 1,
            batch_id: batch_id.into(),
            status: "running".into(),
            max_parallel: 2,
            ..Default::default()
        };
        checkpoint
            .items
            .push(gemlatch::runtime_state::BatchCheckpointItem {
                id: "one".into(),
                index: 0,
                status: "queued".into(),
                ..Default::default()
            });
        checkpoint
            .items
            .push(gemlatch::runtime_state::BatchCheckpointItem {
                id: "two".into(),
                index: 1,
                status: "queued".into(),
                ..Default::default()
            });
        post_json::<Value>(
            port,
            &format!("/local/batches/{batch_id}"),
            &serde_json::to_value(&checkpoint).unwrap(),
            timeout,
        )
        .await
        .unwrap();
        let initial = get_json::<Value>(port, &format!("/local/batches/{batch_id}"), timeout)
            .await
            .unwrap();
        let token = gemlatch::runtime_state::RuntimeState::batch_state_token(
            &serde_json::from_value::<BatchCheckpoint>(initial).unwrap(),
        );

        let any_path = format!(
            "/local/batches/{batch_id}/wait?timeout_ms=2000&wake_on=any_change&after_token={token}"
        );
        let any_waiter =
            tokio::spawn(async move { get_json::<Value>(port, &any_path, timeout).await });
        let waiter = tokio::spawn({
            let batch_id = batch_id.to_owned();
            async move {
                get_json::<Value>(
                    port,
                    &format!(
                        "/local/batches/{batch_id}/wait?timeout_ms=2000&wake_on=terminal&after_token={token}"
                    ),
                    Duration::from_secs(4),
                )
                .await
            }
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        checkpoint.status = "running".into();
        checkpoint.items[0].status = "running".into();
        checkpoint.revision += 1;
        checkpoint.updated_at = gemlatch::clock::Utc::now().to_rfc3339();
        post_json::<Value>(
            port,
            &format!("/local/batches/{batch_id}"),
            &serde_json::to_value(&checkpoint).unwrap(),
            timeout,
        )
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert!(
            !waiter.is_finished(),
            "terminal wait must not wake for a non-terminal item transition"
        );
        let any = any_waiter.await.unwrap().unwrap();
        assert_eq!(any["timed_out"], false, "{any}");
        assert_eq!(any["changed_items"], json!([0]), "{any}");

        checkpoint.items[1].status = "completed".into();
        checkpoint.items[1].exit_code = Some(0);
        checkpoint.revision += 1;
        checkpoint.updated_at = gemlatch::clock::Utc::now().to_rfc3339();
        post_json::<Value>(
            port,
            &format!("/local/batches/{batch_id}"),
            &serde_json::to_value(&checkpoint).unwrap(),
            timeout,
        )
        .await
        .unwrap();
        let terminal = waiter.await.unwrap().unwrap();
        assert_eq!(terminal["timed_out"], false, "{terminal}");
        assert_eq!(terminal["wake_on"], "terminal");
        assert_eq!(terminal["changed_items"], json!([0, 1]), "{terminal}");
        assert_eq!(terminal["resync_required"], false, "{terminal}");
        let terminal_token = terminal["token"].as_str().unwrap().to_owned();
        let second_waiter = tokio::spawn({
            let batch_id = batch_id.to_owned();
            async move {
                get_json::<Value>(
                    port,
                    &format!(
                        "/local/batches/{batch_id}/wait?timeout_ms=300&wake_on=terminal&after_token={terminal_token}"
                    ),
                    Duration::from_secs(2),
                )
                .await
            }
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            !second_waiter.is_finished(),
            "a previously completed item must not wake unchanged terminal waits"
        );
        let second = second_waiter.await.unwrap().unwrap();
        assert_eq!(second["timed_out"], true, "{second}");
        assert_eq!(second["changed_items"], json!([]), "{second}");

        let missing = "0".repeat(64);
        let expired = get_json::<Value>(
            port,
            &format!("/local/batches/{batch_id}/wait?timeout_ms=100&wake_on=terminal&after_token={missing}"),
            timeout,
        )
        .await
        .unwrap();
        assert_eq!(expired["resync_required"], true, "{expired}");
        assert_eq!(expired["changed_items"], json!([0, 1]), "{expired}");
        assert_eq!(expired["timed_out"], false, "{expired}");

        // Read paths invalidate unversioned merge advice without rewriting the
        // checkpoint or producing a new state token.
        checkpoint.status = "completed".into();
        checkpoint.revision += 1;
        checkpoint.merge_readiness = Some(
            serde_json::from_value(json!({
                "schema_version": 1,
                "available": true,
                "tasks": [{
                    "id": "two", "ready": true, "can_fast_forward": true,
                    "files": [], "overlapping_files": [], "conflict_files": [],
                    "reason": "legacy_preflight"
                }],
                "pairs": [], "direct_merge_candidates": ["two"], "suggested_order": ["two"],
                "different_bases": [], "merge_preflight_ms": 25
            }))
            .unwrap(),
        );
        post_json::<Value>(
            port,
            &format!("/local/batches/{batch_id}"),
            &serde_json::to_value(&checkpoint).unwrap(),
            timeout,
        )
        .await
        .unwrap();
        let detail = get_json::<Value>(port, &format!("/local/batches/{batch_id}"), timeout)
            .await
            .unwrap();
        let waited = get_json::<Value>(
            port,
            &format!("/local/batches/{batch_id}/wait?timeout_ms=0"),
            timeout,
        )
        .await
        .unwrap();
        let persisted = manager
            .runtime()
            .unwrap()
            .batch_progress(batch_id)
            .unwrap()
            .unwrap();
        assert!(persisted.merge_readiness.as_ref().unwrap().tasks[0].can_fast_forward);
        assert_eq!(waited["token"], RuntimeState::batch_state_token(&persisted));
        for readiness in [
            &detail["merge_readiness"],
            &waited["checkpoint"]["merge_readiness"],
        ] {
            assert_eq!(
                readiness["tasks"][0]["can_fast_forward"], false,
                "{readiness}"
            );
            assert_eq!(
                readiness["tasks"][0]["reason"],
                "stale_target_rerun_preflight"
            );
            assert_eq!(readiness["direct_merge_candidates"], json!([]));
        }

        shutdown.cancel();
        handle.abort();
    }

    #[tokio::test]
    async fn batch_checkpoint_redacts_manifest_json_and_item_patch_updates_atomically() {
        use gemlatch::local_http::{LocalHttpError, get_json, post_json};
        use gemlatch::runtime_state::BatchCheckpointItem;
        use gemlatch::tools::{McpServer, ToolOptions};

        let (temp, manager, _lease) = fixture();
        let key_file = temp.path().join("secret.key");
        let key = crate::auth::load_key(&key_file, false).unwrap();
        let server = McpServer::from_shared_with_registry(
            manager.current.clone(),
            manager.task_tools.clone(),
            ExecutionGuard::new(),
            ToolOptions {
                allow_shell_exec: false,
                enable_delegate: true,
                allow_read_image: false,
            },
        );
        let manager = Arc::new(manager);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let shutdown = CancellationToken::new();
        let router = crate::server::app(server, manager.clone(), key, None, port, shutdown.clone());
        let handle = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await;
        });

        let timeout = Duration::from_secs(5);
        let batch_id = "batch_redact_patch_01";

        // Patching before checkpoint exists returns 404 gracefully.
        let missing = post_json::<Value>(
            port,
            &format!("/local/batches/{batch_id}/item"),
            &json!({"index": 0, "status": "preparing"}),
            timeout,
        )
        .await;
        assert!(matches!(
            missing,
            Err(LocalHttpError::HttpStatus { status: 404, .. })
        ));

        let fake_secret = format!("{}{}", "ghp_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8");
        let cp = BatchCheckpoint {
            schema_version: 1,
            batch_id: batch_id.into(),
            status: "running".into(),
            max_parallel: 2,
            manifest_json: Some(json!({
                "tasks": [
                    { "id": "t0", "prompt": format!("Use token {fake_secret} to test") },
                    { "id": "t1", "prompt": "Untouched sibling" }
                ]
            })),
            items: vec![
                BatchCheckpointItem {
                    id: "t0".into(),
                    index: 0,
                    status: "preparing".into(),
                    send_phase: "not_sent".into(),
                    ..Default::default()
                },
                BatchCheckpointItem {
                    id: "t1".into(),
                    index: 1,
                    status: "queued".into(),
                    send_phase: "not_sent".into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };

        let saved: Value = post_json(
            port,
            &format!("/local/batches/{batch_id}"),
            &serde_json::to_value(&cp).unwrap(),
            timeout,
        )
        .await
        .unwrap();
        let cp_path = saved["checkpoint_path"].as_str().unwrap();
        let raw_on_disk = std::fs::read_to_string(cp_path).unwrap();
        assert!(
            !raw_on_disk.contains(&fake_secret),
            "secret in manifest_json must be redacted on disk"
        );
        assert!(
            raw_on_disk.contains("[REDACTED"),
            "expected redaction marker on disk, got: {raw_on_disk}"
        );

        let patched: Value = post_json(
            port,
            &format!("/local/batches/{batch_id}/item"),
            &json!({
                "index": 0,
                "task_id": "task_20261215_000001_abcdef",
                "target_id": "TAB_7",
                "status": "running",
                "send_phase": "sending",
                "worker_pid": 4242,
                "process_identity": "pid-ident-4242"
            }),
            timeout,
        )
        .await
        .unwrap();
        assert_eq!(patched["updated"], true);

        let fetched: BatchCheckpoint =
            get_json(port, &format!("/local/batches/{batch_id}"), timeout)
                .await
                .unwrap();
        assert_eq!(
            fetched.items[0].task_id.as_deref(),
            Some("task_20261215_000001_abcdef")
        );
        assert_eq!(fetched.manifest_hash, fetched.saved_manifest_hash());
        assert_eq!(fetched.items[0].target_id.as_deref(), Some("TAB_7"));
        assert_eq!(fetched.items[0].status, "running");
        assert_eq!(fetched.items[0].send_phase, "sending");
        assert_eq!(fetched.items[0].worker_pid, Some(4242));
        assert_eq!(
            fetched.items[0].process_identity.as_deref(),
            Some("pid-ident-4242")
        );
        assert!(!fetched.items[0].updated_at.is_empty());
        // Sibling item must remain completely untouched.
        assert_eq!(fetched.items[1].status, "queued");
        assert_eq!(fetched.items[1].send_phase, "not_sent");
        assert!(fetched.items[1].task_id.is_none());

        shutdown.cancel();
        handle.abort();
    }

    #[tokio::test]
    async fn batch_submit_anti_recursion_depth_and_active_worker_guard() {
        use gemlatch::local_http::{LocalHttpError, post_json};
        use gemlatch::tools::{McpServer, ToolOptions};

        let (temp, manager, _) = fixture();
        let key_file = temp.path().join("secret.key");
        let key = crate::auth::load_key(&key_file, false).unwrap();
        let server = McpServer::from_shared_with_registry(
            manager.current.clone(),
            manager.task_tools.clone(),
            ExecutionGuard::new(),
            ToolOptions {
                allow_shell_exec: false,
                enable_delegate: true,
                allow_read_image: false,
            },
        );
        let manager = Arc::new(manager);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let shutdown = CancellationToken::new();
        let router = crate::server::app(server, manager.clone(), key, None, port, shutdown.clone());
        let handle = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await;
        });

        let timeout = Duration::from_secs(5);
        // 1. Top-level depth >= 1 rejected with 403.
        let err = post_json::<Value>(
            port,
            "/local/batches:submit",
            &json!({
                "depth": 1,
                "manifest": {
                    "tasks": [{ "id": "t1", "prompt": "recon", "template": "recon" }]
                }
            }),
            timeout,
        )
        .await
        .unwrap_err();
        match err {
            LocalHttpError::HttpStatus { status, body } => {
                assert_eq!(status, 403);
                assert!(body.contains("recursion_depth_exceeded"), "{body}");
            }
            other => panic!("expected 403 HttpStatus, got {other:?}"),
        }

        // 2. Manifest-embedded depth >= 1 rejected with 403.
        let err = post_json::<Value>(
            port,
            "/local/batches:submit",
            &json!({
                "manifest": {
                    "depth": 2,
                    "tasks": [{ "id": "t1", "prompt": "recon", "template": "recon" }]
                }
            }),
            timeout,
        )
        .await
        .unwrap_err();
        match err {
            LocalHttpError::HttpStatus { status, body } => {
                assert_eq!(status, 403);
                assert!(body.contains("recursion_depth_exceeded"), "{body}");
            }
            other => panic!("expected 403 HttpStatus, got {other:?}"),
        }

        // 3. Active worker task submitting via caller_task_id or manifest.task_id rejected with 403.
        let req: SubmitTaskRequest = serde_json::from_value(json!({
            "prompt": "active worker",
            "template": "recon",
            "allow_concurrent": true,
        }))
        .unwrap();
        let submitted = manager.submit_task(req).await.unwrap();
        let active_id = submitted["task_id"].as_str().unwrap().to_owned();

        let err = post_json::<Value>(
            port,
            "/local/batches:submit",
            &json!({
                "caller_task_id": active_id,
                "manifest": {
                    "tasks": [{ "id": "t1", "prompt": "recon", "template": "recon" }]
                }
            }),
            timeout,
        )
        .await
        .unwrap_err();
        match err {
            LocalHttpError::HttpStatus { status, body } => {
                assert_eq!(status, 403);
                assert!(body.contains("worker_recursion_blocked"), "{body}");
            }
            other => panic!("expected 403 HttpStatus, got {other:?}"),
        }

        let err = post_json::<Value>(
            port,
            "/local/batches:submit",
            &json!({
                "manifest": {
                    "task_id": active_id,
                    "tasks": [{ "id": "t1", "prompt": "recon", "template": "recon" }]
                }
            }),
            timeout,
        )
        .await
        .unwrap_err();
        match err {
            LocalHttpError::HttpStatus { status, body } => {
                assert_eq!(status, 403);
                assert!(body.contains("worker_recursion_blocked"), "{body}");
            }
            other => panic!("expected 403 HttpStatus, got {other:?}"),
        }

        shutdown.cancel();
        handle.abort();
    }

    #[tokio::test]
    async fn batch_origin_persists_across_upsert_and_cancel() {
        use gemlatch::local_http::{get_json, post_json};
        use gemlatch::tools::{McpServer, ToolOptions};

        let (temp, manager, _) = fixture();
        let key_file = temp.path().join("secret.key");
        let key = crate::auth::load_key(&key_file, false).unwrap();
        let server = McpServer::from_shared_with_registry(
            manager.current.clone(),
            manager.task_tools.clone(),
            ExecutionGuard::new(),
            ToolOptions {
                allow_shell_exec: false,
                enable_delegate: true,
                allow_read_image: false,
            },
        );
        let manager = Arc::new(manager);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let shutdown = CancellationToken::new();
        let router = crate::server::app(server, manager.clone(), key, None, port, shutdown.clone());
        let handle = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await;
        });

        let timeout = Duration::from_secs(5);
        let batch_id = "batch_origin_01";
        let cp = BatchCheckpoint {
            schema_version: 2,
            batch_id: batch_id.into(),
            status: "running".into(),
            origin: BatchOrigin::WebLead,
            max_parallel: 2,
            scheduler_id: Some("sched_1".into()),
            ..Default::default()
        };
        let saved: Value = post_json(
            port,
            &format!("/local/batches/{batch_id}"),
            &serde_json::to_value(&cp).unwrap(),
            timeout,
        )
        .await
        .unwrap();
        let rev = saved["revision"].as_u64().unwrap();

        // Scheduler upsert sending default LocalHost origin must NOT overwrite WebLead.
        let mut updated = cp.clone();
        updated.origin = BatchOrigin::LocalHost;
        updated.revision = rev;
        post_json::<Value>(
            port,
            &format!("/local/batches/{batch_id}"),
            &serde_json::to_value(&updated).unwrap(),
            timeout,
        )
        .await
        .unwrap();

        let fetched: BatchCheckpoint =
            get_json(port, &format!("/local/batches/{batch_id}"), timeout)
                .await
                .unwrap();
        assert_eq!(fetched.origin, BatchOrigin::WebLead);

        // Cross-lead cancel returns both original origin and cancelled_by.
        let cancelled: Value = post_json(
            port,
            &format!("/local/batches/{batch_id}/cancel"),
            &json!({ "abort_inflight": true, "cancelled_by": "local_host" }),
            timeout,
        )
        .await
        .unwrap();
        assert_eq!(cancelled["origin"], "web_lead");
        assert_eq!(cancelled["cancelled_by"], "local_host");

        shutdown.cancel();
        handle.abort();
    }

    #[tokio::test]
    async fn global_worker_limit_caps_active_workers_and_wakes_waiter_on_completion() {
        let (_temp, mut manager, _) = fixture();
        manager.max_global_workers = 2;
        let manager = Arc::new(manager);
        let bus = manager.current_tools().task_bus().unwrap();

        let mut task_ids = Vec::new();
        for idx in 0..2 {
            let req: SubmitTaskRequest = serde_json::from_value(json!({
                "prompt": format!("worker {idx}"),
                "template": "recon",
                "allow_concurrent": true,
            }))
            .unwrap();
            let resp = manager.submit_task(req).await.unwrap();
            task_ids.push(resp["task_id"].as_str().unwrap().to_owned());
        }
        assert_eq!(bus.active_task_count(), 2);

        // Immediate non-waiting submit fails with 409 conflict.
        let immediate_req: SubmitTaskRequest = serde_json::from_value(json!({
            "prompt": "worker immediate",
            "template": "recon",
            "allow_concurrent": true,
            "wait_for_global_slot": false,
        }))
        .unwrap();
        let (status, _) = manager.submit_task(immediate_req).await.unwrap_err();
        assert_eq!(status, StatusCode::CONFLICT);

        // Waiting submit blocks until an active worker completes, then succeeds immediately.
        let wait_manager = Arc::clone(&manager);
        let waiter = tokio::spawn(async move {
            let wait_req: SubmitTaskRequest = serde_json::from_value(json!({
                "prompt": "worker waiting",
                "template": "recon",
                "allow_concurrent": true,
                "wait_for_global_slot": true,
            }))
            .unwrap();
            wait_manager.submit_task(wait_req).await
        });

        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_eq!(bus.active_task_count(), 2);
        assert!(!waiter.is_finished(), "waiter must stay blocked at cap");

        let started = std::time::Instant::now();
        bus.cancel_with_transition(&task_ids[0]).unwrap();
        let waited_resp = tokio::time::timeout(Duration::from_secs(2), waiter)
            .await
            .expect("waiter should wake immediately when slot frees")
            .unwrap()
            .unwrap();
        assert!(waited_resp["task_id"].as_str().is_some());
        assert!(
            started.elapsed() < Duration::from_millis(1_000),
            "expected prompt wakeup, took {:?}",
            started.elapsed()
        );
        assert_eq!(bus.active_task_count(), 2);
    }
}
