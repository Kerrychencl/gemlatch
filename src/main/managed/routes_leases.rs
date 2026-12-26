use axum::extract::{Path as AxumPath, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use gemlatch::delegate::DelegateReport;
use gemlatch::redact::TextKind;
use gemlatch::runtime_state::{WorkerHealth, process_identity, unix_now, worker_may_be_alive};
use serde_json::{Value, json};

use super::{
    CooldownRequest, CopyResult, HttpResult, LocalAppState, WorkerRequest, WorkspaceManager, error,
    internal, workspace_conflict,
};

pub(super) fn routes() -> Router<LocalAppState> {
    Router::new()
        .route(
            "/local/models/cooldowns",
            get(get_cooldowns).post(record_cooldown),
        )
        .route("/local/tasks/{id}/worker", post(register_worker))
        .route("/local/tasks/{id}/recover", post(recover_task))
        .route("/local/tasks/{id}/report-copy", post(record_report_copy))
        .route("/local/tasks/{id}/finish", post(finish_task))
}

async fn get_cooldowns(State(state): State<LocalAppState>) -> HttpResult<impl IntoResponse> {
    state
        .manager
        .runtime()?
        .cooldowns()
        .map(Json)
        .map_err(internal)
}

async fn record_cooldown(
    State(state): State<LocalAppState>,
    Json(req): Json<CooldownRequest>,
) -> HttpResult<Json<Value>> {
    let model = state
        .manager
        .current_tools()
        .redactor()
        .redact(TextKind::Source, &req.model);
    state
        .manager
        .runtime()?
        .record_cooldown(&model, req.retry_after_sec)
        .map_err(internal)?;
    Ok(Json(json!({"recorded": true})))
}

async fn register_worker(
    State(state): State<LocalAppState>,
    AxumPath(id): AxumPath<String>,
    Json(req): Json<WorkerRequest>,
) -> HttpResult<Json<Value>> {
    let _switch = state.manager.switch_lock.lock().await;
    let runtime = state.manager.runtime()?;
    let mut lease = runtime
        .lease_for(&id)
        .map_err(internal)?
        .ok_or_else(|| workspace_conflict("task lease is no longer active"))?;
    if req.pid == 0 || lease.worker_pid.is_some_and(|pid| pid != req.pid) {
        return Err(workspace_conflict("task already has a worker"));
    }
    let legacy = WorkspaceManager::is_legacy_lease(runtime, &id).map_err(internal)?;
    let now = unix_now();
    let mut health = runtime
        .worker_health_for(&id)
        .map_err(internal)?
        .filter(|h| h.task_id == id)
        .unwrap_or(WorkerHealth {
            task_id: id.clone(),
            process_identity: process_identity(req.pid),
            heartbeat_unix: now,
            progress_unix: now,
            phase: "executing".into(),
            phase_started_unix: now,
            ..Default::default()
        });
    if health.process_identity.is_some() && health.process_identity != process_identity(req.pid) {
        return Err(workspace_conflict("worker process identity changed"));
    }
    health.heartbeat_unix = now;
    WorkspaceManager::save_worker_health(runtime, &health, legacy).map_err(internal)?;
    if lease.worker_pid.is_none() {
        lease.worker_pid = Some(req.pid);
        WorkspaceManager::save_lease(runtime, &lease, legacy).map_err(internal)?;
    }
    Ok(Json(json!({"task_id": id, "worker_pid": req.pid})))
}

async fn recover_task(
    State(state): State<LocalAppState>,
    AxumPath(id): AxumPath<String>,
) -> HttpResult<Json<DelegateReport>> {
    let _switch = state.manager.switch_lock.lock().await;
    let runtime = state.manager.runtime()?;
    let lease = runtime
        .lease_for(&id)
        .map_err(internal)?
        .ok_or_else(|| workspace_conflict("no retained lease for this task"))?;
    let identity = runtime
        .worker_health_for(&id)
        .map_err(internal)?
        .and_then(|h| h.process_identity);
    if lease
        .worker_pid
        .is_some_and(|pid| worker_may_be_alive(pid, identity.as_deref()))
    {
        return Err(workspace_conflict(
            "recorded worker must exit before recovery",
        ));
    }
    if state
        .manager
        .current_tools()
        .task_bus()
        .is_some_and(|b| b.in_flight_calls_for_task(&id) != 0)
    {
        return Err(workspace_conflict(
            "wait for in-flight calls to exit before recovery",
        ));
    }
    if let Some(saved) = runtime.completed_report(&id).map_err(internal)? {
        state.manager.finish(&lease, saved).await.map(Json)
    } else {
        state.manager.recover(&lease).await?;
        let report = runtime
            .completed_report(&id)
            .map_err(internal)?
            .ok_or_else(|| internal("recovery has no task report"))?;
        Ok(Json(report))
    }
}

async fn record_report_copy(
    State(state): State<LocalAppState>,
    AxumPath(id): AxumPath<String>,
    Json(result): Json<CopyResult>,
) -> HttpResult<Json<DelegateReport>> {
    let _switch = state.manager.switch_lock.lock().await;
    let runtime = state.manager.runtime()?;
    let mut report = runtime
        .completed_report(&id)
        .map_err(internal)?
        .ok_or_else(|| workspace_conflict("no completed report"))?;
    if report.report_copy_pending_since.take().is_some() {
        report.report_copy_error = result.error.map(|reason| {
            state.manager.current_tools().redactor().redact(
                TextKind::Source,
                &gemlatch::guard::truncate_utf8(&reason, 1024, "..."),
            )
        });
        let path = runtime.full_report_path(&id).map_err(internal)?;
        gemlatch::delegate::save_report_copy_result(&path, &path, report.report_copy_error.clone())
            .map_err(internal)?;
        report = runtime.set_completed_report(&report).map_err(internal)?;
    }
    Ok(Json(report))
}

async fn finish_task(
    State(state): State<LocalAppState>,
    AxumPath(id): AxumPath<String>,
    Json(report): Json<DelegateReport>,
) -> HttpResult<Json<DelegateReport>> {
    let _switch = state.manager.switch_lock.lock().await;
    if report.task_id != id {
        return Err(error(
            StatusCode::BAD_REQUEST,
            "invalid_task_id",
            "report task ID does not match the URL",
        ));
    }
    let runtime = state.manager.runtime()?;
    if let Some(saved) = runtime.completed_report(&id).map_err(internal)? {
        if let Some(lease) = runtime.lease_for(&id).map_err(internal)?
            && !saved
                .isolation
                .as_ref()
                .is_some_and(|i| i.retained_worktree.is_some())
        {
            state.manager.release(&lease, runtime).await?;
        }
        return Ok(Json(saved));
    }
    let lease = runtime
        .lease_for(&id)
        .map_err(internal)?
        .ok_or_else(|| workspace_conflict("task lease is no longer active"))?;
    state.manager.finish(&lease, report).await.map(Json)
}
