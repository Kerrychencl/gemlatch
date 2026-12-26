use std::time::Duration;

use axum::extract::{DefaultBodyLimit, Path as AxumPath, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use gemlatch::redact::TextKind;
use gemlatch::runtime_state::{
    BatchCheckpoint, BatchOrigin, BatchSummary, RuntimeState, validate_batch_id,
    worker_may_be_alive,
};
use gemlatch::sandbox::strip_verbatim_prefix;
use serde_json::{Value, json};

use super::{
    BatchCancelRequest, BatchItemPatchRequest, BatchQuery, BatchWaitQuery, HttpError, HttpResult,
    LocalAppState, batch_item_wakes_terminal, batch_readiness_for_response, batch_terminal_status,
    error, internal, send_phase_rank, valid_batch_token, workspace_conflict,
};

pub(super) fn routes() -> Router<LocalAppState> {
    Router::new()
        .route("/local/batches/{batch_id}/wait", get(wait_batch))
        .route("/local/batches", get(list_batches))
        .route(
            "/local/batches/{batch_id}",
            get(get_batch)
                .post(upsert_batch)
                .layer(DefaultBodyLimit::max(gemlatch::budgets::HTTP_BODY_BYTES)),
        )
        .route(
            "/local/batches/{batch_id}/manifest",
            get(get_batch_manifest),
        )
        .route("/local/batches/{batch_id}/item", post(patch_batch_item))
        .route("/local/batches/{batch_id}/cancel", post(cancel_batch))
}

async fn wait_batch(
    State(state): State<LocalAppState>,
    AxumPath(batch_id): AxumPath<String>,
    Query(query): Query<BatchWaitQuery>,
) -> HttpResult<Json<Value>> {
    validate_batch_id(&batch_id)
        .map_err(|e| error(StatusCode::BAD_REQUEST, "invalid_batch_id", e))?;
    let after_token = query.after_token.filter(|token| !token.is_empty());
    if after_token
        .as_deref()
        .is_some_and(|token| !valid_batch_token(token))
    {
        return Err(error(
            StatusCode::BAD_REQUEST,
            "invalid_wait_token",
            "after_token must be a 64-digit state token returned by batch_status or batch_wait",
        ));
    }
    let wake_on = query.wake_on.as_deref().unwrap_or("terminal");
    if !matches!(wake_on, "terminal" | "any_change") {
        return Err(error(
            StatusCode::BAD_REQUEST,
            "invalid_wake_on",
            "wake_on must be 'terminal' or 'any_change'",
        ));
    }
    let runtime = state.manager.runtime()?.clone();
    let checkpoint_path = runtime
        .batch_checkpoint_path(&batch_id)
        .map_err(internal)?;
    let timeout = Duration::from_millis(query.timeout_ms.unwrap_or(15_000).min(90_000));
    let deadline = tokio::time::Instant::now() + timeout;
    let mut changes = runtime.subscribe_batch_changes();
    // Keep the caller's baseline fixed. The observation token below
    // filters wakeups, but must not discard earlier item changes.
    let mut observed = after_token.clone();
    let mut subscription_closed = false;
    loop {
        let Some(checkpoint) = runtime.batch_progress(&batch_id).map_err(internal)? else {
            return Err(error(
                StatusCode::NOT_FOUND,
                "batch_not_found",
                format!("batch checkpoint '{batch_id}' not found"),
            ));
        };
        let token = RuntimeState::batch_state_token(&checkpoint);
        let terminal = batch_terminal_status(&checkpoint.status);
        let attention = terminal || checkpoint.status == "paused";
        let observed_change = observed
            .as_deref()
            .is_some_and(|previous| previous != token);
        let (observed_items, observed_gap) = runtime
            .batch_changed_items_since(&checkpoint, observed.as_deref())
            .map_err(internal)?;
        let changed_terminal = observed_items.iter().any(|index| {
            checkpoint
                .items
                .get(*index)
                .is_some_and(|item| batch_item_wakes_terminal(&item.status))
        });
        let resync_now = observed_gap && observed.is_some();
        let should_return = attention
            || resync_now
            || if wake_on == "any_change" {
                observed_change
            } else {
                changed_terminal
            };
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if should_return || remaining.is_zero() || subscription_closed {
            let (changed_items, resync_required) = runtime
                .batch_changed_items_since(&checkpoint, after_token.as_deref())
                .map_err(internal)?;
            // Only refresh the outward advisory. The token and
            // persisted snapshot must remain from RuntimeState.
            let checkpoint = if checkpoint.merge_readiness.is_some() {
                tokio::task::spawn_blocking(move || batch_readiness_for_response(checkpoint))
                    .await
                    .map_err(internal)?
            } else {
                checkpoint
            };
            return Ok(Json(json!({
                "checkpoint": checkpoint,
                "token": token,
                "changed_items": changed_items,
                "resync_required": resync_required,
                "timed_out": !should_return,
                "wake_on": wake_on,
                "checkpoint_path": strip_verbatim_prefix(&checkpoint_path),
            })));
        }
        observed = Some(token);
        // Re-read the checkpoint at the deadline rather than returning
        // a snapshot observed before the last notification.
        subscription_closed = !matches!(
            tokio::time::timeout(remaining, changes.changed()).await,
            Ok(Ok(()))
        );
    }
}

async fn list_batches(
    State(state): State<LocalAppState>,
    Query(query): Query<BatchQuery>,
) -> HttpResult<Response> {
    let runtime = state.manager.runtime()?.clone();
    tokio::task::spawn_blocking(move || {
        if query.summary {
            Ok::<_, HttpError>(
                Json(runtime.list_batch_summaries().map_err(internal)?).into_response(),
            )
        } else {
            let bytes = runtime.batch_history_json().map_err(|err| {
                if err.kind() == std::io::ErrorKind::InvalidData {
                    error(StatusCode::PAYLOAD_TOO_LARGE, "resource_limit", err)
                } else {
                    internal(err)
                }
            })?;
            Ok((
                [(axum::http::header::CONTENT_TYPE, "application/json")],
                bytes,
            )
                .into_response())
        }
    })
    .await
    .map_err(internal)?
}

async fn get_batch(
    State(state): State<LocalAppState>,
    AxumPath(batch_id): AxumPath<String>,
    Query(query): Query<BatchQuery>,
) -> HttpResult<Response> {
    validate_batch_id(&batch_id)
        .map_err(|e| error(StatusCode::BAD_REQUEST, "invalid_batch_id", e))?;
    let runtime = state.manager.runtime()?.clone();
    let batch_id_for_read = batch_id.clone();
    let record = tokio::task::spawn_blocking(move || {
        let checkpoint = if query.summary || query.progress {
            runtime.batch_progress(&batch_id_for_read)
        } else {
            runtime.batch_checkpoint(&batch_id_for_read)
        }
        .map_err(internal)?;
        if query.summary {
            Ok::<_, HttpError>(checkpoint)
        } else {
            Ok(checkpoint.map(batch_readiness_for_response))
        }
    })
    .await
    .map_err(internal)??;
    match record {
        Some(cp) if query.summary => Ok(Json(BatchSummary::from(cp)).into_response()),
        Some(cp) => {
            let body = gemlatch::budgets::encode_json(&cp, gemlatch::budgets::HTTP_BODY_BYTES)
                .map_err(|_| {
                    error(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "resource_limit",
                        "batch detail exceeds the response budget. Use task batch-status --summary",
                    )
                })?;
            Ok((
                [(axum::http::header::CONTENT_TYPE, "application/json")],
                body,
            )
                .into_response())
        }
        None => Err(error(
            StatusCode::NOT_FOUND,
            "batch_not_found",
            format!("batch checkpoint '{batch_id}' not found"),
        )),
    }
}

async fn upsert_batch(
    State(state): State<LocalAppState>,
    AxumPath(batch_id): AxumPath<String>,
    Json(mut checkpoint): Json<BatchCheckpoint>,
) -> HttpResult<Json<Value>> {
    validate_batch_id(&batch_id)
        .map_err(|e| error(StatusCode::BAD_REQUEST, "invalid_batch_id", e))?;
    if checkpoint.manifest_external {
        return Err(workspace_conflict(
            "external manifest references are managed by the gateway",
        ));
    }
    if checkpoint.batch_id != batch_id {
        return Err(error(
            StatusCode::BAD_REQUEST,
            "invalid_batch_id",
            "checkpoint batch_id does not match the URL",
        ));
    }
    let runtime = state.manager.runtime()?;
    let _update = runtime.batch_update.lock().await;
    let current = state.manager.current_tools();
    let redactor = current.redactor();
    if let Some(manifest) = checkpoint.manifest_json.as_mut() {
        redactor.redact_value(manifest);
    }
    if let Some(reason) = &mut checkpoint.paused_reason {
        *reason = redactor.redact(TextKind::Source, reason);
    }
    for item in &mut checkpoint.items {
        if let Some(summary) = &mut item.summary {
            *summary = redactor.redact(TextKind::Source, summary);
        }
        if let Some(err) = &mut item.error {
            *err = redactor.redact(TextKind::Source, err);
        }
    }
    let supplied_manifest = checkpoint.manifest_json.is_some();
    if let Some(existing) = runtime.batch_progress(&batch_id).map_err(internal)? {
        let resuming = checkpoint.scheduler_id != existing.scheduler_id;
        if checkpoint.items.len() != existing.items.len()
            || checkpoint.revision != existing.revision
            || (resuming
                && (checkpoint.resume_history.len() != existing.resume_history.len() + 1
                    || existing.status == "cancelled"
                    || existing.scheduler_pid.is_some_and(|pid| {
                        worker_may_be_alive(pid, existing.scheduler_identity.as_deref())
                    })))
        {
            return Err(workspace_conflict(
                "batch already exists, is active or changed. Use --resume with the latest checkpoint",
            ));
        }
        if checkpoint.manifest_json.is_none() {
            if checkpoint.manifest_hash != existing.manifest_hash {
                return Err(workspace_conflict("batch manifest changed"));
            }
            checkpoint.manifest_external = existing.manifest_external;
            checkpoint.manifest_json = existing.manifest_json;
        }
        checkpoint.origin = existing.origin;
        if existing.status == "cancelled" {
            checkpoint.status = "cancelled".into();
            checkpoint.paused_reason = None;
        }
        for (incoming, prev) in checkpoint.items.iter_mut().zip(existing.items.iter()) {
            if incoming.id != prev.id {
                return Err(workspace_conflict("batch task identity changed"));
            }
            if incoming.workspace_root.is_none() {
                incoming.workspace_root = prev.workspace_root.clone();
            }
            if incoming.base_head.is_none() {
                incoming.base_head = prev.base_head.clone();
            }
            if resuming {
                continue;
            }
            if incoming.task_id.is_none() && send_phase_rank(&prev.send_phase) > 0 {
                incoming.task_id = prev.task_id.clone();
                incoming.target_id = prev.target_id.clone();
            }
            if send_phase_rank(&prev.send_phase) > send_phase_rank(&incoming.send_phase) {
                incoming.send_phase = prev.send_phase.clone();
            }
            if incoming.worker_pid.is_none() {
                incoming.worker_pid = prev.worker_pid;
            }
            if incoming.process_identity.is_none() {
                incoming.process_identity = prev.process_identity.clone();
            }
            if incoming.exit_code.is_none()
                && matches!(incoming.status.as_str(), "preparing" | "running")
            {
                if incoming.task_id.is_none() {
                    incoming.task_id = prev.task_id.clone();
                }
                if incoming.target_id.is_none() {
                    incoming.target_id = prev.target_id.clone();
                }
                if incoming.status == "preparing" && prev.status == "running" {
                    incoming.status = prev.status.clone();
                }
            }
        }
    } else if checkpoint.revision != 0 {
        return Err(workspace_conflict(
            "batch checkpoint disappeared during dispatch",
        ));
    }
    if supplied_manifest {
        runtime
            .prepare_batch_manifest(&mut checkpoint)
            .map_err(internal)?;
    }
    checkpoint.revision = checkpoint.revision.saturating_add(1);
    let path = runtime
        .set_batch_checkpoint(&checkpoint)
        .map_err(internal)?;
    Ok(Json(json!({
        "batch_id": batch_id,
        "status": checkpoint.status,
        "revision": checkpoint.revision,
        "manifest_hash": checkpoint.manifest_hash,
        "checkpoint_path": strip_verbatim_prefix(path),
    })))
}

async fn get_batch_manifest(
    State(state): State<LocalAppState>,
    AxumPath(batch_id): AxumPath<String>,
) -> HttpResult<Response> {
    validate_batch_id(&batch_id)
        .map_err(|e| error(StatusCode::BAD_REQUEST, "invalid_batch_id", e))?;
    let runtime = state.manager.runtime()?.clone();
    tokio::task::spawn_blocking(move || {
        let manifest = runtime
            .batch_checkpoint(&batch_id)
            .map_err(internal)?
            .and_then(|cp| cp.manifest_json)
            .ok_or_else(|| error(StatusCode::NOT_FOUND, "batch_manifest_not_found", batch_id))?;
        Ok::<_, HttpError>(Json(manifest).into_response())
    })
    .await
    .map_err(internal)?
}

async fn patch_batch_item(
    State(state): State<LocalAppState>,
    AxumPath(batch_id): AxumPath<String>,
    Json(patch): Json<BatchItemPatchRequest>,
) -> HttpResult<Json<Value>> {
    validate_batch_id(&batch_id)
        .map_err(|e| error(StatusCode::BAD_REQUEST, "invalid_batch_id", e))?;
    let runtime = state.manager.runtime()?;
    let _update = runtime.batch_update.lock().await;
    let Some(mut checkpoint) = runtime.batch_progress(&batch_id).map_err(internal)? else {
        return Err(error(
            StatusCode::NOT_FOUND,
            "batch_not_found",
            format!("batch checkpoint '{batch_id}' not found"),
        ));
    };
    let sending = patch.send_phase.as_deref() == Some("sending");
    if (sending || patch.check_review_dispatch || patch.status.as_deref() == Some("preparing"))
        && (checkpoint.status != "running" || checkpoint.paused_reason.is_some())
    {
        return Err(workspace_conflict(format!("batch is {}", checkpoint.status)));
    }
    let Some(item) = checkpoint.items.get_mut(patch.index) else {
        return Err(error(
            StatusCode::NOT_FOUND,
            "batch_item_not_found",
            format!(
                "batch checkpoint '{batch_id}' has no item at index {}",
                patch.index
            ),
        ));
    };
    if item.exit_code.is_some() || (sending && send_phase_rank(&item.send_phase) > 0) {
        return Err(workspace_conflict("batch item already sent or finished"));
    }
    if patch.check_review_dispatch {
        if item.send_phase != "sent" {
            return Err(workspace_conflict(
                "review requires a dispatched primary task",
            ));
        }
        return Ok(Json(json!({"updated": true})));
    }
    if let Some(task_id) = patch.task_id {
        if item.task_id.as_ref().is_some_and(|bound| bound != &task_id) {
            return Err(workspace_conflict(
                "batch item already belongs to another worker",
            ));
        }
        item.task_id = Some(task_id);
    }
    if let Some(target_id) = patch.target_id {
        item.target_id = Some(target_id);
    }
    if let Some(status) = patch.status {
        item.status = status;
    }
    if let Some(send_phase) = patch.send_phase
        && send_phase_rank(&send_phase) >= send_phase_rank(&item.send_phase)
    {
        item.send_phase = send_phase;
    }
    if let Some(worker_pid) = patch.worker_pid {
        item.worker_pid = Some(worker_pid);
    }
    if let Some(identity) = patch.process_identity {
        item.process_identity = Some(identity);
    }
    let now = gemlatch::clock::Utc::now().to_rfc3339();
    item.updated_at = now.clone();
    checkpoint.updated_at = now;
    let path = runtime
        .set_batch_checkpoint(&checkpoint)
        .map_err(internal)?;
    Ok(Json(json!({
        "batch_id": batch_id,
        "index": patch.index,
        "updated": true,
        "checkpoint_path": strip_verbatim_prefix(path),
    })))
}

async fn cancel_batch(
    State(state): State<LocalAppState>,
    AxumPath(batch_id): AxumPath<String>,
    body: Option<Json<BatchCancelRequest>>,
) -> HttpResult<Json<Value>> {
    validate_batch_id(&batch_id)
        .map_err(|e| error(StatusCode::BAD_REQUEST, "invalid_batch_id", e))?;
    let runtime = state.manager.runtime()?;
    let bus = state.server.task_bus().ok_or_else(|| {
        error(
            StatusCode::FORBIDDEN,
            "delegate_disabled",
            "delegate mode is disabled; restart with --enable-delegate",
        )
    })?;
    let req = body.map(|Json(v)| v).unwrap_or_default();
    // Serialize the durable stop with submission and send authorization.
    let _switch = state.manager.switch_lock.lock().await;
    let _update = runtime.batch_update.lock().await;
    let mut checkpoint = runtime
        .batch_progress(&batch_id)
        .map_err(internal)?
        .ok_or_else(|| error(StatusCode::NOT_FOUND, "batch_not_found", &batch_id))?;
    if matches!(checkpoint.status.as_str(), "queued" | "running" | "paused") {
        checkpoint.status = "cancelled".into();
        checkpoint.paused_reason = None;
        checkpoint.updated_at = gemlatch::clock::Utc::now().to_rfc3339();
        checkpoint.revision = checkpoint.revision.saturating_add(1);
        runtime
            .set_batch_checkpoint(&checkpoint)
            .map_err(internal)?;
    }
    let mut cancelled_task_ids = Vec::new();
    let mut aborted_inflight = 0usize;
    for tid in bus.active_task_ids() {
        let matches_batch = bus
            .get_task(&tid)
            .ok()
            .is_some_and(|snap| snap.task.batch_id.as_deref() == Some(batch_id.as_str()));
        if !matches_batch {
            continue;
        }
        if let Ok((record, changed)) = bus.cancel_with_transition(&tid) {
            if changed {
                cancelled_task_ids.push(tid.clone());
                if req.abort_inflight {
                    aborted_inflight += state.server.execution_guard().cancel_task(&tid);
                }
            }
            if record.status.is_terminal() && !record.managed {
                state
                    .manager
                    .task_tools
                    .write()
                    .expect("task_tools lock")
                    .remove(&tid);
            }
        }
    }
    Ok(Json(json!({
        "batch_id": batch_id,
        "origin": checkpoint.origin,
        "cancelled_by": req.cancelled_by.unwrap_or(BatchOrigin::LocalHost),
        "cancelled_task_ids": cancelled_task_ids,
        "aborted_inflight": aborted_inflight,
    })))
}
