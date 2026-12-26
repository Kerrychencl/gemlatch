use axum::extract::{DefaultBodyLimit, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::post;
use axum::{Json, Router};
use gemlatch::delegate::advice::{AdvicePolicy, advise};
use gemlatch::delegate::{BatchManifest, TaskAccess, prepare_batch_submission};
use gemlatch::runtime_state::RuntimeState;
use gemlatch::sandbox::strip_verbatim_prefix;
use gemlatch::task_bus::TaskTemplate;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::{
    BatchAdviceRequest, BatchSubmitRequest, HttpResult, LocalAppState, error, internal,
    launch_batch_scheduler, workspace_conflict,
};

pub(super) fn routes() -> Router<LocalAppState> {
    Router::new()
        .route("/local/batches:advice", post(batch_advice))
        .route(
            "/local/batches:submit",
            post(submit_batch).layer(DefaultBodyLimit::max(gemlatch::budgets::HTTP_BODY_BYTES)),
        )
}

async fn batch_advice(
    State(state): State<LocalAppState>,
    Json(request): Json<BatchAdviceRequest>,
) -> HttpResult<impl IntoResponse> {
    let runtime = state.manager.runtime()?.clone();
    let current_tools = state.manager.current_tools();
    let root = current_tools.root().to_path_buf();
    let BatchAdviceRequest {
        manifest,
        max_parallel,
        base_ref,
        workspace_root,
    } = request;
    let manifest: BatchManifest = serde_json::from_value(manifest).map_err(|err| {
        error(
            StatusCode::BAD_REQUEST,
            "invalid_batch_manifest",
            format!("invalid batch manifest: {err}"),
        )
    })?;
    let all_read_only = !manifest.tasks.is_empty()
        && manifest.tasks.iter().all(|task| {
            task.access == Some(TaskAccess::ReadOnly)
                || (task.access.is_none()
                    && task.template.is_some_and(TaskTemplate::is_read_only))
        });
    if let Some(raw) = workspace_root
        .as_deref()
        .or(manifest.workspace_root.as_deref())
        .or(manifest.defaults.workspace.as_deref())
    {
        let candidate = if raw.is_absolute() {
            raw.to_path_buf()
        } else {
            root.join(raw)
        };
        state
            .manager
            .validate_batch_workspace_root(&candidate, all_read_only)?;
    }
    for task in &manifest.tasks {
        let is_read_only = task.access == Some(TaskAccess::ReadOnly)
            || (task.access.is_none() && task.template.is_some_and(TaskTemplate::is_read_only));
        if let Some(raw) = task
            .workspace
            .as_deref()
            .or(manifest.defaults.workspace.as_deref())
            .or(workspace_root.as_deref())
            .or(manifest.workspace_root.as_deref())
        {
            let candidate = if raw.is_absolute() {
                raw.to_path_buf()
            } else {
                root.join(raw)
            };
            state
                .manager
                .validate_batch_workspace_root(&candidate, is_read_only)?;
        }
    }
    let prepare_root = root.clone();
    let workspace_override = workspace_root.clone();
    let prepared = tokio::task::spawn_blocking(move || {
        prepare_batch_submission(
            manifest,
            max_parallel,
            base_ref.as_deref(),
            false,
            &prepare_root,
            workspace_override.as_deref(),
            true,
        )
    })
    .await
    .map_err(internal)?
    .map_err(|message| error(StatusCode::BAD_REQUEST, "invalid_batch_manifest", message))?;
    for task in &prepared.manifest.tasks {
        for command in &task.acceptance {
            current_tools
                .validate_batch_acceptance_command(command)
                .map_err(|message| {
                    error(
                        StatusCode::BAD_REQUEST,
                        "invalid_batch_acceptance",
                        format!(
                            "task '{}': {message}",
                            task.id.as_deref().unwrap_or("<unnamed>")
                        ),
                    )
                })?;
        }
    }
    let policy = AdvicePolicy::from_environment(state.manager.max_global_workers);
    let cooldowns = runtime.cooldowns().map_err(internal)?;
    let advice = advise(&prepared.manifest, max_parallel, &cooldowns, &policy)
        .map_err(|message| error(StatusCode::BAD_REQUEST, "invalid_batch_manifest", message))?;
    Ok(Json(advice))
}

async fn submit_batch(
    State(state): State<LocalAppState>,
    Json(request): Json<BatchSubmitRequest>,
) -> HttpResult<Json<Value>> {
    let runtime = state.manager.runtime()?.clone();
    let current_tools = state.manager.current_tools();
    let root = current_tools.root().to_path_buf();
    // 1. Anti-recursion depth & active worker guard.
    let manifest_depth = request
        .manifest
        .as_object()
        .and_then(|obj| obj.get("depth"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    if request.depth.unwrap_or(0) >= 1 || manifest_depth >= 1 {
        return Err(error(
            StatusCode::FORBIDDEN,
            "recursion_depth_exceeded",
            "nested batch submission is forbidden (depth >= 1)",
        ));
    }
    let mut candidate_callers: Vec<&str> = Vec::new();
    if let Some(caller_id) = request
        .caller_task_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        candidate_callers.push(caller_id);
    }
    if let Some(obj) = request.manifest.as_object() {
        if let Some(caller_id) = obj
            .get("caller_task_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            candidate_callers.push(caller_id);
        }
        if let Some(task_id) = obj
            .get("task_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            candidate_callers.push(task_id);
        }
    }
    if !candidate_callers.is_empty() {
        let active_ids = current_tools
            .task_bus()
            .map(|bus| bus.active_task_ids())
            .unwrap_or_default();
        let task_tools_guard = state.manager.task_tools.read().expect("task_tools lock");
        for caller_id in candidate_callers {
            if active_ids.iter().any(|id| id == caller_id)
                || task_tools_guard.contains_key(caller_id)
            {
                return Err(error(
                    StatusCode::FORBIDDEN,
                    "worker_recursion_blocked",
                    format!("active worker task '{caller_id}' cannot submit nested batches"),
                ));
            }
        }
    }
    let mut manifest: BatchManifest = serde_json::from_value(request.manifest).map_err(|err| {
        error(
            StatusCode::BAD_REQUEST,
            "invalid_batch_manifest",
            format!("invalid batch manifest: {err}"),
        )
    })?;
    // 2. Cross-project workspace_root authorization (without mutating gateway root).
    let all_read_only = !manifest.tasks.is_empty()
        && manifest.tasks.iter().all(|task| {
            task.access == Some(TaskAccess::ReadOnly)
                || (task.access.is_none()
                    && task.template.is_some_and(TaskTemplate::is_read_only))
        });
    let top_level_root = if let Some(raw) = request
        .workspace_root
        .as_deref()
        .or(manifest.workspace_root.as_deref())
        .or(manifest.defaults.workspace.as_deref())
    {
        let candidate = if raw.is_absolute() {
            raw.to_path_buf()
        } else {
            root.join(raw)
        };
        state
            .manager
            .validate_batch_workspace_root(&candidate, all_read_only)?
    } else {
        root.clone()
    };
    for task in &manifest.tasks {
        let is_read_only = task.access == Some(TaskAccess::ReadOnly)
            || (task.access.is_none() && task.template.is_some_and(TaskTemplate::is_read_only));
        if let Some(raw) = task
            .workspace
            .as_deref()
            .or(manifest.defaults.workspace.as_deref())
            .or(request.workspace_root.as_deref())
            .or(manifest.workspace_root.as_deref())
        {
            let candidate = if raw.is_absolute() {
                raw.to_path_buf()
            } else {
                root.join(raw)
            };
            state
                .manager
                .validate_batch_workspace_root(&candidate, is_read_only)?;
        }
    }
    let idempotency_key_hash = request
        .idempotency_key
        .as_deref()
        .map(|key| {
            let key = key.trim();
            if key.is_empty() || key.len() > 256 || key.chars().any(char::is_control) {
                Err(error(
                    StatusCode::BAD_REQUEST,
                    "invalid_idempotency_key",
                    "idempotency_key must contain 1..=256 non-control characters",
                ))
            } else {
                Ok(Sha256::digest(key.as_bytes())
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>())
            }
        })
        .transpose()?;
    if let Some(key_hash) = &idempotency_key_hash
        && manifest
            .batch_id
            .as_deref()
            .map(str::trim)
            .filter(|id| !id.is_empty())
            .is_none()
    {
        manifest.batch_id = Some(format!("batch_idem_{}", &key_hash[..24]));
    }
    let idempotency = if let Some(key_hash) = idempotency_key_hash {
        let request_hash = serde_json::to_vec(&json!({
            "manifest": &manifest,
            "max_parallel": request.max_parallel,
            "base_ref": &request.base_ref,
            "stop_on_error": request.stop_on_error,
            "cdp_port": request.cdp_port,
            "workspace_root": strip_verbatim_prefix(&top_level_root),
        }))
        .map(|bytes| {
            Sha256::digest(bytes)
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        })
        .map_err(internal)?;
        Some((key_hash, request_hash))
    } else {
        None
    };
    let ws_override = request.workspace_root.clone();
    let prepared = tokio::task::spawn_blocking(move || {
        prepare_batch_submission(
            manifest,
            request.max_parallel,
            request.base_ref.as_deref(),
            request.stop_on_error.unwrap_or(false),
            &root,
            ws_override.as_deref(),
            true,
        )
    })
    .await
    .map_err(internal)?
    .map_err(|message| error(StatusCode::BAD_REQUEST, "invalid_batch_manifest", message))?;
    for task in &prepared.manifest.tasks {
        for command in &task.acceptance {
            current_tools
                .validate_batch_acceptance_command(command)
                .map_err(|message| {
                    error(
                        StatusCode::BAD_REQUEST,
                        "invalid_batch_acceptance",
                        format!(
                            "task '{}': {message}",
                            task.id.as_deref().unwrap_or("<unnamed>")
                        ),
                    )
                })?;
        }
    }
    let update = runtime.batch_update.lock().await;
    if let Some((key_hash, request_hash)) = &idempotency
        && let Some(record) = runtime
            .batch_idempotency_record(key_hash)
            .map_err(internal)?
    {
        if record.request_hash != *request_hash {
            return Err(workspace_conflict(
                "idempotency_key was already used with a different batch request",
            ));
        }
        if let Some(checkpoint) = runtime.batch_progress(&record.batch_id).map_err(internal)? {
            let checkpoint_path = runtime
                .batch_checkpoint_path(&record.batch_id)
                .map_err(internal)?;
            let token = RuntimeState::batch_state_token(&checkpoint);
            let needs_scheduler = checkpoint.status == "queued"
                && checkpoint.scheduler_pid.is_none()
                && !state
                    .batch_scheduler_launches
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .contains(&record.batch_id);
            if needs_scheduler {
                launch_batch_scheduler(
                    &state,
                    runtime.clone(),
                    &record.batch_id,
                    request.cdp_port.unwrap_or(9222),
                )
                .await?;
            }
            drop(update);
            return Ok(Json(json!({
                "batch_id": checkpoint.batch_id,
                "status": checkpoint.status,
                "origin": checkpoint.origin,
                "max_parallel": checkpoint.max_parallel,
                "revision": checkpoint.revision,
                "checkpoint_path": strip_verbatim_prefix(checkpoint_path),
                "token": token.clone(),
                "next_token": token,
                "idempotent_replay": true,
            })));
        }
    }
    let mut checkpoint = prepared.checkpoint;
    checkpoint.origin = request.origin;
    if let Some(manifest) = checkpoint.manifest_json.as_mut() {
        state
            .manager
            .current_tools()
            .redactor()
            .redact_value(manifest);
    }
    runtime
        .prepare_batch_manifest(&mut checkpoint)
        .map_err(internal)?;
    checkpoint.revision = 1;
    if let Some(existing) = runtime
        .batch_progress(&prepared.batch_id)
        .map_err(internal)?
    {
        if let Some((key_hash, request_hash)) = &idempotency {
            if existing.manifest_hash != checkpoint.manifest_hash {
                return Err(workspace_conflict(
                    "idempotency key resolves to an existing batch with different content",
                ));
            }
            runtime
                .set_batch_idempotency_record(
                    key_hash,
                    &gemlatch::runtime_state::BatchIdempotencyRecord {
                        request_hash: request_hash.clone(),
                        batch_id: existing.batch_id.clone(),
                        created_at: gemlatch::clock::Utc::now().to_rfc3339(),
                    },
                )
                .map_err(internal)?;
            let checkpoint_path = runtime
                .batch_checkpoint_path(&existing.batch_id)
                .map_err(internal)?;
            let token = RuntimeState::batch_state_token(&existing);
            let needs_scheduler = existing.status == "queued"
                && existing.scheduler_pid.is_none()
                && !state
                    .batch_scheduler_launches
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .contains(&existing.batch_id);
            if needs_scheduler {
                launch_batch_scheduler(
                    &state,
                    runtime.clone(),
                    &existing.batch_id,
                    request.cdp_port.unwrap_or(9222),
                )
                .await?;
            }
            drop(update);
            return Ok(Json(json!({
                "batch_id": existing.batch_id,
                "status": existing.status,
                "origin": existing.origin,
                "max_parallel": existing.max_parallel,
                "revision": existing.revision,
                "checkpoint_path": strip_verbatim_prefix(checkpoint_path),
                "token": token.clone(),
                "next_token": token,
                "idempotent_replay": true,
            })));
        }
        return Err(workspace_conflict(format!(
            "batch '{}' already exists",
            prepared.batch_id
        )));
    }
    let checkpoint_path = runtime
        .set_batch_checkpoint(&checkpoint)
        .map_err(internal)?;
    if let Some((key_hash, request_hash)) = &idempotency {
        runtime
            .set_batch_idempotency_record(
                key_hash,
                &gemlatch::runtime_state::BatchIdempotencyRecord {
                    request_hash: request_hash.clone(),
                    batch_id: checkpoint.batch_id.clone(),
                    created_at: gemlatch::clock::Utc::now().to_rfc3339(),
                },
            )
            .map_err(internal)?;
    }
    let batch_id = checkpoint.batch_id.clone();
    let cdp_port = request.cdp_port.unwrap_or(9222);
    launch_batch_scheduler(&state, runtime.clone(), &batch_id, cdp_port).await?;
    drop(update);
    let token = RuntimeState::batch_state_token(&checkpoint);
    Ok(Json(json!({
        "batch_id": batch_id,
        "status": "queued",
        "origin": checkpoint.origin,
        "max_parallel": checkpoint.max_parallel,
        "revision": checkpoint.revision,
        "checkpoint_path": strip_verbatim_prefix(checkpoint_path),
        "token": token.clone(),
        "next_token": token,
        "idempotent_replay": false,
    })))
}
