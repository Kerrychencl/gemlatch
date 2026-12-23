use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::fs::{self, Permissions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use similar::TextDiff;
use tempfile::NamedTempFile;
use tokio_util::sync::CancellationToken;

use super::args::{PatchEdit, RollbackLastArgs, SafePatchArgs};
use super::helpers::{bounded, poisoned, problem, read_text, reject_reserved_with_mode};
use super::patch_match::{MatchEditRequest, MatchOutcome, apply_edit};
use super::{AgentTools, MAX_FILE_BYTES, MUTATION_RESPONSE_BYTES, ToolError, ToolResult, ToolText};
use crate::guard::truncate_utf8;
use crate::read_output::sha256_hex;
use crate::redact::{TextKind, introduces_placeholder, text_kind_for_path};
use crate::sandbox::SandboxPath;
use crate::write_fence::{WriteFence, normalize_relative};

impl AgentTools {
    pub async fn safe_patch(&self, args: SafePatchArgs, cancel: CancellationToken) -> String {
        self.bounded_mutation_text(self.safe_patch_inner(args, cancel, false).await)
            .text
    }

    pub(super) async fn safe_patch_inner(
        &self,
        args: SafePatchArgs,
        cancel: CancellationToken,
        lead_main_repo: bool,
    ) -> ToolResult<ToolText> {
        let _operation = self.mutation.lock().await;
        self.check_mutation_with_lead(lead_main_repo)?;
        if cancel.is_cancelled() {
            return Err(problem("patch cancelled; no files changed"));
        }
        if let Some(preset) = &args.verify {
            self.executor.validate_verify(preset)?;
        }
        // No await inside preflight/commit: dropping a cancelled MCP future
        // cannot strand a partially applied batch between rename operations.
        let task_fence = if lead_main_repo && self.bound_task_id.is_none() {
            None
        } else {
            self.task_bus
                .as_ref()
                .map(|bus| match self.bound_task_id.as_deref() {
                    Some(id) => bus.write_fence_for_task(id),
                    None => bus.active_write_fence(),
                })
                .transpose()?
        };
        let mut fences = vec![&self.fence];
        if let Some(fence) = &task_fence {
            fences.push(fence);
        }
        let outcome = self.execute_patch(
            args.edits,
            PatchMode {
                dry_run: args.dry_run,
                best_effort: args.best_effort,
            },
            &fences,
            &cancel,
        )?;
        let skipped_block = format_skipped_block(&outcome.skipped, 10 * 1024);
        if args.dry_run {
            let header = if outcome.has_changes {
                "[DRY RUN]\n"
            } else {
                "[DRY RUN]\n[NO CHANGES]\n"
            };
            let verify_note = if args.verify.is_some() {
                "\n[verify skipped in dry_run]\n"
            } else {
                ""
            };
            let budget = MUTATION_RESPONSE_BYTES
                .saturating_sub(header.len() + skipped_block.len() + verify_note.len());
            return Ok(ToolText {
                text: format!(
                    "{header}{skipped_block}{}{verify_note}",
                    truncate_utf8(&outcome.diff, budget, "\n[diff truncated; narrow edits]")
                ),
                redacted: outcome.redacted,
            });
        }
        let snapshot_id = outcome.snapshot_id;
        let diff = outcome.diff;
        let mut redacted = outcome.redacted;
        let mut verify_failed = false;
        let mut suffix = String::new();
        if let Some(preset) = &args.verify {
            let cache_context = self
                .executor
                .readonly_preset_identity(preset, &[])
                .and_then(|identity| {
                    crate::verification_cache::prepare(
                        self.sandbox.root(),
                        ".",
                        preset,
                        identity.preset_version,
                        &identity.definition_fingerprint,
                        &[],
                    )
                });
            let cached = cache_context
                .as_ref()
                .and_then(crate::verification_cache::VerificationCacheContext::lookup);
            let result = match &cached {
                Some(receipt) => Ok(crate::exec::ExecResult {
                    status: crate::exec::ExecStatus::Pass,
                    exit_code: Some(0),
                    output: format!(
                        "verification cache hit; original_duration_ms={}",
                        receipt.original_duration_ms.unwrap_or(receipt.duration_ms)
                    ),
                    redacted: 0,
                    elapsed_ms: receipt.duration_ms as u128,
                }),
                None => {
                    self.executor
                        .execute(preset, &[], None, cancel.clone())
                        .await
                }
            };
            suffix.push_str(&format!("\n[VERIFY RESULT] {preset}\n"));
            match result {
                Ok(result) => {
                    redacted += result.redacted;
                    let mut rendered = result.render();
                    if let Some(context) = &cache_context {
                        let receipt = if let Some(receipt) = cached.clone() {
                            receipt
                        } else if result.passed() {
                            let receipt = context.miss_receipt(true, result.elapsed_ms as u64);
                            context.store(&receipt);
                            receipt
                        } else {
                            context.miss_receipt(false, result.elapsed_ms as u64)
                        };
                        let receipt_json = serde_json::to_string(&receipt).unwrap_or_default();
                        rendered.push_str(&format!("\n[VERIFICATION RECEIPT] {receipt_json}\n"));
                    }
                    if let Err(error) = self.ledger.lock().map_err(poisoned)?.record_verification(
                        preset,
                        result.passed(),
                        &rendered,
                    ) {
                        suffix.push_str(&format!(
                            "[LEDGER ERROR] verification ran but state was not saved: {error}\n"
                        ));
                    }
                    suffix.push_str(&rendered);
                    verify_failed = !result.passed();
                }
                Err(error) => {
                    let message = format!("[execution error] {error}");
                    if let Err(error) = self
                        .ledger
                        .lock()
                        .map_err(poisoned)?
                        .record_verification(preset, false, &message)
                    {
                        suffix.push_str(&format!("[LEDGER ERROR] {error}\n"));
                    }
                    suffix.push_str(&message);
                    verify_failed = true;
                }
            }
        }
        let guidance = match (&snapshot_id, verify_failed) {
            (Some(id), true) => format!(
                "\n[files kept; use rollback_last with snapshot_id={id} to restore this patch]\n"
            ),
            (None, true) => "\n[verification failed on unchanged files]\n".into(),
            _ => String::new(),
        };
        let header = snapshot_id.map_or_else(
            || "[NO CHANGES]\n".to_owned(),
            |id| format!("[SNAPSHOT] {id}\n"),
        );
        // Verification must remain visible even if a unified diff exceeds 32KiB.
        let (suffix, hits) = self.redactor.redact_counted(TextKind::Output, &suffix);
        redacted += hits;
        let suffix = truncate_utf8(&suffix, 20 * 1024, "\n[verification output truncated]");
        let budget = MUTATION_RESPONSE_BYTES
            .saturating_sub(header.len() + skipped_block.len() + suffix.len() + guidance.len());
        Ok(ToolText {
            text: format!(
                "{header}{skipped_block}{}{suffix}{guidance}",
                truncate_utf8(&diff, budget, "\n[diff truncated; narrow edits]")
            ),
            redacted,
        })
    }

    fn execute_patch(
        &self,
        edits: Vec<PatchEdit>,
        mode: PatchMode,
        fences: &[&WriteFence],
        cancel: &CancellationToken,
    ) -> ToolResult<PatchOutcome> {
        if edits.is_empty() {
            return Err(problem("safe_patch requires at least one edit"));
        }
        let PlanResult {
            mut files,
            skipped,
            mut redacted,
        } = if mode.best_effort {
            self.plan_best_effort(edits, fences, cancel)?
        } else {
            self.plan_strict(edits, fences, cancel)?
        };
        files.retain(|file| !file.existed || file.original != file.updated);
        let has_changes = !files.is_empty();
        if mode.dry_run {
            let (diff_output, _) = self.render_patch_diffs(&files, cancel, false)?;
            redacted += diff_output.redacted;
            return Ok(PatchOutcome {
                snapshot_id: None,
                diff: diff_output.text,
                skipped,
                redacted,
                has_changes,
            });
        }
        if files.is_empty() {
            return Ok(PatchOutcome {
                snapshot_id: None,
                diff: String::new(),
                skipped,
                redacted,
                has_changes: false,
            });
        }
        let (snapshot_id, diff_output) = self.commit_prepared_files(files, cancel)?;
        redacted += diff_output.redacted;
        Ok(PatchOutcome {
            snapshot_id: Some(snapshot_id),
            diff: diff_output.text,
            skipped,
            redacted,
            has_changes: true,
        })
    }

    fn plan_strict(
        &self,
        edits: Vec<PatchEdit>,
        fences: &[&WriteFence],
        cancel: &CancellationToken,
    ) -> ToolResult<PlanResult> {
        let mut files: Vec<PreparedFile> = Vec::new();
        let mut indices = BTreeMap::new();
        let mut redacted = 0usize;
        // Phase 1: all counts and paths are checked in memory, sequentially for
        // edits to the same file. No snapshots/temp files/ledger writes here.
        for edit in edits {
            if cancel.is_cancelled() {
                return Err(problem("patch cancelled; no files changed"));
            }
            if let Err(error) =
                self.apply_edit_to_state(edit, &mut files, &mut indices, fences, &mut redacted)
            {
                return Err(problem(error.message));
            }
        }
        Ok(PlanResult {
            files,
            skipped: Vec::new(),
            redacted,
        })
    }

    fn plan_best_effort(
        &self,
        edits: Vec<PatchEdit>,
        fences: &[&WriteFence],
        cancel: &CancellationToken,
    ) -> ToolResult<PlanResult> {
        let mut bucket_order: Vec<PathBuf> = Vec::new();
        let mut buckets: BTreeMap<PathBuf, Vec<PatchEdit>> = BTreeMap::new();
        let mut skipped = Vec::new();
        let mut redacted = 0usize;

        for edit in edits {
            if cancel.is_cancelled() {
                return Err(problem("patch cancelled; no files changed"));
            }
            match self.resolve_bucket_key(&edit.path) {
                Ok(key) => match buckets.entry(key) {
                    Entry::Vacant(slot) => {
                        bucket_order.push(slot.key().clone());
                        slot.insert(vec![edit]);
                    }
                    Entry::Occupied(mut slot) => {
                        slot.get_mut().push(edit);
                    }
                },
                Err(error) => {
                    let notice = self.format_skipped_notice(
                        &edit.path,
                        None,
                        &EditApplyError::unredacted(error),
                        &mut redacted,
                    );
                    skipped.push(notice);
                }
            }
        }

        let mut files = Vec::new();
        let mut valid_files = 0usize;
        for key in bucket_order {
            if cancel.is_cancelled() {
                return Err(problem("patch cancelled; no files changed"));
            }
            let Some(file_edits) = buckets.remove(&key) else {
                continue;
            };
            let mut local_files = Vec::new();
            let mut local_indices = BTreeMap::new();
            let mut local_hits = 0usize;
            let mut bucket_error: Option<(String, EditApplyError)> = None;
            for edit in file_edits {
                let edit_path = edit.path.clone();
                if let Err(error) = self.apply_edit_to_state(
                    edit,
                    &mut local_files,
                    &mut local_indices,
                    fences,
                    &mut local_hits,
                ) {
                    bucket_error = Some((edit_path, error));
                    break;
                }
            }
            redacted += local_hits;
            match bucket_error {
                None => {
                    valid_files += local_files.len();
                    files.extend(local_files);
                }
                Some((edit_path, error)) => {
                    let notice = self.format_skipped_notice(
                        &edit_path,
                        Some(&key),
                        &error,
                        &mut redacted,
                    );
                    skipped.push(notice);
                }
            }
        }

        if valid_files == 0 {
            return Err(problem(format!(
                "all edits failed; no files changed\n{}",
                skipped.join("\n")
            )));
        }
        Ok(PlanResult {
            files,
            skipped,
            redacted,
        })
    }

    fn resolve_bucket_key(&self, input: &str) -> ToolResult<PathBuf> {
        let unrestricted = self.sandbox.is_unrestricted();
        reject_reserved_with_mode(Path::new(input), unrestricted)?;
        Ok(self.sandbox.resolve_for_write(input)?)
    }

    fn format_skipped_notice(
        &self,
        raw_path: &str,
        resolved: Option<&Path>,
        error: &EditApplyError,
        redacted_hits: &mut usize,
    ) -> String {
        let display = resolved.map_or_else(|| raw_path.to_owned(), |path| self.relative(path));
        let already_prefixed = error.message.starts_with(&format!("{display}: "))
            || error.message.starts_with(&format!("[CONFLICT] {display}: "));
        let raw_notice = if already_prefixed {
            format!("[SKIPPED EDIT] {}", error.message)
        } else {
            format!("[SKIPPED EDIT] {display}: {}", error.message)
        };
        if error.redacted {
            raw_notice
        } else {
            let kind = resolved.map_or_else(
                || text_kind_for_path(Path::new(raw_path)),
                text_kind_for_path,
            );
            let (safe, hits) = self.redactor.redact_counted(kind, &raw_notice);
            *redacted_hits += hits;
            safe
        }
    }

    fn apply_edit_to_state(
        &self,
        edit: PatchEdit,
        files: &mut Vec<PreparedFile>,
        indices: &mut BTreeMap<PathBuf, usize>,
        fences: &[&WriteFence],
        redacted_hits: &mut usize,
    ) -> Result<(), EditApplyError> {
        validate_edit_params(&edit).map_err(EditApplyError::unredacted)?;
        if edit.create {
            let path = self
                .resolve_path_for_create(&edit.path)
                .map_err(EditApplyError::unredacted)?;
            self.check_write_fence(&path, fences)
                .map_err(EditApplyError::unredacted)?;
            let relative = self.relative(&path);
            if indices.contains_key(&path) {
                return Err(EditApplyError::unredacted_msg(format!(
                    "{relative}: file already staged for creation"
                )));
            }
            let index = files.len();
            files.push(PreparedFile {
                path: path.clone(),
                relative,
                original: String::new(),
                updated: edit.new_str,
                permissions: None,
                existed: false,
            });
            indices.insert(path, index);
            return Ok(());
        }

        let path = {
            let unrestricted = self.sandbox.is_unrestricted();
            reject_reserved_with_mode(Path::new(&edit.path), unrestricted)
                .map_err(EditApplyError::unredacted)?;
            let candidate = self
                .sandbox
                .resolve_for_write(&edit.path)
                .map_err(|error| EditApplyError::unredacted_msg(error.to_string()))?;
            if indices.contains_key(&candidate) {
                candidate
            } else {
                self.resolve_path(&edit.path)
                    .map_err(EditApplyError::unredacted)?
            }
        };
        self.check_write_fence(&path, fences)
            .map_err(EditApplyError::unredacted)?;
        let index = match indices.get(&path).copied() {
            Some(index) => index,
            None => {
                let original = read_text(&path).map_err(EditApplyError::unredacted)?;
                let permissions = fs::metadata(&path)
                    .map_err(|error| EditApplyError::unredacted_msg(error.to_string()))?
                    .permissions();
                let index = files.len();
                files.push(PreparedFile {
                    path: path.clone(),
                    relative: self.relative(&path),
                    updated: original.clone(),
                    original,
                    permissions: Some(permissions),
                    existed: true,
                });
                indices.insert(path, index);
                index
            }
        };
        let file = &mut files[index];
        if let Some(expected) = &edit.expected_sha256 {
            let actual = sha256_hex(file.original.as_bytes());
            if !actual.starts_with(&expected.to_ascii_lowercase()) {
                return Err(EditApplyError::unredacted_msg(format!(
                    "[CONFLICT] {}: file changed since read (expected {expected}, actual {actual}); re-read before patching",
                    file.relative
                )));
            }
        }
        let expected = edit.expect.unwrap_or(1);
        match apply_edit(&MatchEditRequest {
            content: &file.updated,
            old_str: &edit.old_str,
            new_str: &edit.new_str,
            expect: expected,
            start_line: edit.start_line,
            end_line: edit.end_line,
            max_file_bytes: MAX_FILE_BYTES,
            relative: &file.relative,
            text_kind: text_kind_for_path(&file.path),
            redactor: &self.redactor,
        }) {
            MatchOutcome::Applied(updated) => {
                file.updated = updated;
                Ok(())
            }
            MatchOutcome::Mismatch {
                message,
                redacted_hits: hits,
            } => {
                *redacted_hits += hits;
                Err(EditApplyError {
                    message,
                    redacted: true,
                })
            }
            MatchOutcome::TooLarge => Err(EditApplyError::unredacted_msg(
                "patched file exceeds 8MiB safety limit; no files changed".to_owned(),
            )),
        }
    }

    fn render_patch_diffs(
        &self,
        files: &[PreparedFile],
        cancel: &CancellationToken,
        include_records: bool,
    ) -> ToolResult<(ToolText, Vec<(String, String)>)> {
        let mut response = ToolText {
            text: String::new(),
            redacted: 0,
        };
        let mut records = Vec::with_capacity(if include_records { files.len() } else { 0 });
        for (index, file) in files.iter().enumerate() {
            if cancel.is_cancelled() {
                return Err(problem("patch cancelled; no files changed"));
            }
            let keep =
                include_records && index >= files.len().saturating_sub(crate::state::RECENT_LIMIT);
            let mut record = String::new();
            if keep || response.text.len() <= MUTATION_RESPONSE_BYTES {
                let (old_text, old_header) = if file.existed {
                    (file.original.as_str(), format!("a/{}", file.relative))
                } else {
                    ("", "/dev/null".to_owned())
                };
                let diff = TextDiff::from_lines(old_text, &file.updated)
                    .unified_diff()
                    .context_radius(3)
                    .header(&old_header, &format!("b/{}", file.relative))
                    .to_string();
                // Redact complete files before clipping to preserve multi-line matches.
                let (diff, hits) = self.redactor.redact_diff(&diff);
                response.redacted += hits;
                if response.text.len() <= MUTATION_RESPONSE_BYTES {
                    if index != 0 {
                        response.text.push('\n');
                    }
                    response.text.push_str(&truncate_utf8(
                        &diff,
                        MUTATION_RESPONSE_BYTES + 1,
                        "\n[diff truncated]",
                    ));
                }
                if keep {
                    record = truncate_utf8(&diff, 32768, "\n[diff truncated]");
                }
            }
            if include_records {
                records.push((file.relative.clone(), record));
            }
        }
        Ok((response, records))
    }

    fn commit_prepared_files(
        &self,
        files: Vec<PreparedFile>,
        cancel: &CancellationToken,
    ) -> ToolResult<(String, ToolText)> {
        ensure_unchanged(&self.sandbox, &files)?;
        if cancel.is_cancelled() {
            return Err(problem("patch cancelled; no files changed"));
        }
        let paths = files
            .iter()
            .map(|file| file.path.clone())
            .collect::<Vec<_>>();
        let mut staged = Vec::with_capacity(files.len());
        for file in &files {
            if !file.existed {
                let parent = file.path.parent().ok_or_else(|| {
                    problem(format!("missing parent directory for {}", file.relative))
                })?;
                fs::create_dir_all(parent)?;
                if self.sandbox.resolve_for_write(&file.path)? != file.path {
                    return Err(problem(format!(
                        "{} parent changed to unsafe path during staging",
                        file.relative
                    )));
                }
            }
            staged.push(stage_text(
                &file.path,
                &file.updated,
                file.permissions.as_ref(),
            )?);
        }
        let (response, records) = self.render_patch_diffs(&files, cancel, true)?;
        ensure_unchanged(&self.sandbox, &files)?;
        let mut transaction = self.snapshots.begin_patch(&paths, &staged)?;
        let snapshot_id = transaction.id().to_owned();
        if let Err(error) = ensure_unchanged(&self.sandbox, &files) {
            return Err(compensate(transaction, 0, error));
        }
        for (index, (file, temporary)) in files.iter().zip(staged).enumerate() {
            let write_result = (|| -> ToolResult<()> {
                if cancel.is_cancelled() {
                    return Err(problem("patch cancelled"));
                }
                transaction.before_write(index)?;
                if file.existed {
                    if !file.matches_original(&self.sandbox)? {
                        return Err(problem(format!(
                            "{} changed externally during commit",
                            file.relative
                        )));
                    }
                    temporary.persist(&file.path).map_err(|error| error.error)?;
                } else {
                    if self.sandbox.resolve_for_write(&file.path)? != file.path {
                        return Err(problem(format!(
                            "{} changed externally during commit",
                            file.relative
                        )));
                    }
                    match fs::symlink_metadata(&file.path) {
                        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                        Ok(_) => {
                            return Err(problem(format!(
                                "{} created externally during commit",
                                file.relative
                            )));
                        }
                        Err(error) => return Err(error.into()),
                    }
                    temporary
                        .persist_noclobber(&file.path)
                        .map_err(|error| error.error)?;
                }
                Ok(())
            })();
            if let Err(error) = write_result {
                return Err(compensate(transaction, index, error));
            }
        }
        let mut ledger = match self.ledger.lock() {
            Ok(ledger) => ledger,
            Err(error) => return Err(compensate(transaction, files.len(), poisoned(error).into())),
        };
        let previous = ledger.data().clone();
        if let Err(error) = ledger.record_edits(&records, &snapshot_id) {
            return Err(compensate(transaction, files.len(), Box::new(error)));
        }
        if let Err(error) = transaction.commit() {
            if let Err(ledger_error) = ledger.commit(previous) {
                return Err(compensate(
                    transaction,
                    files.len(),
                    problem(format!("{error}; ledger recovery failed: {ledger_error}")),
                ));
            }
            return Err(compensate(transaction, files.len(), Box::new(error)));
        }
        Ok((snapshot_id, response))
    }

    fn check_write_fence(&self, path: &Path, fences: &[&WriteFence]) -> ToolResult<()> {
        if self.confine_writes_to_root && path.strip_prefix(self.sandbox.root()).is_err() {
            return Err(problem(
                "isolated workspace confines writes to the task worktree root",
            ));
        }
        if fences.iter().all(|fence| fence.is_empty()) {
            return Ok(());
        }
        let relative = path
            .strip_prefix(self.sandbox.root())
            .map_err(|_| problem("safe_patch write fence requires a workspace-relative target"))?;
        WriteFence::check_layers(&normalize_relative(relative), fences).map_err(|error| {
            problem(format!(
                "{}: {error}; no files changed",
                self.relative(path)
            ))
        })
    }

    pub async fn rollback_last(&self, args: RollbackLastArgs) -> String {
        self.rollback_last_with_lead(args, false).await
    }

    pub(super) async fn rollback_last_with_lead(
        &self,
        args: RollbackLastArgs,
        lead_main_repo: bool,
    ) -> String {
        let output = self.rollback_last_inner(args, lead_main_repo).await;
        let output = output.map(|text| self.redactor.redact(TextKind::Source, &text));
        bounded(output)
    }

    pub(super) async fn rollback_last_inner(
        &self,
        args: RollbackLastArgs,
        lead_main_repo: bool,
    ) -> ToolResult<String> {
        let _operation = self.mutation.lock().await;
        self.check_mutation_for_restore_with_lead(lead_main_repo)?;
        let id = match args.snapshot_id {
            Some(id) => id,
            None => self.snapshots.most_recent_id()?,
        };
        // Persist invalidation before the first possible filesystem change. Even a
        // compensated failure or interrupted operation must not leave a green check.
        self.ledger
            .lock()
            .map_err(poisoned)?
            .record_edits(&[], &id)?;
        let report = self.snapshots.restore_snapshot_detailed(Some(&id))?;
        if report.status != "restored" {
            let mut receipt = serde_json::to_value(&report)?;
            let total_files = report.files.len();
            // Keep a valid JSON receipt even for large restores. The durable
            // journal carries the full list and is named before the inline list.
            while serde_json::to_vec(&receipt)?.len() > 24 * 1024 {
                let files = receipt["files"].as_array_mut().expect("restore files");
                if files.is_empty() {
                    break;
                }
                files.truncate(files.len() / 2);
            }
            receipt["total_files"] = serde_json::json!(total_files);
            receipt["files_truncated"] = serde_json::json!(
                receipt["files"].as_array().expect("restore files").len() < total_files
            );
            return Err(problem(format!(
                "[RESTORE {}] {}\n{}",
                report.status.to_uppercase(),
                id,
                serde_json::to_string(&receipt)?
            )));
        }
        if let Err(error) = self.ledger.lock().map_err(poisoned)?.record_rollback(&id) {
            return Ok(format!(
                "[RESTORED] {id}\n[LEDGER ERROR] files restored, state not saved: {error}"
            ));
        }
        Ok(format!(
            "[RESTORED] {id}\nprevious check is stale; run cargo_check to revalidate"
        ))
    }
}

#[derive(Clone, Copy)]
struct PatchMode {
    dry_run: bool,
    best_effort: bool,
}

struct PlanResult {
    files: Vec<PreparedFile>,
    skipped: Vec<String>,
    redacted: usize,
}

struct PatchOutcome {
    snapshot_id: Option<String>,
    diff: String,
    skipped: Vec<String>,
    redacted: usize,
    has_changes: bool,
}

struct EditApplyError {
    message: String,
    redacted: bool,
}

impl EditApplyError {
    fn unredacted(error: ToolError) -> Self {
        Self {
            message: error.to_string(),
            redacted: false,
        }
    }

    fn unredacted_msg(message: String) -> Self {
        Self {
            message,
            redacted: false,
        }
    }
}

fn validate_edit_params(edit: &PatchEdit) -> ToolResult<()> {
    if introduces_placeholder(&edit.old_str, &edit.new_str) {
        return Err(problem(
            "safe_patch cannot write back redaction placeholders; no files changed",
        ));
    }
    if let Some(expected) = &edit.expected_sha256 {
        if edit.create {
            return Err(problem(
                "expected_sha256 cannot be combined with create=true",
            ));
        }
        if !(8..=64).contains(&expected.len())
            || !expected.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return Err(problem(
                "expected_sha256 must be an 8–64 digit hexadecimal prefix",
            ));
        }
    }
    if edit.create {
        if !edit.old_str.is_empty() {
            return Err(problem("create=true requires empty old_str"));
        }
        if edit.expect.is_some() {
            return Err(problem("expect cannot be combined with create=true"));
        }
        if edit.start_line.is_some() || edit.end_line.is_some() {
            return Err(problem(
                "start_line/end_line cannot be combined with create=true",
            ));
        }
        if edit.new_str.len() as u64 > MAX_FILE_BYTES {
            return Err(problem(
                "patched file exceeds 8MiB safety limit; no files changed",
            ));
        }
        return Ok(());
    }
    if edit.old_str.is_empty() {
        return Err(problem("old_str must not be empty"));
    }
    if edit.start_line == Some(0) || edit.end_line == Some(0) {
        return Err(problem("start_line and end_line are 1-based"));
    }
    if let (Some(start), Some(end)) = (edit.start_line, edit.end_line)
        && start > end
    {
        return Err(problem(format!(
            "invalid line range: start_line ({start}) > end_line ({end})"
        )));
    }
    Ok(())
}

fn format_skipped_block(skipped: &[String], max_bytes: usize) -> String {
    if skipped.is_empty() {
        return String::new();
    }
    let joined = format!("{}\n", skipped.join("\n"));
    truncate_utf8(&joined, max_bytes, "\n[skipped edit notices truncated]\n")
}

struct PreparedFile {
    path: PathBuf,
    relative: String,
    original: String,
    updated: String,
    permissions: Option<Permissions>,
    existed: bool,
}

impl PreparedFile {
    fn matches_original(&self, sandbox: &SandboxPath) -> ToolResult<bool> {
        Ok(sandbox.resolve_existing_in_root(&self.path)? == self.path
            && Some(fs::metadata(&self.path)?.permissions()) == self.permissions
            && fs::read(&self.path)? == self.original.as_bytes())
    }
}

fn ensure_unchanged(sandbox: &SandboxPath, files: &[PreparedFile]) -> ToolResult<()> {
    for file in files {
        if file.existed {
            if !file.matches_original(sandbox)? {
                return Err(problem(format!(
                    "{} changed externally; no files changed",
                    file.relative
                )));
            }
        } else {
            if sandbox.resolve_for_write(&file.path)? != file.path {
                return Err(problem(format!(
                    "{} changed externally; no files changed",
                    file.relative
                )));
            }
            match fs::symlink_metadata(&file.path) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Ok(_) => {
                    return Err(problem(format!(
                        "{} created externally; no files changed",
                        file.relative
                    )));
                }
                Err(error) => return Err(error.into()),
            }
        }
    }
    Ok(())
}

fn stage_text(
    path: &Path,
    text: &str,
    permissions: Option<&Permissions>,
) -> io::Result<NamedTempFile> {
    let mut temporary = tempfile::Builder::new()
        .prefix(".gemlatch-stage-")
        .tempfile_in(
            path.parent()
                .ok_or_else(|| io::Error::other("missing file parent"))?,
        )?;
    temporary.write_all(text.as_bytes())?;
    if let Some(permissions) = permissions {
        temporary.as_file().set_permissions(permissions.clone())?;
    }
    temporary.as_file().sync_all()?;
    Ok(temporary)
}

fn compensate(
    transaction: crate::snapshot::PatchTransaction<'_>,
    written: usize,
    cause: ToolError,
) -> ToolError {
    let id = transaction.id().to_owned();
    let detail = match transaction.abort(written) {
        Ok(report) if !report.pending => "all applied writes restored".to_owned(),
        Ok(report) => format!(
            "RECOVERY REQUIRED: {} (see {})",
            report.error.unwrap_or_default(),
            report.journal_path.display()
        ),
        Err(error) => format!("RECOVERY REQUIRED: {error}"),
    };
    problem(format!("commit failed: {cause}; {detail}; snapshot: {id}"))
}
