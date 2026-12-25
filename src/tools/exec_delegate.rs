use tokio_util::sync::CancellationToken;

use super::args::{GetPendingTaskArgs, ReportTaskDoneArgs, ScopedExecArgs, ShellExecArgs};
use super::helpers::{poisoned, problem, tail_utf8};
use super::{AgentTools, ToolResult, ToolText};
use crate::redact::{PLACEHOLDER_PREFIX, TextKind, text_kind_for_command};
use crate::shell::Shell;
use crate::state::CommandRecord;
use crate::task_bus::{
    AcceptanceCommandResult, AcceptanceRecordInput, ReportStatus, ReportSubmission, TaskStatus,
    TaskTemplate, result_delimiters,
};

impl AgentTools {
    pub fn get_pending_task(&self, args: GetPendingTaskArgs) -> String {
        if !self.enable_delegate {
            return "[ERROR] delegate tools are disabled; restart with --enable-delegate or set enable_delegate = true".to_owned();
        }
        self.json_response(self.get_pending_task_inner(args), Some(self.response_bytes))
    }

    pub(super) fn get_pending_task_inner(&self, args: GetPendingTaskArgs) -> ToolResult<String> {
        if let Some(bound) = self.bound_task_id.as_deref()
            && args.task_id.as_deref() != Some(bound)
        {
            return Err(problem(format!("tool context is bound to task '{bound}'")));
        }
        let bus = self
            .task_bus
            .as_ref()
            .ok_or_else(|| problem("delegate task bus is not enabled"))?;
        let Some(response) = bus.claim_prepared(args.task_id.as_deref(), |task| {
            self.task_payload(task, true)
        })?
        else {
            return Ok(serde_json::json!({
                "has_task": false,
                "message": "No pending delegated task."
            })
            .to_string());
        };
        Ok(response)
    }

    pub fn task_payload(
        &self,
        task: &crate::task_bus::TaskRecord,
        include_context: bool,
    ) -> Result<String, crate::task_bus::TaskBusError> {
        let read_only = task.template.is_some_and(TaskTemplate::is_read_only);
        let mut template_instructions = task.template.map(|t| t.instructions().to_owned());
        if let (Some(instructions), Some(nonce)) = (&mut template_instructions, &task.nonce) {
            let (open, close) = result_delimiters(nonce);
            instructions.push_str(&format!(
                "\nWrap the structured result in your final assistant message with the exact delimiters below. Put each delimiter on its own line.\n{open}\n{close}"
            ));
        }
        let mut protocol_parts = vec![if read_only {
            "Use only read-only tools and return the result in your final assistant message."
                .to_owned()
        } else {
            "Explore with read-only tools first, batch edits into minimal safe_patch calls with verify, and call report_task_done when finished.".to_owned()
        }];
        if let Some(instr) = &template_instructions {
            protocol_parts.push(instr.clone());
        }
        if task.require_task_id {
            protocol_parts.push(format!(
                "SWARM MODE: Pass task_id=\"{}\" in EVERY tool call (workspace_snapshot, code_outline, code_search, batch_read, git_diff, safe_patch, scoped_exec, shell_exec, rollback_last, read_image, report_task_done). Calls missing or mismatching task_id are rejected.",
                task.task_id
            ));
        }
        let acceptance_gate_notice = if !read_only && !task.acceptance_commands.is_empty() {
            let notice = "ACCEPTANCE GATE: report_task_done(status=\"completed\") runs acceptance_commands once per acceptance_attempt (default 1). After fixing a failure, pass next_acceptance_attempt as acceptance_attempt. Repeating a round returns the recorded result. Exhausting the limit ends the task.".to_owned();
            protocol_parts.push(notice.clone());
            Some(notice)
        } else {
            None
        };
        let mut payload = serde_json::json!({
            "has_task": true,
            "task_id": task.task_id,
            "mode": task.mode,
            "template": task.template,
            "template_instructions": template_instructions,
            "prompt": task.prompt,
            "prompt_truncated_bytes": task.prompt_truncated_bytes,
            "constraints": task.constraints,
            "acceptance_criteria": task.acceptance_criteria,
            "acceptance_commands": task.acceptance_commands,
            "acceptance_cwd": task.acceptance_cwd,
            "acceptance_timeout_sec": task.acceptance_timeout_sec,
            "max_acceptance_retries": task.max_acceptance_retries,
            "acceptance_attempts": task.acceptance_attempts,
            "acceptance_pending": task.acceptance_pending,
            "acceptance_gate_notice": acceptance_gate_notice,
            "context_files": task.context_files,
            "allowed_write_globs": task.allowed_write_globs,
            "forbidden_paths": task.forbidden_paths,
            "isolation_branch": task.isolation_branch,
            "review_feedback": task.review_feedback,
            "base_head": task.base_head,
            "protocol_reminder": protocol_parts.join("\n")
        });
        if let Some(nonce) = &task.nonce {
            payload["nonce"] = serde_json::Value::String(nonce.clone());
        }
        let mut count = task.prompt_redactions;
        for field in [
            "prompt",
            "constraints",
            "acceptance_criteria",
            "acceptance_cwd",
            "context_files",
            "review_feedback",
        ] {
            count += self.redactor.redact_value(&mut payload[field]);
        }
        if let Some(commands) = payload["acceptance_commands"].as_array_mut() {
            for command in commands {
                if let Some(raw) = command.as_str() {
                    let (safe, hits) = self
                        .redactor
                        .redact_counted(text_kind_for_command(raw), raw);
                    *command = safe.into();
                    count += hits;
                }
            }
        }
        let response = json_with_count(payload.clone(), count);
        if response.len() > self.response_bytes {
            return Err(crate::task_bus::TaskBusError::InvalidInput(format!(
                "task response exceeds the configured budget ({} bytes required, {} available); shorten the task or increase max_response_bytes",
                response.len(),
                self.response_bytes
            )));
        }
        if !include_context {
            return Ok(response);
        }
        let context_budget = context_files_budget(self.response_bytes);
        let response_limit = self
            .response_bytes
            .min(response.len().saturating_add(context_budget));
        payload["context_budget_bytes"] = serde_json::json!(context_budget);
        payload["auto_context"] = serde_json::json!(task.auto_context);
        let mut requested = task
            .context_files
            .iter()
            .cloned()
            .map(|raw| (raw, None))
            .collect::<Vec<_>>();
        let parsed_explicit = task
            .context_files
            .iter()
            .filter_map(|raw| crate::context_files::parse_context_anchor(raw).ok())
            .collect::<Vec<_>>();
        if task.auto_context {
            let root = self.sandbox.root().to_path_buf();
            let explicit_paths = parsed_explicit
                .iter()
                .map(|anchor| anchor.path.clone())
                .collect::<std::collections::BTreeSet<_>>();
            for (path, reason) in
                crate::context_files::suggest_auto_context_paths(&parsed_explicit, |relative| {
                    root.join(relative).is_file()
                })
            {
                if !explicit_paths.contains(&path) {
                    requested.push((path, Some(reason)));
                }
            }
        }
        let mut context = Vec::<serde_json::Value>::new();
        let mut delivered = Vec::new();
        let mut omitted = Vec::<serde_json::Value>::new();
        for (index, (raw, auto_reason)) in requested.into_iter().enumerate() {
            let safe_anchor = self.redactor.redact(TextKind::Source, &raw);
            if index >= 32 {
                omitted.push(serde_json::json!({
                    "index": index,
                    "path": safe_anchor,
                    "reason": "item_limit"
                }));
                continue;
            }
            let anchor = match crate::context_files::parse_context_anchor(&raw) {
                Ok(anchor) => anchor,
                Err(error) => {
                    omitted.push(serde_json::json!({
                        "index": index,
                        "path": safe_anchor,
                        "reason": format!("invalid_anchor: {error}")
                    }));
                    continue;
                }
            };
            let resolved = match self.resolve_read_path(&anchor.path) {
                Ok(resolved) if resolved.path.is_file() => resolved,
                Ok(_) => {
                    omitted.push(serde_json::json!({
                        "index": index,
                        "path": safe_anchor,
                        "reason": "not_a_regular_file"
                    }));
                    continue;
                }
                Err(_) => {
                    omitted.push(serde_json::json!({
                        "index": index,
                        "path": safe_anchor,
                        "reason": "missing_or_unavailable"
                    }));
                    continue;
                }
            };
            let raw_text = match super::helpers::read_text(&resolved.path) {
                Ok(text) => text,
                Err(_) => {
                    omitted.push(serde_json::json!({
                        "index": index,
                        "path": safe_anchor,
                        "reason": "unreadable"
                    }));
                    continue;
                }
            };
            let (safe_text, hits) = self
                .redactor
                .redact_counted(crate::redact::text_kind_for_path(&resolved.path), &raw_text);
            let lines = safe_text.lines().collect::<Vec<_>>();
            let total_lines = lines.len();
            if total_lines == 0 {
                omitted.push(serde_json::json!({
                    "index": index,
                    "path": safe_anchor,
                    "reason": "empty_file"
                }));
                continue;
            }
            let (start, mut end, reason, selection_truncated) =
                if let (Some(start), Some(end)) = (anchor.start_line, anchor.end_line) {
                    if start > total_lines {
                        omitted.push(serde_json::json!({
                            "index": index,
                            "path": safe_anchor,
                            "reason": "range_out_of_bounds"
                        }));
                        continue;
                    }
                    (start, end.min(total_lines), "explicit_range", false)
                } else if let Some(symbol) = &anchor.symbol {
                    let Some(symbols) = crate::symbols::extract(&resolved.path, &raw_text) else {
                        omitted.push(serde_json::json!({
                            "index": index,
                            "path": safe_anchor,
                            "reason": "symbols_unsupported"
                        }));
                        continue;
                    };
                    let found = match crate::context_files::unique_symbol(&symbols, symbol) {
                        Ok(found) => found,
                        Err(reason) => {
                            omitted.push(serde_json::json!({
                                "index": index,
                                "path": safe_anchor,
                                "reason": reason
                            }));
                            continue;
                        }
                    };
                    (
                        found.lines.0,
                        found.lines.1.min(total_lines),
                        "symbol_anchor",
                        false,
                    )
                } else {
                    (
                        1,
                        total_lines.min(200),
                        auto_reason.unwrap_or("explicit_path"),
                        total_lines > 200,
                    )
                };
            if start == 0 || end < start {
                omitted.push(serde_json::json!({
                    "index": index,
                    "path": safe_anchor,
                    "reason": "invalid_range"
                }));
                continue;
            }
            let digest = crate::read_output::sha256_hex(raw_text.as_bytes());
            let safe_path = self
                .redactor
                .redact(TextKind::Source, &resolved.display_path);
            let make_section = |end_line: usize, truncated: bool| {
                let mut section = serde_json::json!({
                    "path": safe_path,
                    "start_line": start,
                    "end_line": end_line,
                    "sha256_prefix": &digest[..16],
                    "text": lines[start - 1..end_line].join("\n"),
                    "reason": reason,
                });
                if truncated {
                    section["truncated"] = serde_json::json!(true);
                    section["next_start_line"] = serde_json::json!(end_line + 1);
                } else if selection_truncated {
                    section["file_truncated"] = serde_json::json!(true);
                }
                section
            };
            let fits = |trial: &[serde_json::Value], payload: &mut serde_json::Value| {
                payload["context"] = serde_json::json!(trial);
                json_with_count(payload.clone(), count + hits).len() <= response_limit
            };
            let mut chosen = None;
            let mut trial = context.clone();
            trial.push(make_section(end, false));
            if fits(&trial, &mut payload) {
                chosen = Some((end, false));
            } else {
                let mut low = start;
                let mut high = end.saturating_sub(1);
                while low <= high {
                    let middle = low + (high - low) / 2;
                    let mut candidate_context = context.clone();
                    candidate_context.push(make_section(middle, true));
                    if fits(&candidate_context, &mut payload) {
                        chosen = Some((middle, true));
                        low = middle.saturating_add(1);
                    } else if middle == 0 {
                        break;
                    } else {
                        high = middle - 1;
                    }
                }
            }
            payload["context"] = serde_json::json!(context);
            if let Some((chosen_end, truncated)) = chosen {
                end = chosen_end;
                context.push(make_section(end, truncated));
                delivered.push((index, safe_anchor, hits));
                count += hits;
                payload["context"] = serde_json::json!(context);
            } else {
                omitted.push(serde_json::json!({
                    "index": index,
                    "path": safe_anchor,
                    "reason": "budget"
                }));
            }
        }
        // Diagnostics are optional and may be larger than all delivered source
        // snippets. Keep the first explicit snippets before detailed omissions,
        // and never let diagnostics replace the task receipt with a budget error.
        let mut omitted_count = omitted.len();
        omitted.truncate(32);
        loop {
            let object = payload.as_object_mut().expect("task payload is an object");
            if omitted.is_empty() {
                object.remove("context_omitted");
            } else {
                object.insert("context_omitted".into(), serde_json::json!(omitted));
            }
            if omitted_count > omitted.len() {
                object.insert(
                    "context_omitted_count".into(),
                    serde_json::json!(omitted_count),
                );
            }
            if context.is_empty() {
                object.remove("context");
            } else {
                object.insert("context".into(), serde_json::json!(context));
            }
            let candidate = json_with_count(payload.clone(), count);
            if candidate.len() <= response_limit {
                return Ok(candidate);
            }
            if omitted.pop().is_some() {
                continue;
            }
            let Some((index, path, hits)) = delivered.pop() else {
                // With no room for optional metadata, the original bounded
                // receipt still claims the task and supplies its instructions.
                return Ok(response);
            };
            context.pop();
            count = count.saturating_sub(hits);
            omitted_count += 1;
            omitted.push(serde_json::json!({
                "index": index,
                "path": path,
                "reason": "budget"
            }));
        }
    }

    pub async fn report_task_done(
        &self,
        args: ReportTaskDoneArgs,
        cancel: CancellationToken,
    ) -> String {
        if !self.enable_delegate {
            return "[ERROR] delegate tools are disabled; restart with --enable-delegate or set enable_delegate = true".to_owned();
        }
        self.json_response(
            self.report_task_done_inner(args, cancel).await,
            Some(super::MUTATION_RESPONSE_BYTES),
        )
    }

    pub(super) async fn report_task_done_inner(
        &self,
        args: ReportTaskDoneArgs,
        cancel: CancellationToken,
    ) -> ToolResult<String> {
        if let Some(bound) = self.bound_task_id.as_deref()
            && args.task_id != bound
        {
            return Err(problem(format!("tool context is bound to task '{bound}'")));
        }
        let bus = self
            .task_bus
            .as_ref()
            .ok_or_else(|| problem("delegate task bus is not enabled"))?;
        let task = bus.get_task(&args.task_id)?.task;
        let mut redacted = 0;
        let mut sanitized = serde_json::json!({
            "summary": args.summary,
            "changed_files": args.changed_files,
            "verification": args.verification,
            "blockers": args.blockers,
            "questions": args.questions,
            "risk_points": args.risk_points,
        });
        redacted += self.redactor.redact_value(&mut sanitized);
        if crate::budgets::encode_json(&sanitized, crate::budgets::TASK_INPUT_BYTES).is_err() {
            return Err(problem(
                "task report exceeds 1 MiB after encoding; shorten the report",
            ));
        }
        let args = ReportTaskDoneArgs {
            task_id: args.task_id,
            acceptance_attempt: args.acceptance_attempt,
            status: args.status,
            summary: serde_json::from_value(sanitized["summary"].take())?,
            changed_files: serde_json::from_value(sanitized["changed_files"].take())?,
            verification: serde_json::from_value(sanitized["verification"].take())?,
            blockers: serde_json::from_value(sanitized["blockers"].take())?,
            questions: serde_json::from_value(sanitized["questions"].take())?,
            risk_points: serde_json::from_value(sanitized["risk_points"].take())?,
        };
        if task.template.is_some_and(TaskTemplate::is_read_only) {
            return Err(problem(
                "Use the final response format from get_pending_task for this read-only task.",
            ));
        }
        if args.status == ReportStatus::Completed {
            if !task.acceptance_commands.is_empty() {
                let _operation = tokio::select! {
                    _ = cancel.cancelled() => return Err(problem("execution was cancelled")),
                    operation = self.mutation.lock() => operation,
                };
                let task = bus.get_task(&args.task_id)?.task;
                let attempt = args.acceptance_attempt.unwrap_or(1);
                if let Some(previous) = task
                    .acceptance_history
                    .iter()
                    .find(|a| a.attempt == attempt)
                {
                    if !previous.passed {
                        return Ok(acceptance_failure(&task, previous, redacted));
                    }
                    return Ok(acceptance_success(&task, redacted));
                }
                if task.status.is_terminal() {
                    return Err(problem(format!(
                        "task {} is already finalized with status {:?}",
                        task.task_id, task.status
                    )));
                }
                self.check_mutation()?;
                let cwd = if let Some(ref dir) = task.acceptance_cwd {
                    Some(crate::shell::resolve_cwd_with_sandbox(
                        &self.sandbox,
                        Some(dir),
                    )?)
                } else {
                    None
                };
                let timeout_ms = task
                    .acceptance_timeout_sec
                    .clamp(1, 600)
                    .saturating_mul(1000);
                if task
                    .acceptance_commands
                    .iter()
                    .any(|cmd| cmd.contains(PLACEHOLDER_PREFIX))
                {
                    return Err(problem(
                        "acceptance command contains a redaction placeholder; submit a new task using environment references",
                    ));
                }
                let _acceptance = bus.begin_acceptance(&task.task_id, attempt)?;
                let gate_started = std::time::Instant::now();
                let mut results = Vec::with_capacity(task.acceptance_commands.len());
                for cmd in &task.acceptance_commands {
                    if cancel.is_cancelled() {
                        return Err(problem("execution was cancelled"));
                    }
                    let cmd_started = std::time::Instant::now();
                    let kind = text_kind_for_command(cmd);
                    let preset_request = if cmd.trim_start().starts_with("preset:") {
                        crate::delegate::parse_preset_acceptance_command(cmd).ok()
                    } else {
                        None
                    };
                    let cache_context = preset_request.as_ref().and_then(|(name, args)| {
                        let cwd_relative = match cwd.as_deref() {
                            Some(path) => {
                                // Never reuse a root receipt for validation that
                                // actually runs from an external allowed alias.
                                let relative = path.strip_prefix(self.sandbox.root()).ok()?;
                                if relative.as_os_str().is_empty() {
                                    ".".to_owned()
                                } else {
                                    relative.to_string_lossy().replace('\\', "/")
                                }
                            }
                            None => ".".to_owned(),
                        };
                        self.executor
                            .readonly_preset_identity(name, args)
                            .and_then(|identity| {
                                crate::verification_cache::prepare(
                                    self.sandbox.root(),
                                    &cwd_relative,
                                    name,
                                    identity.preset_version,
                                    &identity.definition_fingerprint,
                                    args,
                                )
                            })
                    });
                    let cached = cache_context
                        .as_ref()
                        .and_then(crate::verification_cache::VerificationCacheContext::lookup);
                    let mut res = if let Some(receipt) = cached {
                        AcceptanceCommandResult {
                            command: cmd.clone(),
                            passed: receipt.passed,
                            exit_code: Some(0),
                            timed_out: false,
                            duration_ms: receipt.duration_ms,
                            output_tail: format!(
                                "verification cache hit; original_duration_ms={}",
                                receipt.original_duration_ms.unwrap_or(receipt.duration_ms)
                            ),
                            verification: Some(receipt),
                        }
                    } else if cmd.trim_start().starts_with("preset:") {
                        match preset_request.clone() {
                            Some((preset_name, preset_args)) => {
                                match self
                                    .executor
                                    .execute_with_override(
                                        &preset_name,
                                        &preset_args,
                                        cwd.as_deref(),
                                        timeout_ms,
                                        cancel.clone(),
                                    )
                                    .await
                                {
                                    Ok(exec_res) => AcceptanceCommandResult {
                                        command: cmd.clone(),
                                        passed: exec_res.passed(),
                                        exit_code: exec_res.exit_code,
                                        timed_out: exec_res.status
                                            == crate::exec::ExecStatus::TimedOut,
                                        duration_ms: exec_res.elapsed_ms as u64,
                                        output_tail: {
                                            redacted += exec_res.redacted;
                                            exec_res.output
                                        },
                                        verification: None,
                                    },
                                    Err(err) => AcceptanceCommandResult {
                                        command: cmd.clone(),
                                        passed: false,
                                        exit_code: None,
                                        timed_out: false,
                                        duration_ms: cmd_started.elapsed().as_millis() as u64,
                                        output_tail: err.to_string(),
                                        verification: None,
                                    },
                                }
                            }
                            None => AcceptanceCommandResult {
                                command: cmd.clone(),
                                passed: false,
                                exit_code: None,
                                timed_out: false,
                                duration_ms: cmd_started.elapsed().as_millis() as u64,
                                output_tail: "invalid preset acceptance command".to_owned(),
                                verification: None,
                            },
                        }
                    } else {
                        match crate::shell::execute_configured(
                            &self.sandbox,
                            cmd,
                            task.acceptance_cwd.as_deref(),
                            Shell::platform_default(),
                            (Some(timeout_ms), crate::shell::MAX_ACCEPTANCE_TIMEOUT_MS),
                            cancel.clone(),
                            self.cargo_target_dir.as_deref(),
                        )
                        .await
                        {
                            Ok(mut proc_res) => {
                                redacted += self.redactor.filter_process(kind, &mut proc_res);
                                let mut combined = String::new();
                                if !proc_res.stdout.is_empty() {
                                    combined.push_str(&proc_res.stdout);
                                }
                                if !proc_res.stderr.is_empty() {
                                    if !combined.is_empty() && !combined.ends_with('\n') {
                                        combined.push('\n');
                                    }
                                    combined.push_str(&proc_res.stderr);
                                }
                                AcceptanceCommandResult {
                                    command: cmd.clone(),
                                    passed: !proc_res.timed_out
                                        && !proc_res.cancelled
                                        && proc_res.exit_code == Some(0),
                                    exit_code: proc_res.exit_code,
                                    timed_out: proc_res.timed_out,
                                    duration_ms: proc_res.duration_ms,
                                    output_tail: combined,
                                    verification: None,
                                }
                            }
                            Err(err) => AcceptanceCommandResult {
                                command: cmd.clone(),
                                passed: false,
                                exit_code: None,
                                timed_out: false,
                                duration_ms: cmd_started.elapsed().as_millis() as u64,
                                output_tail: err.to_string(),
                                verification: None,
                            },
                        }
                    };
                    if let Some(context) = &cache_context
                        && res.verification.is_none()
                    {
                        let receipt = context.miss_receipt(res.passed, res.duration_ms);
                        if res.passed {
                            context.store(&receipt);
                        }
                        res.verification = Some(receipt);
                    }
                    let (command, hits) = self.redactor.redact_counted(kind, &res.command);
                    redacted += hits;
                    res.command = command;
                    let (output, hits) = self.redactor.redact_counted(kind, &res.output_tail);
                    redacted += hits;
                    let compacted = crate::output_compactor::compact_acceptance_output(
                        &res.command,
                        &output,
                        res.passed,
                        4096,
                    );
                    let (safe_output, post_hits) = self.redactor.redact_counted(kind, &compacted);
                    redacted += post_hits;
                    res.output_tail = tail_utf8(&safe_output, 4096);
                    results.push(res);
                }
                if cancel.is_cancelled() {
                    return Err(problem("execution was cancelled"));
                }
                let total_duration_ms = gate_started.elapsed().as_millis() as u64;
                if results.iter().all(|r| r.passed) {
                    let (symbols, hits) = self
                        .task_symbols(task.base_head.as_deref(), cancel.clone())
                        .await;
                    redacted += hits;
                    let record = bus.record_acceptance_pass_and_complete(
                        &args.task_id,
                        AcceptanceRecordInput {
                            total_duration_ms,
                            results,
                            summary: args.summary,
                            changed_files: args.changed_files,
                            verification: args.verification,
                            blockers: args.blockers,
                            questions: args.questions,
                            risk_points: args.risk_points,
                            symbol_summary: symbols,
                        },
                    )?;
                    return Ok(acceptance_success(&record, redacted));
                }
                let (record, _, _) = bus.record_acceptance_failure(
                    &args.task_id,
                    AcceptanceRecordInput {
                        total_duration_ms,
                        results,
                        summary: args.summary,
                        changed_files: args.changed_files,
                        verification: args.verification,
                        blockers: args.blockers,
                        questions: args.questions,
                        risk_points: args.risk_points,
                        symbol_summary: None,
                    },
                )?;
                return Ok(acceptance_failure(
                    &record,
                    record.acceptance_history.last().expect("recorded attempt"),
                    redacted,
                ));
            }
            if task.status == TaskStatus::Completed {
                return Ok(serde_json::json!({"recorded":true,"task_id":task.task_id,"status":task.status}).to_string());
            }
        }
        let symbols = if args.status == ReportStatus::Completed {
            let (symbols, hits) = self.task_symbols(task.base_head.as_deref(), cancel).await;
            redacted += hits;
            symbols
        } else {
            None
        };
        let record = bus.report_task_done(
            &args.task_id,
            ReportSubmission {
                status: args.status,
                summary: args.summary,
                changed_files: args.changed_files,
                verification: args.verification,
                blockers: args.blockers,
                questions: args.questions,
                risk_points: args.risk_points,
                acceptance_passed: None,
                symbol_summary: symbols,
            },
        )?;
        Ok(json_with_count(
            serde_json::json!({
                "recorded": true,
                "task_id": record.task_id,
                "status": record.status,
                "isolation_branch": record.isolation_branch,
                "symbol_summary": record.report.as_ref().and_then(|report| report.symbol_summary.as_ref()),
            }),
            redacted,
        ))
    }

    async fn task_symbols(
        &self,
        base: Option<&str>,
        cancel: CancellationToken,
    ) -> (Option<String>, usize) {
        let text = crate::git_diff::summarize_task(&self.sandbox, base, cancel).await;
        let (safe, redacted) = self.redactor.redact_counted(TextKind::Source, &text);
        let safe = crate::guard::truncate_utf8(&safe, 4096, "\n[symbol summary limited]");
        ((!safe.is_empty()).then_some(safe), redacted)
    }

    pub async fn scoped_exec(&self, args: ScopedExecArgs, cancel: CancellationToken) -> String {
        self.bounded_mutation_text(self.scoped_exec_inner(args, cancel, false).await)
            .text
    }

    pub(super) async fn scoped_exec_inner(
        &self,
        args: ScopedExecArgs,
        cancel: CancellationToken,
        lead_main_repo: bool,
    ) -> ToolResult<ToolText> {
        let _operation = self.mutation.lock().await;
        self.check_mutation_with_lead(lead_main_repo)?;
        // Validation failures are rejected calls, not a failed cargo check.
        self.executor
            .validate(&args.preset, args.args.as_deref().unwrap_or(&[]))?;
        let result = self
            .executor
            .execute(
                &args.preset,
                args.args.as_deref().unwrap_or(&[]),
                args.timeout_ms,
                cancel,
            )
            .await;
        let (passed, text, redacted) = match result {
            Ok(result) => (result.passed(), result.render(), result.redacted),
            Err(error) => {
                let (text, hits) = self
                    .redactor
                    .redact_counted(TextKind::Output, &format!("[execution error] {error}"));
                (false, text, hits)
            }
        };
        if args.preset == "cargo_check" {
            self.ledger
                .lock()
                .map_err(poisoned)?
                .record_check(passed, &text)?;
        }
        Ok(ToolText { text, redacted })
    }

    pub async fn shell_exec(&self, args: ShellExecArgs, cancel: CancellationToken) -> String {
        self.shell_exec_with_lead(args, cancel, false).await
    }

    pub(super) async fn shell_exec_with_lead(
        &self,
        args: ShellExecArgs,
        cancel: CancellationToken,
        lead_main_repo: bool,
    ) -> String {
        if !self.allow_shell_exec {
            return "[ERROR] shell_exec is disabled in safe mode; restart with --enable-shell-exec or set allow_shell_exec = true".to_owned();
        }
        self.json_response(
            self.shell_exec_inner(args, cancel, lead_main_repo).await,
            None,
        )
    }

    pub(super) async fn shell_exec_inner(
        &self,
        args: ShellExecArgs,
        cancel: CancellationToken,
        lead_main_repo: bool,
    ) -> ToolResult<String> {
        let _operation = tokio::select! {
            _ = cancel.cancelled() => return Err(problem("execution was cancelled before starting")),
            operation = self.mutation.lock() => operation,
        };
        self.check_mutation_with_lead(lead_main_repo)?;
        if self.confine_writes_to_root {
            let cwd =
                crate::shell::resolve_cwd_with_sandbox(&self.sandbox, args.subpath.as_deref())?;
            if !cwd.starts_with(self.sandbox.root()) {
                return Err(problem(
                    "isolated workspace confines writes to the task worktree root",
                ));
            }
        }
        let shell = args.shell.unwrap_or_else(Shell::platform_default);
        let shell_name = match shell {
            Shell::PowerShell => "powershell",
            Shell::Cmd => "cmd",
            Shell::Sh => "sh",
        };
        if let Some(raw_hold_ms) = args.background_hold_ms {
            return self
                .shell_exec_with_smart_hold(args, shell, shell_name, raw_hold_ms, cancel)
                .await;
        }
        let mut result = crate::shell::execute_configured(
            &self.sandbox,
            &args.command,
            args.subpath.as_deref(),
            shell,
            (args.timeout_ms, crate::shell::MAX_TIMEOUT_MS),
            cancel,
            self.cargo_target_dir.as_deref(),
        )
        .await;
        let kind = text_kind_for_command(&args.command);
        let (command, mut hits) = self.redactor.redact_counted(kind, &args.command);
        if let Ok(result) = &mut result {
            hits += self.redactor.filter_process(kind, result);
        }
        let record = CommandRecord {
            command,
            subpath: self
                .redactor
                .redact(TextKind::Source, args.subpath.as_deref().unwrap_or(".")),
            shell: shell_name.into(),
            timestamp: String::new(),
            duration_ms: result.as_ref().map_or(0, |r| r.duration_ms),
            exit_code: result.as_ref().ok().and_then(|r| r.exit_code),
            timed_out: result.as_ref().is_ok_and(|r| r.timed_out),
            cancelled: result.as_ref().is_ok_and(|r| r.cancelled),
            error: result
                .as_ref()
                .err()
                .map(|error| self.redactor.redact(kind, &error.to_string())),
        };
        let ledger_error = self
            .ledger
            .lock()
            .map_err(poisoned)?
            .record_command(record)
            .err();
        let exit_code = result.as_ref().ok().and_then(|r| r.exit_code);
        let mut value = match result {
            Ok(result) => {
                let mut value = serde_json::to_value(result)?;
                if args.compact {
                    hits += super::shell_tasks::compact_process_json(
                        &mut value,
                        &args.command,
                        exit_code,
                        &self.redactor,
                        kind,
                    );
                }
                value
            }
            Err(error) => {
                let (error, count) = self.redactor.redact_counted(kind, &error.to_string());
                hits += count;
                serde_json::json!({"error": error})
            }
        };
        if let Some(error) = ledger_error {
            value["ledger_error"] = serde_json::Value::String(error.to_string());
        }
        Ok(json_with_count(value, hits))
    }

    async fn shell_exec_with_smart_hold(
        &self,
        args: ShellExecArgs,
        shell: Shell,
        shell_name: &'static str,
        raw_hold_ms: u64,
        cancel: CancellationToken,
    ) -> ToolResult<String> {
        let hold_ms = raw_hold_ms.clamp(1, super::shell_tasks::MAX_SMART_HOLD_MS);
        let kind = text_kind_for_command(&args.command);
        let (command_redacted, mut hits) = self.redactor.redact_counted(kind, &args.command);
        let subpath_redacted = self
            .redactor
            .redact(TextKind::Source, args.subpath.as_deref().unwrap_or("."));

        // Validate arguments and cwd upfront before entering the background task table.
        if args.command.trim().is_empty() {
            return Err(problem("command must not be empty"));
        }
        if args.command.contains('\0') {
            return Err(problem("command must not contain NUL"));
        }
        if args.timeout_ms == Some(0) {
            return Err(problem("timeout_ms must be positive"));
        }
        crate::shell::resolve_cwd_with_sandbox(&self.sandbox, args.subpath.as_deref())?;

        let entry = self
            .shell_tasks
            .spawn_job(super::shell_tasks::SpawnShellJobSpec {
                sandbox: self.sandbox.clone(),
                raw_command: args.command.clone(),
                command_redacted: command_redacted.clone(),
                command_kind: kind,
                raw_subpath: args.subpath.clone(),
                subpath_redacted: subpath_redacted.clone(),
                shell,
                shell_name,
                timeout_ms: args.timeout_ms,
                cargo_target_dir: self.cargo_target_dir.clone(),
                redactor: self.redactor.clone(),
                initial_redacted_hits: hits,
            })
            .map_err(problem)?;

        enum HoldOutcome {
            Cancelled,
            Finished,
            TimedOut,
        }

        let mut done_rx = entry.subscribe_done();
        let outcome = tokio::select! {
            biased;
            _ = cancel.cancelled() => HoldOutcome::Cancelled,
            done = super::shell_tasks::wait_until_done(&mut done_rx) => {
                if done {
                    HoldOutcome::Finished
                } else {
                    HoldOutcome::TimedOut
                }
            }
            _ = tokio::time::sleep(std::time::Duration::from_millis(hold_ms)) => {
                HoldOutcome::TimedOut
            }
        };

        let completed_in_hold = match outcome {
            HoldOutcome::Cancelled => {
                self.shell_tasks.cancel_and_remove(&entry.job_id).await;
                return Err(problem("execution was cancelled"));
            }
            HoldOutcome::Finished => true,
            HoldOutcome::TimedOut => false,
        };

        if completed_in_hold
            && let Some(finished) = self.shell_tasks.take_if_finished(&entry.job_id)
        {
            hits = finished.redacted_secrets;
            let record = CommandRecord {
                command: command_redacted,
                subpath: subpath_redacted,
                shell: shell_name.into(),
                timestamp: String::new(),
                duration_ms: finished.duration_ms,
                exit_code: finished.output.as_ref().and_then(|out| out.exit_code),
                timed_out: finished.status == super::shell_tasks::ShellJobStatus::TimedOut,
                cancelled: finished.status == super::shell_tasks::ShellJobStatus::Cancelled,
                error: finished.error.clone(),
            };
            let ledger_error = self
                .ledger
                .lock()
                .map_err(poisoned)?
                .record_command(record)
                .err();
            let mut value = match finished.output {
                Some(output) => {
                    let exit_code = output.exit_code;
                    let mut value = serde_json::to_value(output)?;
                    if args.compact {
                        hits += super::shell_tasks::compact_process_json(
                            &mut value,
                            &entry.command_redacted,
                            exit_code,
                            &self.redactor,
                            kind,
                        );
                    }
                    value
                }
                None => serde_json::json!({
                    "error": finished.error.unwrap_or_else(|| "shell execution failed".to_owned())
                }),
            };
            if let Some(error) = ledger_error {
                value["ledger_error"] = serde_json::Value::String(error.to_string());
            }
            return Ok(json_with_count(value, hits));
        }

        // Still running after Smart Hold expired: promote to background and release
        // the mutation lock when this call returns.
        let job_id = &entry.job_id;
        let value = serde_json::json!({
            "backgrounded": true,
            "job_id": job_id,
            "status": super::shell_tasks::ShellJobStatus::Running,
            "command": command_redacted,
            "subpath": subpath_redacted,
            "shell": shell_name,
            "started_at": entry.started_at,
            "held_ms": hold_ms,
            "elapsed_ms": entry.elapsed_ms(),
            "message": format!(
                "Command is still running in the background after holding {hold_ms}ms. Poll with shell_task(action=\"status\", job_id=\"{job_id}\", wait_ms=45000) or cancel with shell_task(action=\"cancel\", job_id=\"{job_id}\")."
            ),
        });
        Ok(json_with_count(value, hits))
    }

    fn json_response(&self, result: ToolResult<String>, limit: Option<usize>) -> String {
        let mut value = match result {
            Ok(text) if limit.is_none_or(|limit| text.len() <= limit) => return text,
            Ok(text) => {
                let parsed = serde_json::from_str::<serde_json::Value>(&text).unwrap_or_default();
                let count = parsed["redacted_secrets"].as_u64().unwrap_or(0) as usize;
                let error = parsed["error"].as_str().unwrap_or(
                    "task response exceeds the configured budget; shorten the task or increase max_response_bytes",
                );
                return json_with_count(
                    serde_json::json!({
                        "error": crate::guard::truncate_utf8(error, limit.unwrap_or(1024) / 4, "…")
                    }),
                    count,
                );
            }
            Err(error) => serde_json::json!({"error": error.to_string()}),
        };
        let count = self.redactor.redact_value(&mut value);
        json_with_count(value, count)
    }
}

fn context_files_budget(response_bytes: usize) -> usize {
    let configured = std::env::var("GEMLATCH_CONTEXT_FILES_BYTES")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(24 * 1024)
        .clamp(1024, 256 * 1024);
    configured.min(response_bytes)
}

fn json_with_count(mut value: serde_json::Value, count: usize) -> String {
    if count > 0 {
        value["redacted_secrets"] = count.into();
    }
    value.to_string()
}

fn acceptance_success(task: &crate::task_bus::TaskRecord, redacted: usize) -> String {
    json_with_count(
        serde_json::json!({
            "recorded":true,"task_id":task.task_id,"status":task.status,"acceptance_passed":true,
            "acceptance_attempts":task.acceptance_attempts,"isolation_branch":task.isolation_branch,
            "symbol_summary":task.report.as_ref().and_then(|r|r.symbol_summary.as_ref()),
        }),
        redacted,
    )
}
fn acceptance_failure(
    task: &crate::task_bus::TaskRecord,
    attempt: &crate::task_bus::AcceptanceAttempt,
    redacted: usize,
) -> String {
    let details = attempt
        .results
        .iter()
        .filter(|r| !r.passed)
        .map(|r| {
            format!(
                "- command: {}\n  exit_code: {:?}, timed_out: {}\n  output_tail:\n{}",
                r.command, r.exit_code, r.timed_out, r.output_tail
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    let number = attempt.attempt;
    let limit = task.max_acceptance_retries;
    let next = (!task.status.is_terminal()).then_some(task.acceptance_attempts + 1);
    let message = if number >= limit {
        format!("ACCEPTANCE GATE EXHAUSTED ({number}/{limit})")
    } else {
        format!("ACCEPTANCE GATE FAILED (attempt {number}/{limit})")
    };
    let retry = next
        .map(|n| {
            format!(" Fix the failures and call report_task_done with acceptance_attempt={n}.")
        })
        .unwrap_or_default();
    json_with_count(
        serde_json::json!({"recorded":false,"task_id":task.task_id,"status":task.status,"acceptance_attempt":number,"next_acceptance_attempt":next,"error":format!("{message}.{retry}\n{details}")}),
        redacted,
    )
}
