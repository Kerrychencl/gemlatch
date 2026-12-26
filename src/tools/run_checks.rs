//! Concurrent read-only allowlist check runner (`run_checks`).
//!
//! Executes strictly through `AllowlistExecutor::validate_readonly_check`,
//! making `run_checks` safe even when `allow_shell_exec = false`.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use super::args::{RunChecksArgs, RunChecksOutputMode};
use super::helpers::problem;
use super::{AgentTools, ToolResult, ToolText};
use crate::exec::ExecStatus;
use crate::guard::truncate_utf8;
use crate::output_compactor::{CompactOptions, compact_output, enforce_max_bytes};
use crate::redact::TextKind;

const MAX_CHECKS: usize = 12;
const DEFAULT_CONCURRENCY: usize = 4;
const MAX_CONCURRENCY: usize = 8;
const DEFAULT_CHECK_TIMEOUT_MS: u64 = 60_000;
const MAX_CHECK_TIMEOUT_SECS: u64 = 300;
const MIN_MAX_BYTES: usize = 512;
const COMPACT_PASS_MAX_BYTES: usize = 512;

struct NormalizedCheck {
    index: usize,
    label: String,
    command: String,
    args: Vec<String>,
    command_hint: String,
    cwd: Option<PathBuf>,
    cwd_relative: Option<String>,
    timeout_ms: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CheckOutcomeStatus {
    Pass,
    Fail,
    TimedOut,
    Cancelled,
    Error,
}

struct CheckOutcome {
    index: usize,
    label: String,
    command_hint: String,
    status: CheckOutcomeStatus,
    exit_code: Option<i32>,
    output: String,
    redacted: usize,
    elapsed_ms: u128,
    cache_hit: bool,
}

impl CheckOutcome {
    fn cancelled(check: NormalizedCheck) -> Self {
        Self {
            index: check.index,
            label: check.label,
            command_hint: check.command_hint,
            status: CheckOutcomeStatus::Cancelled,
            exit_code: None,
            output: String::new(),
            redacted: 0,
            elapsed_ms: 0,
            cache_hit: false,
        }
    }

    fn is_failed(&self) -> bool {
        matches!(
            self.status,
            CheckOutcomeStatus::Fail | CheckOutcomeStatus::Error
        )
    }

    fn badge(&self) -> String {
        match self.status {
            CheckOutcomeStatus::Pass => {
                if self.cache_hit {
                    "PASS (cached)".to_owned()
                } else {
                    "PASS".to_owned()
                }
            }
            CheckOutcomeStatus::Fail => match self.exit_code {
                Some(code) => format!("FAIL (exit {code})"),
                None => "FAIL".to_owned(),
            },
            CheckOutcomeStatus::TimedOut => "TIMEOUT".to_owned(),
            CheckOutcomeStatus::Cancelled => "CANCELLED".to_owned(),
            CheckOutcomeStatus::Error => "ERROR".to_owned(),
        }
    }
}

impl AgentTools {
    pub async fn run_checks(&self, args: RunChecksArgs, cancel: CancellationToken) -> String {
        self.bounded_text(self.run_checks_inner(args, cancel).await)
            .text
    }

    pub(super) async fn run_checks_inner(
        &self,
        args: RunChecksArgs,
        cancel: CancellationToken,
    ) -> ToolResult<ToolText> {
        if args.commands.is_empty() {
            return Err(problem(
                "commands must contain between 1 and 12 read-only allowlist checks",
            ));
        }
        if args.commands.len() > MAX_CHECKS {
            return Err(problem(format!(
                "commands supports at most {MAX_CHECKS} checks per call"
            )));
        }
        if cancel.is_cancelled() {
            return Err(problem("execution was cancelled"));
        }

        let concurrency = args
            .concurrency
            .unwrap_or(DEFAULT_CONCURRENCY)
            .clamp(1, MAX_CONCURRENCY);
        let output_mode = args.output_mode.unwrap_or_default();
        let max_bytes = args
            .max_bytes
            .unwrap_or(self.response_bytes)
            .clamp(MIN_MAX_BYTES, self.response_bytes);

        let mut normalized = Vec::with_capacity(args.commands.len());
        for (index, item) in args.commands.into_iter().enumerate() {
            let command = item.command.trim().to_owned();
            if command.is_empty() {
                return Err(problem(format!(
                    "commands[{index}].command must not be empty"
                )));
            }
            // Enforce strict read-only allowlist + mutating-flag rejection BEFORE spawning.
            self.executor
                .validate_readonly_check(&command, &item.args)
                .map_err(|err| problem(format!("commands[{index}] ({command}): {err}")))?;

            let cwd = match item.cwd.as_deref() {
                Some(rel) => Some(crate::shell::resolve_cwd_with_sandbox(
                    &self.sandbox,
                    Some(rel),
                )?),
                None => None,
            };
            let timeout_ms = match item.timeout_secs {
                Some(0) => {
                    return Err(problem(format!(
                        "commands[{index}].timeout_secs must be positive"
                    )));
                }
                Some(secs) => secs.min(MAX_CHECK_TIMEOUT_SECS).saturating_mul(1000),
                None => DEFAULT_CHECK_TIMEOUT_MS,
            };
            let label = item
                .name
                .as_deref()
                .map(str::trim)
                .filter(|name| !name.is_empty())
                .unwrap_or(&command)
                .to_owned();
            let command_hint = self
                .executor
                .preset_command_hint(&command, &item.args)
                .unwrap_or_else(|| command.clone());
            let cwd_relative = match cwd.as_deref() {
                Some(path) => path.strip_prefix(self.sandbox.root()).ok().map(|rel| {
                    if rel.as_os_str().is_empty() {
                        ".".to_owned()
                    } else {
                        rel.to_string_lossy().replace('\\', "/")
                    }
                }),
                None => Some(".".to_owned()),
            };
            normalized.push(NormalizedCheck {
                index,
                label,
                command,
                args: item.args,
                command_hint,
                cwd,
                cwd_relative,
                timeout_ms,
            });
        }

        let wall_start = Instant::now();
        let run_cancel = cancel.child_token();
        let semaphore = Arc::new(Semaphore::new(concurrency));
        let executor = Arc::new(self.executor.clone());
        let redactor = self.redactor.clone();
        let root = self.sandbox.root().to_path_buf();
        let fail_fast = args.fail_fast;
        let shared_workspace_fp: Option<Arc<str>> = if crate::verification_cache::enabled() {
            let root_for_fp = root.clone();
            tokio::task::spawn_blocking(move || {
                crate::verification_cache::workspace_fingerprint_for_root(&root_for_fp)
            })
            .await
            .ok()
            .flatten()
            .map(Arc::from)
        } else {
            None
        };

        let mut join_set = JoinSet::new();
        for check in normalized {
            let semaphore = Arc::clone(&semaphore);
            let executor = Arc::clone(&executor);
            let redactor = Arc::clone(&redactor);
            let token = run_cancel.clone();
            let root = root.clone();
            let shared_fp = shared_workspace_fp.clone();

            join_set.spawn(async move {
                let _permit = tokio::select! {
                    biased;
                    _ = token.cancelled() => {
                        return CheckOutcome::cancelled(check);
                    }
                    permit = semaphore.acquire_owned() => {
                        match permit {
                            Ok(permit) => permit,
                            Err(_) => return CheckOutcome::cancelled(check),
                        }
                    }
                };
                if token.is_cancelled() {
                    return CheckOutcome::cancelled(check);
                }

                let cache_lookup = if let (Some(cwd_rel), Some(fp), Some(identity)) = (
                    check.cwd_relative.clone(),
                    shared_fp,
                    executor.readonly_preset_identity(&check.command, &check.args),
                ) {
                    let root_bg = root.clone();
                    let cmd_bg = check.command.clone();
                    let args_bg = check.args.clone();
                    tokio::task::spawn_blocking(move || {
                        let context =
                            crate::verification_cache::prepare_with_workspace_fingerprint(
                                &root_bg,
                                &cwd_rel,
                                &cmd_bg,
                                identity.preset_version,
                                &identity.definition_fingerprint,
                                &args_bg,
                                Some(&fp),
                            );
                        let hit = context
                            .as_ref()
                            .and_then(crate::verification_cache::VerificationCacheContext::lookup);
                        (context, hit)
                    })
                    .await
                    .ok()
                } else {
                    None
                };
                let (cache_context, cache_hit) = cache_lookup.unwrap_or_default();
                if let Some(receipt) = cache_hit {
                    return CheckOutcome {
                        index: check.index,
                        label: check.label,
                        command_hint: check.command_hint,
                        status: CheckOutcomeStatus::Pass,
                        exit_code: Some(0),
                        output: format!(
                            "verification cache hit; original_duration_ms={}",
                            receipt.original_duration_ms.unwrap_or(receipt.duration_ms)
                        ),
                        redacted: 0,
                        elapsed_ms: u128::from(receipt.duration_ms),
                        cache_hit: true,
                    };
                }

                let started = Instant::now();
                match executor
                    .execute_with_override(
                        &check.command,
                        &check.args,
                        check.cwd.as_deref(),
                        check.timeout_ms,
                        token.clone(),
                    )
                    .await
                {
                    Ok(exec_res) => {
                        let status = match exec_res.status {
                            ExecStatus::Pass => CheckOutcomeStatus::Pass,
                            ExecStatus::Fail => CheckOutcomeStatus::Fail,
                            ExecStatus::TimedOut => CheckOutcomeStatus::TimedOut,
                            ExecStatus::Cancelled => CheckOutcomeStatus::Cancelled,
                        };
                        if status == CheckOutcomeStatus::Pass {
                            if let Some(context) = cache_context {
                                let elapsed = exec_res.elapsed_ms as u64;
                                let _ = tokio::task::spawn_blocking(move || {
                                    let receipt = context.miss_receipt(true, elapsed);
                                    context.store(&receipt);
                                })
                                .await;
                            }
                        } else if fail_fast && status != CheckOutcomeStatus::Cancelled {
                            token.cancel();
                        }
                        CheckOutcome {
                            index: check.index,
                            label: check.label,
                            command_hint: check.command_hint,
                            status,
                            exit_code: exec_res.exit_code,
                            output: exec_res.output,
                            redacted: exec_res.redacted,
                            elapsed_ms: exec_res.elapsed_ms,
                            cache_hit: false,
                        }
                    }
                    Err(err) => {
                        if fail_fast {
                            token.cancel();
                        }
                        let (safe_err, hits) =
                            redactor.redact_counted(TextKind::Output, &err.to_string());
                        CheckOutcome {
                            index: check.index,
                            label: check.label,
                            command_hint: check.command_hint,
                            status: CheckOutcomeStatus::Error,
                            exit_code: None,
                            output: safe_err,
                            redacted: hits,
                            elapsed_ms: started.elapsed().as_millis(),
                            cache_hit: false,
                        }
                    }
                }
            });
        }

        let mut outcomes = Vec::new();
        while let Some(joined) = join_set.join_next().await {
            if let Ok(outcome) = joined {
                outcomes.push(outcome);
            }
        }
        outcomes.sort_by_key(|item| item.index);

        let wall_ms = wall_start.elapsed().as_millis();
        let (text, total_redacted) =
            self.render_outcomes(&outcomes, output_mode, max_bytes, wall_ms);
        Ok(ToolText {
            text,
            redacted: total_redacted,
        })
    }

    fn render_outcomes(
        &self,
        outcomes: &[CheckOutcome],
        output_mode: RunChecksOutputMode,
        max_bytes: usize,
        wall_ms: u128,
    ) -> (String, usize) {
        let total = outcomes.len();
        let passed = outcomes
            .iter()
            .filter(|o| o.status == CheckOutcomeStatus::Pass)
            .count();
        let failed = outcomes.iter().filter(|o| o.is_failed()).count();
        let timed_out = outcomes
            .iter()
            .filter(|o| o.status == CheckOutcomeStatus::TimedOut)
            .count();
        let cancelled = outcomes
            .iter()
            .filter(|o| o.status == CheckOutcomeStatus::Cancelled)
            .count();

        let mode_str = match output_mode {
            RunChecksOutputMode::Compact => "compact",
            RunChecksOutputMode::Full => "full",
        };
        let summary = format!(
            "[RUN_CHECKS] {passed}/{total} passed, {failed} failed, {timed_out} timed_out, {cancelled} cancelled (wall: {wall_ms}ms, mode: {mode_str})"
        );

        let mut total_redacted = 0usize;
        let overhead_estimate = summary.len() + total.saturating_mul(128);
        let body_pool = max_bytes.saturating_sub(overhead_estimate).max(256);
        let non_pass_count = total.saturating_sub(passed);
        let pass_pool = if output_mode == RunChecksOutputMode::Compact && non_pass_count > 0 {
            (body_pool / 5).min(passed.saturating_mul(COMPACT_PASS_MAX_BYTES))
        } else if non_pass_count == 0 {
            body_pool
        } else {
            (body_pool * passed) / total.max(1)
        };
        let fail_pool = body_pool.saturating_sub(pass_pool);
        let pass_cap = if output_mode == RunChecksOutputMode::Compact {
            COMPACT_PASS_MAX_BYTES
        } else {
            max_bytes
        };
        let per_pass_budget = pass_pool
            .checked_div(passed)
            .map_or(COMPACT_PASS_MAX_BYTES, |share| share.clamp(128, pass_cap));
        let per_fail_budget = fail_pool
            .checked_div(non_pass_count)
            .map_or(body_pool, |share| share.max(256));

        let mut sections = Vec::with_capacity(total + 1);
        sections.push(summary);

        for outcome in outcomes {
            total_redacted += outcome.redacted;
            let (safe_label, label_hits) = self
                .redactor
                .redact_counted(TextKind::Output, &outcome.label);
            let (safe_hint, hint_hits) = self
                .redactor
                .redact_counted(TextKind::Output, &outcome.command_hint);
            total_redacted += label_hits + hint_hits;

            let badge = outcome.badge();
            let header = format!(
                "## [{badge} {}ms] {safe_label} ({safe_hint})",
                outcome.elapsed_ms
            );

            if outcome.status == CheckOutcomeStatus::Cancelled && outcome.output.is_empty() {
                sections.push(format!("{header}\n(cancelled)"));
                continue;
            }

            let item_budget = if outcome.status == CheckOutcomeStatus::Pass {
                per_pass_budget
            } else {
                per_fail_budget
            };

            let body = match output_mode {
                RunChecksOutputMode::Compact => {
                    let compacted = compact_output(
                        &outcome.output,
                        &self.redactor,
                        TextKind::Output,
                        CompactOptions {
                            command: Some(&outcome.command_hint),
                            exit_code: outcome.exit_code,
                            max_bytes: item_budget,
                        },
                    );
                    total_redacted += compacted.redacted;
                    if compacted.text.is_empty() {
                        "(no output)".to_owned()
                    } else {
                        compacted.text
                    }
                }
                RunChecksOutputMode::Full => {
                    let (safe_out, out_hits) = self
                        .redactor
                        .redact_counted(TextKind::Output, &outcome.output);
                    total_redacted += out_hits;
                    let trimmed = safe_out.trim();
                    if trimmed.is_empty() {
                        "(no output)".to_owned()
                    } else {
                        enforce_max_bytes(trimmed, item_budget)
                    }
                }
            };

            sections.push(format!("{header}\n{body}"));
        }

        let joined = sections.join("\n\n");
        let bounded = truncate_utf8(
            &joined,
            max_bytes,
            "\n[run_checks output truncated at max_bytes]",
        );
        (bounded, total_redacted)
    }
}
