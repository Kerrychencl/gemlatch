#[cfg(test)]
mod mcp_tests {
    use crate::guard::{ExecutionGuard, HARD_TIMEOUT_MS};
    use crate::task_bus::{SubmitTaskRequest, TaskBus, TaskTemplate};
    use crate::tools::{
        AgentTools, CodeSearchArgs, McpServer, acceptance_guard_timeout_ms, tool_definitions,
    };
    use rmcp::ServerHandler;
    use rmcp::model::*;
    use std::fs;
    use std::sync::atomic::Ordering;
    use std::time::{Duration, Instant};
    use tempfile::{TempDir, tempdir};
    use tokio_util::sync::CancellationToken;

    fn server() -> (TempDir, McpServer) {
        let directory = tempdir().unwrap();
        // The allowlist must live outside --root; the sandbox root is a subdirectory.
        let root = directory.path().join("root");
        fs::create_dir(&root).unwrap();
        let allowlist = directory.path().join("allowlist.toml");
        fs::write(&allowlist, include_str!("../../allowlist.toml")).unwrap();
        let core = AgentTools::new(&root, allowlist).unwrap();
        (directory, McpServer::new(core, ExecutionGuard::new()))
    }

    fn server_with_shell() -> (TempDir, McpServer) {
        let directory = tempdir().unwrap();
        let root = directory.path().join("root");
        fs::create_dir(&root).unwrap();
        let allowlist = directory.path().join("allowlist.toml");
        fs::write(&allowlist, include_str!("../../allowlist.toml")).unwrap();
        let core = AgentTools::new(&root, allowlist)
            .unwrap()
            .with_shell_exec(true);
        (directory, McpServer::new(core, ExecutionGuard::new()))
    }

    #[tokio::test]
    async fn safe_patch_verify_uses_read_only_cache_and_reports_receipt() {
        let directory = tempdir().unwrap();
        if crate::verification_cache::run_cache_test_in_child(
            false,
            Some(&directory.path().join("verification-cache")),
        ) {
            return;
        }
        let root = directory.path().join("root");
        fs::create_dir_all(&root).unwrap();
        let allowlist = directory.path().join("allowlist.toml");
        fs::write(&allowlist, include_str!("../../allowlist.toml")).unwrap();
        let run_git = |args: &[&str]| {
            let status = crate::process::background_git()
                .args(args)
                .current_dir(&root)
                .status()
                .unwrap();
            assert!(status.success());
        };
        run_git(&["init", "-q"]);
        fs::write(root.join("note.txt"), "before\n").unwrap();
        run_git(&["add", "note.txt"]);
        run_git(&[
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.com",
            "commit",
            "-q",
            "-m",
            "seed",
        ]);
        let core = AgentTools::new(&root, allowlist).unwrap();
        let patch = |old_str: &'static str, new_str: &'static str| {
            let core = &core;
            async move {
                core.safe_patch(
                    crate::tools::SafePatchArgs {
                        edits: vec![crate::tools::PatchEdit {
                            path: "note.txt".into(),
                            old_str: old_str.into(),
                            new_str: new_str.into(),
                            expect: None,
                            expected_sha256: None,
                            create: false,
                            ..Default::default()
                        }],
                        verify: Some("git_readonly".into()),
                        ..Default::default()
                    },
                    CancellationToken::new(),
                )
                .await
            }
        };
        let first = patch("before", "after").await;
        assert!(first.contains("\"cache_hit\":false"), "{first}");
        let second = patch("after", "before").await;
        assert!(second.contains("\"cache_hit\":false"), "{second}");
        let third = patch("before", "after").await;
        assert!(third.contains("\"cache_hit\":true"), "{third}");
        assert!(third.contains("original_duration_ms"), "{third}");
        assert!(third.contains("[VERIFY RESULT] git_readonly"), "{third}");
        assert!(third.contains("status: Pass"), "{third}");
    }

    #[test]
    fn json_tool_results_preserve_text_and_expose_structured_content() {
        let success = super::super::ToolOutput::json(
            serde_json::json!({"has_task": true, "task_id": "task_demo"}).to_string(),
        )
        .into_result();
        let success = serde_json::to_value(success).unwrap();
        assert_eq!(success["structuredContent"]["has_task"], true);
        assert_eq!(success["structuredContent"]["task_id"], "task_demo");
        assert!(success["content"][0]["text"].as_str().is_some());
        assert_ne!(success["isError"], true);

        let failure = super::super::ToolOutput::failure("task_id is missing", true).into_result();
        let failure = serde_json::to_value(failure).unwrap();
        assert_eq!(failure["isError"], true);
        assert_eq!(failure["structuredContent"]["error"], "task_id is missing");
        assert!(
            failure["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("task_id is missing")
        );
    }

    #[tokio::test]
    async fn claimed_task_payload_includes_bounded_sanitized_batch_context() {
        let directory = tempdir().unwrap();
        let root = directory.path().join("root");
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(
            root.join("src/context.txt"),
            "let token = \"context-value\";\n",
        )
        .unwrap();
        let allowlist = directory.path().join("allowlist.toml");
        fs::write(&allowlist, include_str!("../../allowlist.toml")).unwrap();
        let bus = std::sync::Arc::new(TaskBus::load(&root).unwrap());
        let core = AgentTools::new(&root, allowlist)
            .unwrap()
            .with_task_bus(bus.clone());
        let task = bus
            .submit_task(SubmitTaskRequest {
                prompt: "Inspect the provided context".into(),
                mode: None,
                constraints: Vec::new(),
                acceptance_criteria: Vec::new(),
                acceptance_commands: Vec::new(),
                acceptance_cwd: None,
                acceptance_timeout_sec: None,
                max_acceptance_retries: None,
                template: None,
                context_files: vec!["src/context.txt".into()],
                auto_context: false,
                allowed_write_globs: Vec::new(),
                forbidden_paths: Vec::new(),
                managed: None,
                lease_owner: None,
                workspace_root: None,
                review_feedback: None,
                base_head: None,
                batch_id: None,
                batch_index: None,
                allow_concurrent: false,
                require_task_id: false,
                depth: 0,
                wait_for_global_slot: false,
                force: false,
            })
            .unwrap();
        let response = core.get_pending_task(crate::tools::GetPendingTaskArgs {
            task_id: Some(task.task_id),
        });
        let payload: serde_json::Value = serde_json::from_str(&response).unwrap();
        assert_eq!(payload["context_files"][0], "src/context.txt");
        assert_eq!(
            payload["context"][0]["text"],
            "let token = \"context-value\";"
        );
        assert_eq!(payload["context"][0]["start_line"], 1);
        assert_eq!(payload["context"][0]["end_line"], 1);
        assert_eq!(payload["context"][0]["reason"], "explicit_path");
        assert!(payload["context"][0]["sha256_prefix"].as_str().is_some());
    }

    #[tokio::test]
    async fn claimed_task_payload_delivers_large_ranges_and_opt_in_auto_context() {
        let directory = tempdir().unwrap();
        let root = directory.path().join("root");
        fs::create_dir_all(root.join("src")).unwrap();
        fs::create_dir_all(root.join("tests")).unwrap();
        fs::write(
            root.join("src/calc.rs"),
            (1..=300)
                .map(|line| format!("let value_{line:03} = {line}; // context payload padding"))
                .collect::<Vec<_>>()
                .join("\n"),
        )
        .unwrap();
        fs::write(root.join("tests/calc.rs"), "fn calc_regression() {}\n").unwrap();
        fs::write(root.join("Cargo.toml"), "[package]\nname = \"fixture\"\n").unwrap();
        let allowlist = directory.path().join("allowlist.toml");
        fs::write(&allowlist, include_str!("../../allowlist.toml")).unwrap();
        let bus = std::sync::Arc::new(TaskBus::load(&root).unwrap());
        let core = AgentTools::new(&root, allowlist)
            .unwrap()
            .with_task_bus(bus.clone());
        let request: SubmitTaskRequest = serde_json::from_value(serde_json::json!({
            "prompt": "Inspect the supplied range and related test/config",
            "context_files": ["src/calc.rs:2-180"],
            "auto_context": true
        }))
        .unwrap();
        let task = bus.submit_task(request).unwrap();
        let response = core.get_pending_task(crate::tools::GetPendingTaskArgs {
            task_id: Some(task.task_id),
        });
        let payload: serde_json::Value = serde_json::from_str(&response).unwrap();
        let context = payload["context"].as_array().unwrap();
        assert_eq!(context[0]["reason"], "explicit_range");
        assert_eq!(context[0]["start_line"], 2);
        assert_eq!(context[0]["end_line"], 180);
        assert!(
            context[0]["text"].as_str().unwrap().len() > 4096,
            "default context budget must no longer hard-truncate at 4 KiB"
        );
        assert!(context.iter().any(|section| {
            section["reason"] == "auto:associated_test"
                && section["path"]
                    .as_str()
                    .is_some_and(|path| path.ends_with("tests/calc.rs"))
        }));
        assert!(context.iter().any(|section| {
            section["reason"] == "auto:key_config"
                && section["path"]
                    .as_str()
                    .is_some_and(|path| path.ends_with("Cargo.toml"))
        }));
        assert_eq!(payload["auto_context"], true, "{payload}");
    }

    #[tokio::test]
    async fn claimed_task_payload_supports_symbol_anchors_and_reports_omissions() {
        let directory = tempdir().unwrap();
        let root = directory.path().join("root");
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(
            root.join("src/symbols.rs"),
            "fn alpha() {\n    let value = 1;\n}\n\nfn beta() {}\n",
        )
        .unwrap();
        fs::write(root.join(".env"), "TOKEN=abc123\n").unwrap();
        let allowlist = directory.path().join("allowlist.toml");
        fs::write(&allowlist, include_str!("../../allowlist.toml")).unwrap();
        let bus = std::sync::Arc::new(TaskBus::load(&root).unwrap());
        let core = AgentTools::new(&root, allowlist)
            .unwrap()
            .with_task_bus(bus.clone());
        let request: SubmitTaskRequest = serde_json::from_value(serde_json::json!({
            "prompt": "Inspect only the requested symbols",
            "context_files": [
                "src/symbols.rs#alpha",
                "src/symbols.rs:999-1000",
                ".env"
            ]
        }))
        .unwrap();
        let task = bus.submit_task(request).unwrap();
        let response = core.get_pending_task(crate::tools::GetPendingTaskArgs {
            task_id: Some(task.task_id),
        });
        assert!(!response.contains("abc123"));
        let payload: serde_json::Value = serde_json::from_str(&response).unwrap();
        assert_eq!(payload["context"][0]["reason"], "symbol_anchor");
        assert_eq!(payload["context"][0]["start_line"], 1);
        assert_eq!(payload["context"][0]["end_line"], 3);
        let omitted = payload["context_omitted"].as_array().unwrap();
        assert!(
            omitted
                .iter()
                .any(|item| item["reason"] == "range_out_of_bounds")
        );
        assert!(
            omitted
                .iter()
                .any(|item| item["reason"] == "missing_or_unavailable")
        );
    }

    #[test]
    fn first_claim_survives_oversized_context_omission_receipt() {
        let directory = tempdir().unwrap();
        let root = directory.path().join("root");
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("src/target.rs"), "fn targeted() {}\n").unwrap();
        let allowlist = directory.path().join("allowlist.toml");
        fs::write(&allowlist, include_str!("../../allowlist.toml")).unwrap();
        let bus = std::sync::Arc::new(TaskBus::load(&root).unwrap());
        let mut core = AgentTools::new(&root, allowlist)
            .unwrap()
            .with_task_bus(bus.clone());
        let mut context_files = vec!["src/target.rs:1-1".to_owned()];
        context_files.extend((0..200).map(|i| format!("src/missing/context-{i:03}.rs")));
        let request: SubmitTaskRequest = serde_json::from_value(serde_json::json!({
            "prompt": "Inspect the first explicit context anchor",
            "constraints": ["Do not mutate the workspace"],
            "acceptance_criteria": ["Return targeted"],
            "context_files": context_files
        }))
        .unwrap();
        let task = bus.submit_task(request).unwrap();
        core.response_bytes = core.task_payload(&task, false).unwrap().len() + 512;

        let response = core.get_pending_task(crate::tools::GetPendingTaskArgs {
            task_id: Some(task.task_id.clone()),
        });
        assert!(response.len() <= core.response_bytes);
        let receipt: serde_json::Value = serde_json::from_str(&response).unwrap();
        assert_eq!(receipt["has_task"], true, "{receipt}");
        assert_eq!(receipt["task_id"], task.task_id);
        assert_eq!(receipt["context"][0]["text"], "fn targeted() {}");
        assert_eq!(receipt["context_omitted_count"], 200);
        assert!(
            receipt["context_omitted"]
                .as_array()
                .is_none_or(|items| items.len() < 32)
        );
        assert_eq!(receipt["acceptance_criteria"][0], "Return targeted");

        let repeated = core.get_pending_task(crate::tools::GetPendingTaskArgs {
            task_id: Some(task.task_id.clone()),
        });
        let repeated: serde_json::Value = serde_json::from_str(&repeated).unwrap();
        assert_eq!(repeated["task_id"], task.task_id);
        assert_eq!(repeated["has_task"], true);
    }

    #[tokio::test]
    async fn claimed_task_payload_omits_sensitive_batch_context() {
        let directory = tempdir().unwrap();
        let root = directory.path().join("root");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join(".env"), "GEMLATCH_TEST_SECRET=must-not-leak\n").unwrap();
        let allowlist = directory.path().join("allowlist.toml");
        fs::write(&allowlist, include_str!("../../allowlist.toml")).unwrap();
        let bus = std::sync::Arc::new(TaskBus::load(&root).unwrap());
        let core = AgentTools::new(&root, allowlist)
            .unwrap()
            .with_task_bus(bus.clone());
        let task = bus
            .submit_task(SubmitTaskRequest {
                prompt: "Inspect without leaking sensitive context".into(),
                mode: None,
                constraints: Vec::new(),
                acceptance_criteria: Vec::new(),
                acceptance_commands: Vec::new(),
                acceptance_cwd: None,
                acceptance_timeout_sec: None,
                max_acceptance_retries: None,
                template: Some(TaskTemplate::Recon),
                context_files: vec![".env".into()],
                auto_context: false,
                allowed_write_globs: Vec::new(),
                forbidden_paths: Vec::new(),
                managed: None,
                lease_owner: None,
                workspace_root: None,
                review_feedback: None,
                base_head: None,
                batch_id: None,
                batch_index: None,
                allow_concurrent: false,
                require_task_id: false,
                depth: 0,
                wait_for_global_slot: false,
                force: false,
            })
            .unwrap();
        let response = core.get_pending_task(crate::tools::GetPendingTaskArgs {
            task_id: Some(task.task_id),
        });
        assert!(!response.contains("must-not-leak"), "{response}");
        let payload: serde_json::Value = serde_json::from_str(&response).unwrap();
        assert!(
            payload
                .get("context")
                .and_then(|v| v.as_array())
                .is_none_or(Vec::is_empty),
            "{payload}"
        );
        assert_eq!(
            payload["context_omitted"][0]["reason"],
            "missing_or_unavailable"
        );
    }

    #[tokio::test]
    async fn non_isolated_readonly_task_blocks_mutation_tools_but_keeps_reads_available() {
        use crate::task_bus::{FinalizeTaskRequest, TaskStatus};
        use crate::tools::{
            PatchEdit, RollbackLastArgs, SafePatchArgs, ScopedExecArgs, ShellExecArgs,
        };

        let directory = tempdir().unwrap();
        let root = directory.path().join("root");
        fs::create_dir(&root).unwrap();
        fs::write(root.join("note.txt"), "Inspect this read-only content").unwrap();
        let allowlist = directory.path().join("allowlist.toml");
        fs::write(&allowlist, include_str!("../../allowlist.toml")).unwrap();
        let bus = std::sync::Arc::new(TaskBus::load(&root).unwrap());
        let core = AgentTools::new(&root, allowlist)
            .unwrap()
            .with_shell_exec(true)
            .with_task_bus(bus.clone());
        let cancel = CancellationToken::new();

        for (template, label) in [
            (TaskTemplate::Recon, "recon"),
            (TaskTemplate::Review, "review"),
        ] {
            let mut request: SubmitTaskRequest = serde_json::from_value(serde_json::json!({
                "prompt": "Inspect only",
                "template": label
            }))
            .unwrap();
            request.template = Some(template);
            let task = bus.submit_task(request).unwrap();

            assert!(core.check_mutation().is_err());

            let patch_err = core
                .safe_patch(
                    SafePatchArgs {
                        edits: vec![
                            PatchEdit {
                                path: "note.txt".into(),
                                old_str: "Inspect".into(),
                                new_str: "Mutated".into(),
                                expect: None,
                                expected_sha256: None,
                                create: false,
                                ..Default::default()
                            },
                            PatchEdit {
                                path: "new.txt".into(),
                                old_str: String::new(),
                                new_str: "created".into(),
                                expect: None,
                                expected_sha256: None,
                                create: true,
                                ..Default::default()
                            },
                        ],
                        verify: None,
                        ..Default::default()
                    },
                    cancel.clone(),
                )
                .await;
            assert!(patch_err.starts_with("[ERROR]"), "{patch_err}");
            assert_eq!(
                fs::read_to_string(root.join("note.txt")).unwrap(),
                "Inspect this read-only content"
            );
            assert!(!root.join("new.txt").exists());

            let rollback_err = core.rollback_last(RollbackLastArgs::default()).await;
            assert!(rollback_err.starts_with("[ERROR]"), "{rollback_err}");

            let scoped_err = core
                .scoped_exec(
                    ScopedExecArgs {
                        preset: "cargo_check".into(),
                        args: None,
                        timeout_ms: None,
                    },
                    cancel.clone(),
                )
                .await;
            assert!(scoped_err.starts_with("[ERROR]"), "{scoped_err}");

            let shell_err = core
                .shell_exec(
                    ShellExecArgs {
                        command: "echo should_not_run > ran.txt".into(),
                        subpath: None,
                        shell: None,
                        timeout_ms: None,
                        ..Default::default()
                    },
                    cancel.clone(),
                )
                .await;
            let shell_json: serde_json::Value = serde_json::from_str(&shell_err).unwrap();
            assert!(shell_json["error"].as_str().is_some(), "{shell_err}");
            assert!(!root.join("ran.txt").exists());

            assert!(
                core.code_search(CodeSearchArgs {
                    pattern: "Inspect".into(),
                    subpath: None,
                    glob: None,
                    context: Some(0),
                    max_hits: Some(1),
                })
                .contains("Inspect")
            );

            bus.finalize_task(
                &task.task_id,
                FinalizeTaskRequest {
                    status: TaskStatus::Completed,
                    summary: None,
                    changed_files: vec![],
                    verification: None,
                    blockers: vec![],
                    questions: vec![],
                    risk_points: vec![],
                    abort_inflight: false,
                    approval_card: false,
                    actual_model: None,
                    error_code: None,
                    duration_ms: None,
                    approval_tool: None,
                },
            )
            .unwrap();
        }

        let after_done = core
            .safe_patch(
                SafePatchArgs {
                    edits: vec![PatchEdit {
                        path: "note.txt".into(),
                        old_str: "Inspect".into(),
                        new_str: "Updated".into(),
                        expect: None,
                        expected_sha256: None,
                        create: false,
                        ..Default::default()
                    }],
                    verify: None,
                    ..Default::default()
                },
                cancel,
            )
            .await;
        assert!(after_done.starts_with("[SNAPSHOT]"), "{after_done}");
    }

    #[test]
    fn safe_mode_hides_shell_exec_and_full_mode_exposes_it() {
        let (_directory, safe) = server();
        assert!(!safe.allow_shell_exec());
        let safe_info = safe.get_info();
        assert_eq!(safe_info.protocol_version, ProtocolVersion::V_2025_11_25);
        assert!(
            safe_info
                .instructions
                .as_deref()
                .unwrap()
                .contains("safe mode")
        );
        assert_eq!(safe.supported_protocol_versions().len(), 2);
        let safe_defs = tool_definitions(false);
        assert_eq!(safe_defs.len(), 11);
        assert_eq!(
            safe_defs
                .iter()
                .map(|t| t.name.as_ref())
                .collect::<Vec<_>>(),
            [
                "workspace_snapshot",
                "code_outline",
                "code_search",
                "code_context",
                "batch_search",
                "batch_read",
                "git_diff",
                "run_checks",
                "safe_patch",
                "scoped_exec",
                "rollback_last",
            ]
        );
        assert!(safe.get_tool("shell_exec").is_none());
        assert!(safe.get_tool("shell_task").is_none());

        let (_directory, full) = server_with_shell();
        assert!(full.allow_shell_exec());
        assert!(
            full.get_info()
                .instructions
                .as_deref()
                .unwrap()
                .contains("full mode")
        );
        let full_defs = tool_definitions(true);
        assert_eq!(full_defs.len(), 13);
        assert_eq!(
            full_defs
                .iter()
                .map(|t| t.name.as_ref())
                .collect::<Vec<_>>(),
            [
                "workspace_snapshot",
                "code_outline",
                "code_search",
                "code_context",
                "batch_search",
                "batch_read",
                "git_diff",
                "run_checks",
                "safe_patch",
                "scoped_exec",
                "shell_exec",
                "shell_task",
                "rollback_last",
            ]
        );
        assert!(full.get_tool("shell_exec").is_some());
        assert!(full.get_tool("shell_task").is_some());

        for (index, tool) in full_defs.iter().enumerate() {
            let wire = serde_json::to_value(tool).unwrap();
            assert_eq!(wire["annotations"]["readOnlyHint"], index < 8);
            assert_eq!(wire["annotations"]["destructiveHint"], index >= 8);
            assert_eq!(wire["inputSchema"]["type"], "object");
            assert_eq!(wire["inputSchema"]["additionalProperties"], false);
        }
    }

    #[tokio::test]
    async fn safe_mode_rejects_direct_shell_exec_without_executing() {
        let (_directory, server) = server();
        let request = CallToolRequestParams::new("shell_exec");
        let error = server
            .guarded_call(request, CancellationToken::new())
            .await
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::METHOD_NOT_FOUND);
        assert!(
            error.message.contains("shell_exec is disabled"),
            "{error:?}"
        );
        assert_eq!(server.guard.cancel_all(), 0);
    }

    #[tokio::test]
    async fn abort_cancels_guarded_calls_and_cleans_registry() {
        let (_directory, server) = server();
        let core = server.core();
        let lock = core.mutation.lock().await;
        let running = server.clone();
        let call = tokio::spawn(async move {
            running
                .guarded_call(
                    CallToolRequestParams::new("workspace_snapshot"),
                    CancellationToken::new(),
                )
                .await
        });
        while server.guard.cancel_all() == 0 {
            tokio::task::yield_now().await;
        }
        let output =
            serde_json::to_value(ServerResult::from(call.await.unwrap().unwrap())).unwrap();
        assert_eq!(output["isError"], true);
        assert!(
            output["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("cancelled")
        );
        assert_eq!(server.guard.cancel_all(), 0);
        drop(lock);
    }

    #[tokio::test]
    async fn dropped_handler_does_not_leak_guard_registration() {
        let (_directory, server) = server();
        let core = server.core();
        let lock = core.mutation.lock().await;
        let running = server.clone();
        let call = tokio::spawn(async move {
            running
                .guarded_call(
                    CallToolRequestParams::new("workspace_snapshot"),
                    CancellationToken::new(),
                )
                .await
        });
        while server.next_call.load(Ordering::Relaxed) == 1 {
            tokio::task::yield_now().await;
        }
        tokio::task::yield_now().await;
        call.abort();
        assert!(call.await.unwrap_err().is_cancelled());
        assert_eq!(server.guard.cancel_all(), 0);
        drop(lock);
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn shell_mcp_call_can_run_longer_than_the_ordinary_twenty_second_guard() {
        let (_directory, server) = server_with_shell();
        let mut request = CallToolRequestParams::new("shell_exec");
        request.arguments = Some(
            serde_json::from_value(serde_json::json!({
                "command": "Start-Sleep -Seconds 21; [Console]::Write('completed after 20s')",
                // Keep execution above the ordinary 20s guard, with enough
                // allowance for PowerShell startup on a loaded Windows runner.
                "timeout_ms": 60_000,
            }))
            .unwrap(),
        );
        let result = server
            .guarded_call(request, CancellationToken::new())
            .await
            .unwrap();
        let wire = serde_json::to_value(ServerResult::from(result)).unwrap();
        assert_ne!(wire["isError"], true, "{wire}");
        let text = wire["content"][0]["text"].as_str().unwrap();
        let result: serde_json::Value = serde_json::from_str(text).unwrap();
        assert_eq!(result["timed_out"], false, "{text}");
        assert_eq!(result["exit_code"], 0, "{text}");
        assert!(
            result["stdout"]
                .as_str()
                .unwrap()
                .contains("completed after 20s")
        );
        assert_eq!(server.guard.cancel_all(), 0);
    }

    #[tokio::test]
    async fn queued_tool_really_times_out_at_twenty_seconds() {
        let (_directory, server) = server();
        let core = server.core();
        let lock = core.mutation.lock().await;
        let start = Instant::now();
        let output = tokio::time::timeout(
            Duration::from_secs(25),
            server.guarded_call(
                CallToolRequestParams::new("workspace_snapshot"),
                CancellationToken::new(),
            ),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(start.elapsed() >= Duration::from_millis(HARD_TIMEOUT_MS));
        let wire = serde_json::to_value(ServerResult::from(output)).unwrap();
        assert_eq!(wire["isError"], true);
        assert!(
            wire["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("20000")
        );
        assert_eq!(server.guard.cancel_all(), 0);
        drop(lock);
    }

    #[test]
    fn acceptance_guard_timeout_scales_across_multiple_commands_up_to_one_hour() {
        assert_eq!(acceptance_guard_timeout_ms(180, 1), 210_000);
        assert_eq!(acceptance_guard_timeout_ms(300, 3), 930_000);
        assert_eq!(acceptance_guard_timeout_ms(600, 10), 3_600_000);
    }

    #[test]
    fn code_search_unrestricted_applies_relative_glob_outside_sandbox_root() {
        let directory = tempdir().unwrap();
        let root = directory.path().join("root");
        let external = directory.path().join("external");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(external.join("nested")).unwrap();
        fs::write(
            external.join("nested/hit.rs"),
            "const TARGET_TOKEN: i32 = 42;\n",
        )
        .unwrap();
        fs::write(
            external.join("nested/skip.txt"),
            "const TARGET_TOKEN: i32 = 99;\n",
        )
        .unwrap();

        let allowlist = directory.path().join("allowlist.toml");
        fs::write(&allowlist, include_str!("../../allowlist.toml")).unwrap();
        let core = AgentTools::new_with_options(&root, allowlist, true, Vec::new()).unwrap();

        let output = core.code_search(CodeSearchArgs {
            pattern: "TARGET_TOKEN".into(),
            subpath: Some(external.to_string_lossy().into_owned()),
            glob: Some("*.rs".into()),
            context: Some(0),
            max_hits: Some(10),
        });
        assert!(output.contains("hit.rs"), "expected hit.rs in: {output}");
        assert!(
            !output.contains("skip.txt"),
            "unexpected skip.txt in: {output}"
        );
    }

    fn minimal_png(width: u32, height: u32) -> Vec<u8> {
        let mut out = Vec::from(*b"\x89PNG\r\n\x1a\n");
        out.extend_from_slice(&13u32.to_be_bytes());
        out.extend_from_slice(b"IHDR");
        out.extend_from_slice(&width.to_be_bytes());
        out.extend_from_slice(&height.to_be_bytes());
        out.extend_from_slice(&[8, 2, 0, 0, 0]);
        out.extend_from_slice(&[0; 4]);
        out
    }

    fn minimal_jpeg(sof_marker: u8, width: u16, height: u16) -> Vec<u8> {
        let mut out = vec![0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x04, 0x00, 0x00];
        out.extend_from_slice(&[0xFF, sof_marker, 0x00, 0x0B, 0x08]);
        out.extend_from_slice(&height.to_be_bytes());
        out.extend_from_slice(&width.to_be_bytes());
        out.extend_from_slice(&[0x01, 0x01, 0x11, 0x00, 0xFF, 0xD9]);
        out
    }

    fn minimal_webp_vp8(width: u16, height: u16) -> Vec<u8> {
        let mut out = vec![0u8; 30];
        out[0..4].copy_from_slice(b"RIFF");
        out[8..12].copy_from_slice(b"WEBP");
        out[12..16].copy_from_slice(b"VP8 ");
        out[23..26].copy_from_slice(&[0x9D, 0x01, 0x2A]);
        out[26..28].copy_from_slice(&(width & 0x3FFF).to_le_bytes());
        out[28..30].copy_from_slice(&(height & 0x3FFF).to_le_bytes());
        out
    }

    fn minimal_webp_vp8l(width: u32, height: u32) -> Vec<u8> {
        let mut out = vec![0u8; 25];
        out[0..4].copy_from_slice(b"RIFF");
        out[8..12].copy_from_slice(b"WEBP");
        out[12..16].copy_from_slice(b"VP8L");
        out[20] = 0x2F;
        let bits = ((width - 1) & 0x3FFF) | (((height - 1) & 0x3FFF) << 14);
        out[21..25].copy_from_slice(&bits.to_le_bytes());
        out
    }

    fn minimal_webp_vp8x(width: u32, height: u32) -> Vec<u8> {
        let mut out = vec![0u8; 30];
        out[0..4].copy_from_slice(b"RIFF");
        out[8..12].copy_from_slice(b"WEBP");
        out[12..16].copy_from_slice(b"VP8X");
        let w = width - 1;
        let h = height - 1;
        out[24] = (w & 0xFF) as u8;
        out[25] = ((w >> 8) & 0xFF) as u8;
        out[26] = ((w >> 16) & 0xFF) as u8;
        out[27] = (h & 0xFF) as u8;
        out[28] = ((h >> 8) & 0xFF) as u8;
        out[29] = ((h >> 16) & 0xFF) as u8;
        out
    }

    fn minimal_gif89a(width: u16, height: u16) -> Vec<u8> {
        let mut out = Vec::from(*b"GIF89a");
        out.extend_from_slice(&width.to_le_bytes());
        out.extend_from_slice(&height.to_le_bytes());
        out.extend_from_slice(&[0, 0, 0]);
        out
    }

    #[tokio::test]
    async fn read_image_gating_formats_limits_and_isolation() {
        use crate::sandbox::ReadRootSpec;
        use crate::tools::{
            ReadImageArgs, SafePatchArgs, ToolOptions, WorkspaceSnapshotArgs,
            tool_definitions_with_options,
        };
        use base64::{Engine, engine::general_purpose::STANDARD};

        let directory = tempdir().unwrap();
        let root = directory.path().join("root");
        let shots = directory.path().join("shots");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&shots).unwrap();
        let allowlist = directory.path().join("allowlist.toml");
        fs::write(&allowlist, include_str!("../../allowlist.toml")).unwrap();

        // Disabled by default -> omitted from list_tools and rejected with -32601
        assert!(
            tool_definitions_with_options(ToolOptions::default())
                .iter()
                .all(|t| t.name != "read_image")
        );
        let (_dir_safe, safe_server) = server();
        let err = safe_server
            .guarded_call(
                CallToolRequestParams::new("read_image"),
                CancellationToken::new(),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::METHOD_NOT_FOUND);

        // Enabled -> listed with readOnlyHint: true
        let enabled_defs = tool_definitions_with_options(ToolOptions {
            allow_shell_exec: false,
            enable_delegate: false,
            allow_read_image: true,
        });
        let read_image_def = enabled_defs
            .iter()
            .find(|t| t.name == "read_image")
            .unwrap();
        let wire = serde_json::to_value(read_image_def).unwrap();
        assert_eq!(wire["annotations"]["readOnlyHint"], true);

        let core = AgentTools::new_with_read_options(
            &root,
            &allowlist,
            false,
            vec![allowlist.clone()],
            vec![ReadRootSpec {
                alias: Some("shots".into()),
                path: shots.clone(),
            }],
            false,
        )
        .unwrap()
        .with_read_image(true);

        // Write valid images in both root and @shots
        let png_bytes = minimal_png(320, 240);
        let jpg_sof0 = minimal_jpeg(0xC0, 640, 480);
        let jpg_sof2 = minimal_jpeg(0xC2, 800, 600);
        let webp_vp8 = minimal_webp_vp8(100, 50);
        let webp_vp8l = minimal_webp_vp8l(120, 90);
        let webp_vp8x = minimal_webp_vp8x(1920, 1080);
        let gif_bytes = minimal_gif89a(64, 32);

        fs::write(shots.join("ui.png"), &png_bytes).unwrap();
        fs::write(root.join("base.jpg"), &jpg_sof0).unwrap();
        fs::write(root.join("prog.jpg"), &jpg_sof2).unwrap();
        fs::write(root.join("vp8.webp"), &webp_vp8).unwrap();
        fs::write(root.join("vp8l.webp"), &webp_vp8l).unwrap();
        fs::write(root.join("vp8x.webp"), &webp_vp8x).unwrap();
        fs::write(root.join("anim.gif"), &gif_bytes).unwrap();

        // Large PNG (> 96 KiB base64) to prove bypass of max_response_bytes
        let mut big_png = minimal_png(1024, 1024);
        big_png.resize(120 * 1024, 0xAA);
        fs::write(root.join("big.png"), &big_png).unwrap();

        // Disguised & sensitive files
        fs::write(
            root.join("fake.png"),
            b"<svg xmlns='http://www.w3.org/2000/svg'></svg>",
        )
        .unwrap();
        fs::write(root.join("fake.jpg"), b"<html><body>nope</body></html>").unwrap();
        fs::write(root.join("bmp.bmp"), b"BM\x00\x00\x00\x00").unwrap();
        fs::write(root.join("heic.heic"), b"\x00\x00\x00\x18ftypheic").unwrap();
        fs::write(root.join("plain.txt"), b"hello world").unwrap();
        fs::write(root.join("trunc.png"), b"\x89PNG\r\n\x1a\n").unwrap();
        for sens in [
            ".env",
            ".env.local",
            "id_rsa",
            "cert.pem",
            "secret.key",
            "bundle.p12",
        ] {
            fs::write(shots.join(sens), &png_bytes).unwrap();
        }

        // Verify valid images via MCP server call_tool
        let mcp = McpServer::new(core, ExecutionGuard::new());
        let mut args_map = serde_json::Map::new();
        args_map.insert(
            "path".into(),
            serde_json::Value::String("@shots/ui.png".into()),
        );
        let res = mcp
            .guarded_call(
                CallToolRequestParams::new("read_image").with_arguments(args_map),
                CancellationToken::new(),
            )
            .await
            .unwrap();
        let wire_res = serde_json::to_value(ServerResult::from(res)).unwrap();
        assert_eq!(wire_res["isError"], false);
        let content_arr = wire_res["content"].as_array().unwrap();
        assert_eq!(content_arr.len(), 2);
        let meta_text = content_arr[0]["text"].as_str().unwrap();
        assert!(meta_text.contains("@shots/ui.png"), "{meta_text}");
        assert!(meta_text.contains("320x240"), "{meta_text}");
        assert!(meta_text.contains("image/png"), "{meta_text}");
        assert_eq!(content_arr[1]["type"], "image");
        assert_eq!(content_arr[1]["mimeType"], "image/png");
        let b64_data = content_arr[1]["data"].as_str().unwrap();
        assert_eq!(STANDARD.decode(b64_data).unwrap(), png_bytes);

        let cancel = CancellationToken::new();
        let c = mcp.core();
        for (file, expected_mime, expected_dims) in [
            ("base.jpg", "image/jpeg", "640x480"),
            ("prog.jpg", "image/jpeg", "800x600"),
            ("vp8.webp", "image/webp", "100x50"),
            ("vp8l.webp", "image/webp", "120x90"),
            ("vp8x.webp", "image/webp", "1920x1080"),
            ("anim.gif", "image/gif", "64x32"),
            ("big.png", "image/png", "1024x1024"),
        ] {
            let blocks = c
                .read_image_inner(
                    ReadImageArgs {
                        path: file.into(),
                        max_bytes: None,
                    },
                    &cancel,
                )
                .unwrap();
            assert_eq!(blocks.len(), 2);
            let meta_val = serde_json::to_value(&blocks[0]).unwrap();
            let meta = meta_val["text"].as_str().unwrap();
            assert!(meta.contains(expected_mime), "{file}: {meta}");
            assert!(meta.contains(expected_dims), "{file}: {meta}");
        }

        // Reject disguised, unsupported, truncated, and sensitive files
        for bad in [
            "fake.png",
            "fake.jpg",
            "bmp.bmp",
            "heic.heic",
            "plain.txt",
            "trunc.png",
            "@shots/.env",
            "@shots/.env.local",
            "@shots/id_rsa",
            "@shots/cert.pem",
            "@shots/secret.key",
            "@shots/bundle.p12",
        ] {
            assert!(
                c.read_image_inner(
                    ReadImageArgs {
                        path: bad.into(),
                        max_bytes: None,
                    },
                    &cancel,
                )
                .is_err(),
                "expected error for {bad}"
            );
        }

        // max_bytes checks
        assert!(
            c.read_image_inner(
                ReadImageArgs {
                    path: "base.jpg".into(),
                    max_bytes: Some(0),
                },
                &cancel,
            )
            .is_err()
        );
        assert!(
            c.read_image_inner(
                ReadImageArgs {
                    path: "base.jpg".into(),
                    max_bytes: Some(8 * 1024 * 1024 + 1),
                },
                &cancel,
            )
            .is_err()
        );
        assert!(
            c.read_image_inner(
                ReadImageArgs {
                    path: "big.png".into(),
                    max_bytes: Some(1024),
                },
                &cancel,
            )
            .is_err()
        );

        // Security isolation: shell_exec cwd, safe_patch, workspace_snapshot, get_info
        assert!(
            crate::shell::resolve_cwd_with_sandbox(
                &crate::sandbox::SandboxPath::new(&root)
                    .unwrap()
                    .with_read_roots(vec![ReadRootSpec {
                        alias: Some("shots".into()),
                        path: shots.clone(),
                    }])
                    .unwrap(),
                Some("@shots"),
            )
            .is_err()
        );
        let patch_out = c
            .safe_patch(
                SafePatchArgs {
                    edits: vec![crate::tools::PatchEdit {
                        path: "@shots/new.txt".into(),
                        old_str: String::new(),
                        new_str: "bad".into(),
                        expect: None,
                        expected_sha256: None,
                        create: true,
                        ..Default::default()
                    }],
                    verify: None,
                    ..Default::default()
                },
                cancel.clone(),
            )
            .await;
        assert!(patch_out.starts_with("[ERROR]"), "{patch_out}");

        let snap = c.workspace_snapshot(WorkspaceSnapshotArgs::default()).await;
        assert!(snap.contains("@shots"), "{snap}");
        assert!(
            !snap.contains(&shots.to_string_lossy().to_string()),
            "workspace_snapshot leaked raw host path: {snap}"
        );
        let info = mcp.get_info();
        let instr = info.instructions.as_deref().unwrap();
        assert!(instr.contains("@shots"), "{instr}");
        assert!(
            !instr.contains(&shots.to_string_lossy().to_string()),
            "SERVER_INSTRUCTIONS leaked raw host path: {instr}"
        );
    }

    #[test]
    fn worker_tools_advertise_task_id_but_batch_orchestration_does_not() {
        let defs = crate::tools::tool_definitions_with_options(crate::tools::ToolOptions {
            allow_shell_exec: true,
            enable_delegate: true,
            allow_read_image: true,
        });
        assert!(!defs.is_empty());
        for tool in &defs {
            let props = tool
                .input_schema
                .get("properties")
                .and_then(|v| v.as_object())
                .unwrap_or_else(|| panic!("tool {} missing properties object", tool.name));
            if matches!(
                tool.name.as_ref(),
                "batch_submit"
                    | "batch_status"
                    | "batch_concurrency_advice"
                    | "batch_wait"
                    | "batch_cancel"
                    | "batch_list"
            ) {
                let output_schema = tool
                    .output_schema
                    .as_ref()
                    .unwrap_or_else(|| panic!("batch tool {} missing outputSchema", tool.name));
                assert_eq!(
                    output_schema.get("type").and_then(|v| v.as_str()),
                    Some("object")
                );
                let output_properties = output_schema
                    .get("properties")
                    .and_then(|value| value.as_object())
                    .expect("batch outputSchema properties");
                let required_properties: &[&str] = if tool.name == "batch_concurrency_advice" {
                    &[
                        "ok",
                        "read_only",
                        "applied",
                        "recommended_max_parallel",
                        "reasons",
                    ]
                } else {
                    &["ok", "error", "batch_id", "status", "next_token"]
                };
                for property in required_properties {
                    assert!(
                        output_properties.contains_key(*property),
                        "batch outputSchema missing {property}"
                    );
                }
                assert!(
                    !props.contains_key("task_id"),
                    "host batch tool {} must not inherit the worker task_id",
                    tool.name
                );
            } else if tool.name.as_ref() == "workspace_switch" {
                assert!(
                    !props.contains_key("task_id"),
                    "lead tool workspace_switch must not inherit the worker task_id"
                );
            } else {
                assert!(
                    props.contains_key("task_id"),
                    "worker tool {} missing task_id in inputSchema.properties",
                    tool.name
                );
            }
        }
    }

    #[tokio::test]
    async fn swarm_routing_isolates_concurrent_worktrees_and_fails_closed() {
        let dir = tempdir().unwrap();
        let default_root = dir.path().join("default");
        let wt_a = dir.path().join("wt_a");
        let wt_b = dir.path().join("wt_b");
        fs::create_dir_all(&default_root).unwrap();
        fs::create_dir_all(&wt_a).unwrap();
        fs::create_dir_all(&wt_b).unwrap();
        fs::write(wt_a.join("file.txt"), "alpha-only\n").unwrap();
        fs::write(wt_b.join("file.txt"), "beta-only\n").unwrap();
        let allowlist = dir.path().join("allowlist.toml");
        fs::write(&allowlist, include_str!("../../allowlist.toml")).unwrap();

        let bus = std::sync::Arc::new(TaskBus::load(&default_root).unwrap());
        let default_tools = AgentTools::new(&default_root, &allowlist)
            .unwrap()
            .with_task_bus(bus.clone());
        let req_a: SubmitTaskRequest = serde_json::from_value(serde_json::json!({
            "prompt": "task A",
            "allow_concurrent": true,
            "require_task_id": true
        }))
        .unwrap();
        let req_b: SubmitTaskRequest = serde_json::from_value(serde_json::json!({
            "prompt": "task B",
            "allow_concurrent": true,
            "require_task_id": true
        }))
        .unwrap();
        let rec_a = bus.submit_task(req_a).unwrap();
        let rec_b = bus.submit_task(req_b).unwrap();

        let tools_a = AgentTools::new(&wt_a, &allowlist)
            .unwrap()
            .with_task_bus(bus.clone())
            .with_bound_task(rec_a.task_id.clone())
            .with_write_confinement(true);
        let tools_b = AgentTools::new(&wt_b, &allowlist)
            .unwrap()
            .with_task_bus(bus.clone())
            .with_bound_task(rec_b.task_id.clone())
            .with_write_confinement(true);

        let registry: crate::tools::TaskToolsRegistry =
            std::sync::Arc::new(std::sync::RwLock::new(std::collections::HashMap::from([
                (rec_a.task_id.clone(), std::sync::Arc::new(tools_a)),
                (rec_b.task_id.clone(), std::sync::Arc::new(tools_b)),
            ])));
        let server = McpServer::from_shared_with_registry(
            std::sync::Arc::new(std::sync::RwLock::new(std::sync::Arc::new(default_tools))),
            registry.clone(),
            ExecutionGuard::new(),
            crate::tools::ToolOptions {
                allow_shell_exec: false,
                enable_delegate: true,
                allow_read_image: false,
            },
        );
        let cancel = CancellationToken::new();

        let call_read = |tid: Option<&str>| {
            let mut args = serde_json::Map::new();
            args.insert(
                "items".into(),
                serde_json::json!([{"path": "file.txt", "start_line": 1, "end_line": 5}]),
            );
            if let Some(id) = tid {
                args.insert("task_id".into(), serde_json::Value::String(id.into()));
            }
            CallToolRequestParams::new("batch_read").with_arguments(args)
        };

        let resp_a = server
            .guarded_call(call_read(Some(&rec_a.task_id)), cancel.clone())
            .await
            .unwrap();
        let wire_a = serde_json::to_value(ServerResult::from(resp_a)).unwrap();
        let text_a = wire_a["content"][0]["text"].as_str().unwrap();
        assert_ne!(wire_a["isError"], true, "{text_a}");
        assert!(text_a.contains("alpha-only") && !text_a.contains("beta-only"));

        let resp_b = server
            .guarded_call(call_read(Some(&rec_b.task_id)), cancel.clone())
            .await
            .unwrap();
        let wire_b = serde_json::to_value(ServerResult::from(resp_b)).unwrap();
        let text_b = wire_b["content"][0]["text"].as_str().unwrap();
        assert_ne!(wire_b["isError"], true, "{text_b}");
        assert!(text_b.contains("beta-only") && !text_b.contains("alpha-only"));

        let mut patch_args = serde_json::Map::new();
        patch_args.insert("task_id".into(), serde_json::json!(rec_a.task_id));
        patch_args.insert(
            "edits".into(),
            serde_json::json!([{
                "path": "file.txt",
                "old_str": "alpha-only",
                "new_str": "alpha-patched"
            }]),
        );
        let patch_resp = server
            .guarded_call(
                CallToolRequestParams::new("safe_patch").with_arguments(patch_args),
                cancel.clone(),
            )
            .await
            .unwrap();
        let patch_wire = serde_json::to_value(ServerResult::from(patch_resp)).unwrap();
        assert_ne!(patch_wire["isError"], true, "{patch_wire}");
        assert_eq!(
            fs::read_to_string(wt_a.join("file.txt")).unwrap(),
            "alpha-patched\n"
        );
        assert_eq!(
            fs::read_to_string(wt_b.join("file.txt")).unwrap(),
            "beta-only\n"
        );

        let missing = server
            .guarded_call(call_read(None), cancel.clone())
            .await
            .unwrap();
        let missing_wire = serde_json::to_value(ServerResult::from(missing)).unwrap();
        assert_eq!(missing_wire["isError"], true);
        assert!(
            missing_wire["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("task_id is required")
        );

        let unknown = server
            .guarded_call(call_read(Some("t_unknown")), cancel.clone())
            .await
            .unwrap();
        let unknown_wire = serde_json::to_value(ServerResult::from(unknown)).unwrap();
        assert_eq!(unknown_wire["isError"], true);
        assert!(
            unknown_wire["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("unknown task_id")
        );

        bus.cancel_task(&rec_b.task_id).unwrap();
        registry.write().unwrap().remove(&rec_b.task_id);
        let terminal = server
            .guarded_call(call_read(Some(&rec_b.task_id)), cancel)
            .await
            .unwrap();
        let terminal_wire = serde_json::to_value(ServerResult::from(terminal)).unwrap();
        assert_eq!(terminal_wire["isError"], true);
        assert!(
            terminal_wire["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("already finalized")
        );
    }

    #[tokio::test]
    async fn isolated_unrestricted_agent_tools_rejects_external_write() {
        let dir = tempdir().unwrap();
        let wt = dir.path().join("wt");
        let outside = dir.path().join("outside");
        fs::create_dir_all(&wt).unwrap();
        fs::create_dir_all(&outside).unwrap();
        let external_existing = outside.join("secret.txt");
        let external_new = outside.join("new.txt");
        fs::write(&external_existing, "untouched").unwrap();
        let allowlist = dir.path().join("allowlist.toml");
        fs::write(&allowlist, include_str!("../../allowlist.toml")).unwrap();

        let tools = AgentTools::new_with_options(&wt, &allowlist, true, vec![allowlist.clone()])
            .unwrap()
            .with_isolation("iso-branch".into(), None);
        assert!(tools.is_unrestricted());
        assert!(tools.confines_writes_to_root());

        let cancel = CancellationToken::new();
        let edit_out = tools
            .safe_patch(
                crate::tools::SafePatchArgs {
                    edits: vec![crate::tools::PatchEdit {
                        path: external_existing.to_string_lossy().into_owned(),
                        old_str: "untouched".into(),
                        new_str: "pwned".into(),
                        expect: None,
                        expected_sha256: None,
                        create: false,
                        ..Default::default()
                    }],
                    verify: None,
                    ..Default::default()
                },
                cancel.clone(),
            )
            .await;
        assert!(
            edit_out.contains("isolated workspace confines writes to the task worktree root"),
            "{edit_out}"
        );
        assert_eq!(fs::read_to_string(&external_existing).unwrap(), "untouched");

        let create_out = tools
            .safe_patch(
                crate::tools::SafePatchArgs {
                    edits: vec![crate::tools::PatchEdit {
                        path: external_new.to_string_lossy().into_owned(),
                        old_str: String::new(),
                        new_str: "pwned".into(),
                        expect: None,
                        expected_sha256: None,
                        create: true,
                        ..Default::default()
                    }],
                    verify: None,
                    ..Default::default()
                },
                cancel,
            )
            .await;
        assert!(
            create_out.contains("isolated workspace confines writes to the task worktree root"),
            "{create_out}"
        );
        assert!(!external_new.exists());
    }

    fn delegate_server() -> (TempDir, McpServer, std::sync::Arc<TaskBus>) {
        let directory = tempdir().unwrap();
        let root = directory.path().join("root");
        fs::create_dir_all(&root).unwrap();
        let allowlist = directory.path().join("allowlist.toml");
        fs::write(&allowlist, include_str!("../../allowlist.toml")).unwrap();
        let bus = std::sync::Arc::new(TaskBus::load(&root).unwrap());
        let core = AgentTools::new(&root, allowlist)
            .unwrap()
            .with_task_bus(bus.clone());
        let mcp = McpServer::new(core, ExecutionGuard::new());
        (directory, mcp, bus)
    }

    #[test]
    fn list_tools_and_get_info_respect_three_role_matrix() {
        use crate::local_request::RequestRole;

        let (_dir, server, _bus) = delegate_server();

        let names = |role: RequestRole| -> Vec<String> {
            server
                .tools_for_role(role)
                .into_iter()
                .map(|t| t.name.into_owned())
                .collect()
        };

        let local = names(RequestRole::LocalHost);
        for expected in [
            "workspace_snapshot",
            "get_pending_task",
            "report_task_done",
            "batch_submit",
            "batch_status",
            "batch_concurrency_advice",
            "batch_wait",
            "batch_cancel",
            "batch_list",
            "workspace_switch",
        ] {
            assert!(
                local.iter().any(|n| n == expected),
                "LocalHost missing {expected}: {local:?}"
            );
        }

        let lead_tools = server.tools_for_role(RequestRole::WebLead);
        let lead: Vec<String> = lead_tools.iter().map(|t| t.name.to_string()).collect();
        for expected in [
            "workspace_snapshot",
            "batch_submit",
            "batch_status",
            "batch_concurrency_advice",
            "batch_wait",
            "batch_cancel",
            "batch_list",
            "workspace_switch",
        ] {
            assert!(
                lead.iter().any(|n| n == expected),
                "WebLead missing {expected}: {lead:?}"
            );
        }
        for forbidden in ["get_pending_task", "report_task_done"] {
            assert!(
                !lead.iter().any(|n| n == forbidden),
                "WebLead must not see {forbidden}"
            );
        }

        let batch_list_wire = serde_json::to_value(
            lead_tools
                .iter()
                .find(|t| t.name == "batch_list")
                .expect("batch_list"),
        )
        .unwrap();
        assert_eq!(batch_list_wire["annotations"]["readOnlyHint"], true);
        assert_eq!(batch_list_wire["annotations"]["destructiveHint"], false);

        let switch_wire = serde_json::to_value(
            lead_tools
                .iter()
                .find(|t| t.name == "workspace_switch")
                .expect("workspace_switch"),
        )
        .unwrap();
        assert_eq!(switch_wire["annotations"]["readOnlyHint"], false);
        assert_eq!(switch_wire["annotations"]["destructiveHint"], true);

        let worker = names(RequestRole::Worker);
        for expected in ["workspace_snapshot", "get_pending_task", "report_task_done"] {
            assert!(
                worker.iter().any(|n| n == expected),
                "Worker missing {expected}: {worker:?}"
            );
        }
        for forbidden in [
            "batch_submit",
            "batch_status",
            "batch_concurrency_advice",
            "batch_wait",
            "batch_cancel",
            "batch_list",
            "workspace_switch",
        ] {
            assert!(
                !worker.iter().any(|n| n == forbidden),
                "Worker must not see {forbidden}"
            );
        }

        let lead_server = server.with_endpoint_role(RequestRole::WebLead);
        let lead_instr = lead_server
            .get_info()
            .instructions
            .expect("lead instructions");
        assert!(lead_instr.contains("Web Lead orchestrator"), "{lead_instr}");
        assert!(lead_instr.contains("yield_to_user"), "{lead_instr}");
        assert!(
            !lead_instr.contains("worker sessions call get_pending_task"),
            "{lead_instr}"
        );

        let worker_instr = server.get_info().instructions.expect("worker instructions");
        assert!(
            worker_instr.contains("worker sessions call get_pending_task"),
            "{worker_instr}"
        );
        assert!(
            !worker_instr.contains("Web Lead orchestrator"),
            "{worker_instr}"
        );
    }

    #[tokio::test]
    async fn guarded_call_as_enforces_role_hard_denials_and_anti_recursion() {
        use crate::local_request::RequestRole;

        let (_dir, server, bus) = delegate_server();
        let cancel = CancellationToken::new();

        for tool in [
            "batch_submit",
            "batch_status",
            "batch_concurrency_advice",
            "batch_wait",
            "batch_cancel",
            "batch_list",
            "workspace_switch",
        ] {
            let resp = server
                .guarded_call_as(
                    CallToolRequestParams::new(tool),
                    cancel.clone(),
                    RequestRole::Worker,
                )
                .await
                .unwrap();
            let wire = serde_json::to_value(ServerResult::from(resp)).unwrap();
            assert_eq!(wire["isError"], true, "Worker calling {tool}: {wire}");
        }

        for tool in ["get_pending_task", "report_task_done"] {
            let resp = server
                .guarded_call_as(
                    CallToolRequestParams::new(tool),
                    cancel.clone(),
                    RequestRole::WebLead,
                )
                .await
                .unwrap();
            let wire = serde_json::to_value(ServerResult::from(resp)).unwrap();
            assert_eq!(wire["isError"], true, "WebLead calling {tool}: {wire}");
        }

        let req_depth: serde_json::Map<String, serde_json::Value> =
            serde_json::from_value(serde_json::json!({
                "manifest": { "tasks": [] },
                "depth": 1
            }))
            .unwrap();
        let depth_resp = server
            .guarded_call_as(
                CallToolRequestParams::new("batch_submit").with_arguments(req_depth),
                cancel.clone(),
                RequestRole::WebLead,
            )
            .await
            .unwrap();
        let depth_wire = serde_json::to_value(ServerResult::from(depth_resp)).unwrap();
        assert_eq!(depth_wire["isError"], true, "{depth_wire}");
        assert_eq!(
            depth_wire["structuredContent"]["error"],
            "recursion_blocked"
        );

        let task = bus
            .submit_task(
                serde_json::from_value::<SubmitTaskRequest>(serde_json::json!({
                    "prompt": "active worker",
                    "allow_concurrent": true,
                    "require_task_id": true
                }))
                .unwrap(),
            )
            .unwrap();

        for field in ["caller_task_id", "task_id"] {
            let mut args = serde_json::Map::new();
            args.insert("manifest".into(), serde_json::json!({ "tasks": [] }));
            args.insert(
                field.into(),
                serde_json::Value::String(task.task_id.clone()),
            );
            let resp = server
                .guarded_call_as(
                    CallToolRequestParams::new("batch_submit").with_arguments(args),
                    cancel.clone(),
                    RequestRole::WebLead,
                )
                .await
                .unwrap();
            let wire = serde_json::to_value(ServerResult::from(resp)).unwrap();
            assert_eq!(wire["isError"], true, "field={field}: {wire}");
            assert_eq!(wire["structuredContent"]["error"], "recursion_blocked");
        }
    }

    #[tokio::test]
    async fn web_lead_swarm_inspection_and_main_repo_lease_guards() {
        use crate::local_request::RequestRole;
        use crate::sandbox::SandboxPath;

        let dir = tempdir().unwrap();
        let main_root = dir.path().join("main");
        let wt_iso = dir.path().join("wt_iso");
        fs::create_dir_all(&main_root).unwrap();
        fs::create_dir_all(&wt_iso).unwrap();
        fs::write(main_root.join("main.txt"), "main-original\n").unwrap();
        fs::write(wt_iso.join("worker.txt"), "isolated-worker-secret-view\n").unwrap();
        let allowlist = dir.path().join("allowlist.toml");
        fs::write(&allowlist, include_str!("../../allowlist.toml")).unwrap();

        let bus = std::sync::Arc::new(TaskBus::load(&main_root).unwrap());
        let main_sandbox = SandboxPath::new(&main_root).unwrap();
        let iso_req: SubmitTaskRequest = serde_json::from_value(serde_json::json!({
            "prompt": "isolated worker",
            "allow_concurrent": true,
            "require_task_id": true
        }))
        .unwrap();
        let iso_task = bus
            .submit_task_at(
                iso_req,
                &main_sandbox,
                Some("t_iso_worker".into()),
                Some("gemlatch/t_iso_worker".into()),
            )
            .unwrap();
        bus.claim_pending_task(Some(&iso_task.task_id)).unwrap();

        let default_tools = AgentTools::new(&main_root, &allowlist)
            .unwrap()
            .with_task_bus(bus.clone());
        let iso_tools = AgentTools::new(&wt_iso, &allowlist)
            .unwrap()
            .with_task_bus(bus.clone())
            .with_isolation("gemlatch/t_iso_worker".into(), None)
            .with_bound_task(iso_task.task_id.clone());

        let registry: crate::tools::TaskToolsRegistry =
            std::sync::Arc::new(std::sync::RwLock::new(std::collections::HashMap::from([(
                iso_task.task_id.clone(),
                std::sync::Arc::new(iso_tools),
            )])));
        let server = McpServer::from_shared_with_registry(
            std::sync::Arc::new(std::sync::RwLock::new(std::sync::Arc::new(default_tools))),
            registry,
            ExecutionGuard::new(),
            crate::tools::ToolOptions {
                allow_shell_exec: false,
                enable_delegate: true,
                allow_read_image: false,
            },
        );
        let cancel = CancellationToken::new();

        // 1. Worker without task_id is STILL rejected during swarm
        let worker_no_id = server
            .guarded_call_as(
                CallToolRequestParams::new("workspace_snapshot"),
                cancel.clone(),
                RequestRole::Worker,
            )
            .await
            .unwrap();
        let worker_no_id_wire = serde_json::to_value(ServerResult::from(worker_no_id)).unwrap();
        assert_eq!(worker_no_id_wire["isError"], true);
        assert!(
            worker_no_id_wire["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("task_id is required")
        );

        // 2. WebLead read-only tools WITHOUT task_id succeed on main repo
        let lead_snap = server
            .guarded_call_as(
                CallToolRequestParams::new("workspace_snapshot"),
                cancel.clone(),
                RequestRole::WebLead,
            )
            .await
            .unwrap();
        let lead_snap_wire = serde_json::to_value(ServerResult::from(lead_snap)).unwrap();
        assert_ne!(lead_snap_wire["isError"], true, "{lead_snap_wire}");
        assert!(
            lead_snap_wire["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("main.txt")
        );

        let mut search_args = serde_json::Map::new();
        search_args.insert("pattern".into(), serde_json::json!("main-original"));
        let lead_search = server
            .guarded_call_as(
                CallToolRequestParams::new("code_search").with_arguments(search_args),
                cancel.clone(),
                RequestRole::WebLead,
            )
            .await
            .unwrap();
        let lead_search_wire = serde_json::to_value(ServerResult::from(lead_search)).unwrap();
        assert_ne!(lead_search_wire["isError"], true, "{lead_search_wire}");
        assert!(
            lead_search_wire["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("main-original")
        );

        // 3. WebLead batch_read WITH worker task_id inspects worktree without touching heartbeat
        let before_hb = bus.get_task(&iso_task.task_id).unwrap().mcp_heartbeat;
        let mut inspect_args = serde_json::Map::new();
        inspect_args.insert("task_id".into(), serde_json::json!(iso_task.task_id));
        inspect_args.insert(
            "items".into(),
            serde_json::json!([{"path": "worker.txt", "start_line": 1, "end_line": 5}]),
        );
        let inspect_resp = server
            .guarded_call_as(
                CallToolRequestParams::new("batch_read").with_arguments(inspect_args),
                cancel.clone(),
                RequestRole::WebLead,
            )
            .await
            .unwrap();
        let inspect_wire = serde_json::to_value(ServerResult::from(inspect_resp)).unwrap();
        assert_ne!(inspect_wire["isError"], true, "{inspect_wire}");
        assert!(
            inspect_wire["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("isolated-worker-secret-view")
        );
        let after_hb = bus.get_task(&iso_task.task_id).unwrap().mcp_heartbeat;
        assert_eq!(
            before_hb.completed_calls, after_hb.completed_calls,
            "WebLead read-only inspection must not mutate worker heartbeat"
        );
        assert_eq!(before_hb.in_flight_calls, after_hb.in_flight_calls);
        assert_eq!(
            before_hb.total_tool_duration_ms,
            after_hb.total_tool_duration_ms
        );

        // 4. WebLead safe_patch WITH worker task_id is rejected
        let mut bad_patch_args = serde_json::Map::new();
        bad_patch_args.insert("task_id".into(), serde_json::json!(iso_task.task_id));
        bad_patch_args.insert(
            "edits".into(),
            serde_json::json!([{
                "path": "worker.txt",
                "old_str": "isolated-worker-secret-view",
                "new_str": "mutated"
            }]),
        );
        let bad_patch = server
            .guarded_call_as(
                CallToolRequestParams::new("safe_patch").with_arguments(bad_patch_args),
                cancel.clone(),
                RequestRole::WebLead,
            )
            .await
            .unwrap();
        let bad_patch_wire = serde_json::to_value(ServerResult::from(bad_patch)).unwrap();
        assert_eq!(bad_patch_wire["isError"], true, "{bad_patch_wire}");
        assert_eq!(
            fs::read_to_string(wt_iso.join("worker.txt")).unwrap(),
            "isolated-worker-secret-view\n"
        );

        // 5. With ONLY isolated worker active, WebLead safe_patch on main repo SUCCEEDS
        let mut main_patch_args = serde_json::Map::new();
        main_patch_args.insert(
            "edits".into(),
            serde_json::json!([{
                "path": "main.txt",
                "old_str": "main-original",
                "new_str": "main-updated-by-lead"
            }]),
        );
        let main_patch = server
            .guarded_call_as(
                CallToolRequestParams::new("safe_patch").with_arguments(main_patch_args),
                cancel.clone(),
                RequestRole::WebLead,
            )
            .await
            .unwrap();
        let main_patch_wire = serde_json::to_value(ServerResult::from(main_patch)).unwrap();
        assert_ne!(main_patch_wire["isError"], true, "{main_patch_wire}");
        assert_eq!(
            fs::read_to_string(main_root.join("main.txt")).unwrap(),
            "main-updated-by-lead\n"
        );

        // 6. Add a non-isolated worker -> WebLead safe_patch returns workspace_lease_conflict
        let non_iso_req: SubmitTaskRequest = serde_json::from_value(serde_json::json!({
            "prompt": "non-isolated worker",
            "allow_concurrent": true,
            "require_task_id": true
        }))
        .unwrap();
        let non_iso = bus
            .submit_task_at(non_iso_req, &main_sandbox, Some("t_non_iso".into()), None)
            .unwrap();

        let mut conflict_patch_args = serde_json::Map::new();
        conflict_patch_args.insert(
            "edits".into(),
            serde_json::json!([{
                "path": "main.txt",
                "old_str": "main-updated-by-lead",
                "new_str": "should-be-blocked"
            }]),
        );
        let conflict_resp = server
            .guarded_call_as(
                CallToolRequestParams::new("safe_patch").with_arguments(conflict_patch_args),
                cancel,
                RequestRole::WebLead,
            )
            .await
            .unwrap();
        let conflict_wire = serde_json::to_value(ServerResult::from(conflict_resp)).unwrap();
        assert_eq!(conflict_wire["isError"], true, "{conflict_wire}");
        assert_eq!(
            conflict_wire["structuredContent"]["error"],
            "workspace_lease_conflict"
        );
        assert_eq!(
            conflict_wire["structuredContent"]["conflicting_task_ids"],
            serde_json::json!([non_iso.task_id])
        );
        assert_eq!(
            fs::read_to_string(main_root.join("main.txt")).unwrap(),
            "main-updated-by-lead\n"
        );
    }

    #[tokio::test]
    async fn web_lead_get_tool_hides_worker_delegate_tools_and_blocks_sandbox_switch_and_legacy_isolation()
     {
        use crate::local_request::RequestRole;

        let (dir, server, _bus) = delegate_server();
        let lead_server = server.with_endpoint_role(RequestRole::WebLead);

        // 1. ServerHandler::get_tool hides get_pending_task and report_task_done on WebLead.
        assert!(lead_server.get_tool("get_pending_task").is_none());
        assert!(lead_server.get_tool("report_task_done").is_none());
        assert!(lead_server.get_tool("workspace_snapshot").is_some());
        assert!(lead_server.get_tool("batch_submit").is_some());

        // 2. WebLead workspace_switch is rejected in sandbox mode (!unrestricted_fs).
        let cancel = CancellationToken::new();
        let mut switch_args = serde_json::Map::new();
        switch_args.insert(
            "root".into(),
            serde_json::json!(dir.path().to_str().unwrap()),
        );
        let switch_resp = lead_server
            .guarded_call_as(
                CallToolRequestParams::new("workspace_switch").with_arguments(switch_args),
                cancel.clone(),
                RequestRole::WebLead,
            )
            .await
            .unwrap();
        let switch_wire = serde_json::to_value(ServerResult::from(switch_resp)).unwrap();
        assert_eq!(switch_wire["isError"], true, "{switch_wire}");
        assert_eq!(
            switch_wire["structuredContent"]["error"], "workspace_switch_forbidden",
            "{switch_wire}"
        );

        // 3. WebLead main-repo safe_patch is rejected with workspace_lease_conflict when
        // default_core is swapped to a legacy isolated worktree (isolation_branch.is_some()).
        let iso_dir = tempdir().unwrap();
        let iso_root = iso_dir.path().join("worktree");
        fs::create_dir_all(&iso_root).unwrap();
        fs::write(iso_root.join("file.txt"), "before\n").unwrap();
        let allowlist = iso_dir.path().join("allowlist.toml");
        fs::write(&allowlist, include_str!("../../allowlist.toml")).unwrap();
        let isolated_core = AgentTools::new(&iso_root, &allowlist)
            .unwrap()
            .with_delegate(true)
            .unwrap()
            .with_isolation("gemlatch/legacy-task".into(), None);
        let isolated_server = McpServer::new(isolated_core, ExecutionGuard::new())
            .with_endpoint_role(RequestRole::WebLead);

        let mut patch_args = serde_json::Map::new();
        patch_args.insert(
            "edits".into(),
            serde_json::json!([{
                "path": "file.txt",
                "old_str": "before",
                "new_str": "after"
            }]),
        );
        let patch_resp = isolated_server
            .guarded_call_as(
                CallToolRequestParams::new("safe_patch").with_arguments(patch_args),
                cancel,
                RequestRole::WebLead,
            )
            .await
            .unwrap();
        let patch_wire = serde_json::to_value(ServerResult::from(patch_resp)).unwrap();
        assert_eq!(patch_wire["isError"], true, "{patch_wire}");
        assert_eq!(
            patch_wire["structuredContent"]["error"], "workspace_lease_conflict",
            "{patch_wire}"
        );
        assert_eq!(
            fs::read_to_string(iso_root.join("file.txt")).unwrap(),
            "before\n"
        );
    }
}
