//! Supervised background shell task manager and `shell_task` tool (Wave 2B scaffold).

use tokio_util::sync::CancellationToken;

use super::args::ShellTaskArgs;
use super::helpers::problem;
use super::{AgentTools, ToolResult};

/// Tracks supervised background shell processes promoted after Smart Hold.
#[derive(Debug, Default)]
pub(crate) struct ShellTaskManager;

impl ShellTaskManager {
    pub(crate) fn new() -> Self {
        Self
    }

    pub(crate) fn shutdown(&self) {}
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
            Err(error) => serde_json::json!({ "error": error.to_string() }).to_string(),
        }
    }

    pub(super) async fn shell_task_inner(
        &self,
        _args: ShellTaskArgs,
        _cancel: CancellationToken,
        _lead_main_repo: bool,
    ) -> ToolResult<String> {
        Err(problem("shell_task is not yet implemented"))
    }
}
