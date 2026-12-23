//! Concurrent read-only allowlist check runner (Wave 2B scaffold).

use tokio_util::sync::CancellationToken;

use super::args::RunChecksArgs;
use super::helpers::problem;
use super::{AgentTools, ToolResult, ToolText};

impl AgentTools {
    pub async fn run_checks(&self, args: RunChecksArgs, cancel: CancellationToken) -> String {
        self.bounded_text(self.run_checks_inner(args, cancel).await)
            .text
    }

    pub(super) async fn run_checks_inner(
        &self,
        _args: RunChecksArgs,
        _cancel: CancellationToken,
    ) -> ToolResult<ToolText> {
        Err(problem("run_checks is not yet implemented"))
    }
}
