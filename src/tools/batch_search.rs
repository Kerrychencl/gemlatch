//! Multi-query parallel read-only search tool (Wave 2A scaffold).

use tokio_util::sync::CancellationToken;

use super::args::BatchSearchArgs;
use super::helpers::problem;
use super::{AgentTools, ToolResult, ToolText};

impl AgentTools {
    pub async fn batch_search(&self, args: BatchSearchArgs, cancel: CancellationToken) -> String {
        self.bounded_text(self.batch_search_inner(args, cancel).await)
            .text
    }

    pub(super) async fn batch_search_inner(
        &self,
        _args: BatchSearchArgs,
        _cancel: CancellationToken,
    ) -> ToolResult<ToolText> {
        Err(problem("batch_search is not yet implemented"))
    }
}
