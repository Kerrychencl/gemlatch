//! Gemini Web JSON Schema sanitizer (Wave 2B scaffold).

use rmcp::model::Tool;

use crate::local_request::RequestRole;

/// Sanitize MCP tool schemas for Gemini Web Connectors (`Worker` / `WebLead`)
/// while leaving raw `tool_definitions()` and `LocalHost` schemas untouched.
pub(crate) fn sanitize_tools_for_role(_tools: &mut [Tool], _role: RequestRole) {}
