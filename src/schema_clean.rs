//! Gemini Web JSON Schema sanitizer.
//!
//! Sanitizes MCP `tools/list` schemas for Gemini Web Connectors (`Worker` and
//! `WebLead`) while leaving `LocalHost` and raw `tool_definitions()` untouched.

use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

use rmcp::model::Tool;
use serde_json::{Map, Value};

use crate::local_request::RequestRole;

const INT32_MAX: f64 = 2_147_483_647.0;
const MAX_SCHEMA_DEPTH: usize = 32;

/// Sanitize MCP tool schemas for Gemini Web Connectors (`Worker` / `WebLead`)
/// while leaving raw `tool_definitions()` and `LocalHost` schemas untouched.
pub(crate) fn sanitize_tools_for_role(tools: &mut [Tool], role: RequestRole) {
    if !matches!(role, RequestRole::Worker | RequestRole::WebLead) {
        return;
    }
    for tool in tools {
        let cleaned_input = sanitize_schema_object(&tool.input_schema);
        tool.input_schema = Arc::new(cleaned_input);
        if let Some(output_schema) = &tool.output_schema {
            let cleaned_output = sanitize_schema_object(output_schema);
            tool.output_schema = Some(Arc::new(cleaned_output));
        }
    }
}

fn sanitize_schema_object(root: &Map<String, Value>) -> Map<String, Value> {
    let defs = collect_defs(root);
    let mut visiting = HashSet::new();
    let cleaned = clean_node(&Value::Object(root.clone()), &defs, &mut visiting, 0);
    let mut object = match cleaned {
        Value::Object(map) => map,
        _ => default_object_schema(),
    };
    if !object.contains_key("type") {
        object.insert("type".to_owned(), Value::String("object".to_owned()));
    }
    object
}

fn default_object_schema() -> Map<String, Value> {
    let mut map = Map::new();
    map.insert("type".to_owned(), Value::String("object".to_owned()));
    map
}

fn collect_defs(root: &Map<String, Value>) -> BTreeMap<String, Value> {
    let mut defs = BTreeMap::new();
    for key in ["$defs", "definitions"] {
        if let Some(Value::Object(entries)) = root.get(key) {
            for (name, schema) in entries {
                defs.entry(name.clone()).or_insert_with(|| schema.clone());
            }
        }
    }
    defs
}

fn resolve_ref<'a>(
    pointer: &str,
    defs: &'a BTreeMap<String, Value>,
) -> Option<(&'a str, &'a Value)> {
    let raw_name = pointer
        .strip_prefix("#/$defs/")
        .or_else(|| pointer.strip_prefix("#/definitions/"))?;
    let decoded = raw_name.replace("~1", "/").replace("~0", "~");
    defs.get_key_value(decoded.as_str())
        .map(|(k, v)| (k.as_str(), v))
}

fn is_dropped_keyword(key: &str) -> bool {
    matches!(
        key,
        "$schema"
            | "$id"
            | "$defs"
            | "definitions"
            | "additionalProperties"
            | "propertyNames"
            | "title"
            | "default"
            | "examples"
    )
}

fn is_null_schema(value: &Value) -> bool {
    let Some(map) = value.as_object() else {
        return false;
    };
    match map.get("type") {
        Some(Value::String(kind)) => kind.eq_ignore_ascii_case("null"),
        _ => false,
    }
}

fn extract_string_enum_values(value: &Value) -> Option<Vec<Value>> {
    let map = value.as_object()?;
    if let Some(Value::String(kind)) = map.get("type")
        && !kind.eq_ignore_ascii_case("string")
    {
        return None;
    }
    if let Some(Value::Array(items)) = map.get("enum")
        && !items.is_empty()
        && items.iter().all(Value::is_string)
    {
        return Some(items.clone());
    }
    if let Some(Value::String(single)) = map.get("const") {
        return Some(vec![Value::String(single.clone())]);
    }
    None
}

fn infer_json_type(value: &Value) -> Option<&'static str> {
    match value {
        Value::String(_) => Some("string"),
        Value::Bool(_) => Some("boolean"),
        Value::Number(num) => {
            if num.is_i64() || num.is_u64() {
                Some("integer")
            } else {
                Some("number")
            }
        }
        Value::Array(_) => Some("array"),
        Value::Object(_) => Some("object"),
        Value::Null => None,
    }
}

fn clean_node(
    node: &Value,
    defs: &BTreeMap<String, Value>,
    visiting: &mut HashSet<String>,
    depth: usize,
) -> Value {
    if depth >= MAX_SCHEMA_DEPTH {
        return Value::Object(default_object_schema());
    }
    match node {
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|item| clean_node(item, defs, visiting, depth + 1))
                .collect(),
        ),
        Value::Object(map) => clean_object(map, defs, visiting, depth),
        _ => node.clone(),
    }
}

fn clean_object(
    map: &Map<String, Value>,
    defs: &BTreeMap<String, Value>,
    visiting: &mut HashSet<String>,
    depth: usize,
) -> Value {
    if let Some(Value::String(pointer)) = map.get("$ref") {
        let outer_description = map.get("description").cloned();
        if let Some((def_key, target)) = resolve_ref(pointer, defs)
            && visiting.insert(def_key.to_owned())
        {
            let mut resolved = clean_node(target, defs, visiting, depth + 1);
            visiting.remove(def_key);
            if let Value::Object(obj) = &mut resolved
                && let Some(desc) = outer_description
            {
                obj.insert("description".to_owned(), desc);
            }
            return resolved;
        }
        let mut fallback = default_object_schema();
        if let Some(desc) = outer_description {
            fallback.insert("description".to_owned(), desc);
        }
        return Value::Object(fallback);
    }

    if let Some(variants) = map
        .get("anyOf")
        .or_else(|| map.get("oneOf"))
        .and_then(Value::as_array)
        && let Some(flattened) = flatten_union(map, variants, defs, visiting, depth)
    {
        return flattened;
    }

    let mut out = Map::new();
    for (key, value) in map {
        if key == "properties"
            && let Value::Object(props) = value
        {
            let mut cleaned_props = Map::new();
            for (prop_name, prop_schema) in props {
                cleaned_props.insert(
                    prop_name.clone(),
                    clean_node(prop_schema, defs, visiting, depth + 1),
                );
            }
            out.insert("properties".to_owned(), Value::Object(cleaned_props));
            continue;
        }

        if is_dropped_keyword(key) {
            continue;
        }

        if key == "type" {
            match value {
                Value::String(kind) => {
                    out.insert("type".to_owned(), Value::String(kind.to_ascii_lowercase()));
                }
                Value::Array(types) => {
                    let mut had_null = false;
                    let mut non_null = Vec::new();
                    for item in types {
                        if let Value::String(kind) = item {
                            let lower = kind.to_ascii_lowercase();
                            if lower == "null" {
                                had_null = true;
                            } else {
                                non_null.push(lower);
                            }
                        }
                    }
                    if let Some(first) = non_null.into_iter().next() {
                        out.insert("type".to_owned(), Value::String(first));
                    }
                    if had_null {
                        out.insert("nullable".to_owned(), Value::Bool(true));
                    }
                }
                _ => {}
            }
            continue;
        }

        if key == "const" {
            out.insert("enum".to_owned(), Value::Array(vec![value.clone()]));
            if !map.contains_key("type")
                && let Some(inferred) = infer_json_type(value)
            {
                out.entry("type".to_owned())
                    .or_insert_with(|| Value::String(inferred.to_owned()));
            }
            continue;
        }

        if key == "exclusiveMinimum"
            && let Some(number) = value.as_f64()
        {
            if !out.contains_key("minimum") && number.is_finite() && number.abs() <= INT32_MAX {
                let adjusted = if number.fract() == 0.0 {
                    Value::from((number as i64).saturating_add(1))
                } else {
                    value.clone()
                };
                out.insert("minimum".to_owned(), adjusted);
            }
            continue;
        }

        if key == "exclusiveMaximum"
            && let Some(number) = value.as_f64()
        {
            if !out.contains_key("maximum") && number.is_finite() && number.abs() <= INT32_MAX {
                let adjusted = if number.fract() == 0.0 {
                    Value::from((number as i64).saturating_sub(1))
                } else {
                    value.clone()
                };
                out.insert("maximum".to_owned(), adjusted);
            }
            continue;
        }

        if (key == "minimum" || key == "maximum")
            && let Some(number) = value.as_f64()
            && (!number.is_finite() || number.abs() > INT32_MAX)
        {
            continue;
        }

        if (key == "minLength" || key == "maxLength")
            && let Value::String(text) = value
            && let Ok(parsed) = text.parse::<u64>()
        {
            out.insert(key.clone(), Value::from(parsed));
            continue;
        }

        if key == "format"
            && let Value::String(fmt) = value
            && (fmt.starts_with("uint") || fmt.starts_with("int"))
        {
            continue;
        }

        out.insert(key.clone(), clean_node(value, defs, visiting, depth + 1));
    }

    Value::Object(out)
}

fn flatten_union(
    outer: &Map<String, Value>,
    variants: &[Value],
    defs: &BTreeMap<String, Value>,
    visiting: &mut HashSet<String>,
    depth: usize,
) -> Option<Value> {
    let cleaned_variants: Vec<Value> = variants
        .iter()
        .map(|variant| clean_node(variant, defs, visiting, depth + 1))
        .collect();

    let mut had_null = false;
    let mut non_null = Vec::new();
    for variant in cleaned_variants {
        if is_null_schema(&variant) {
            had_null = true;
        } else {
            non_null.push(variant);
        }
    }

    if non_null.len() == 1 {
        let mut single = non_null.into_iter().next()?;
        if let Value::Object(obj) = &mut single {
            if had_null {
                obj.insert("nullable".to_owned(), Value::Bool(true));
            }
            if let Some(desc) = outer.get("description") {
                obj.insert("description".to_owned(), desc.clone());
            }
        }
        return Some(single);
    }

    if !non_null.is_empty() {
        let mut merged_enum = Vec::new();
        let mut all_string_enums = true;
        for variant in &non_null {
            if let Some(values) = extract_string_enum_values(variant) {
                for item in values {
                    if !merged_enum.contains(&item) {
                        merged_enum.push(item);
                    }
                }
            } else {
                all_string_enums = false;
                break;
            }
        }
        if all_string_enums && !merged_enum.is_empty() {
            let mut obj = Map::new();
            obj.insert("type".to_owned(), Value::String("string".to_owned()));
            obj.insert("enum".to_owned(), Value::Array(merged_enum));
            if had_null {
                obj.insert("nullable".to_owned(), Value::Bool(true));
            }
            if let Some(desc) = outer.get("description") {
                obj.insert("description".to_owned(), desc.clone());
            }
            return Some(Value::Object(obj));
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::tools::{ToolOptions, tool_definitions_with_options};

    fn find_forbidden_keywords(value: &Value, path: &str, hits: &mut Vec<String>) {
        match value {
            Value::Array(items) => {
                for (index, item) in items.iter().enumerate() {
                    find_forbidden_keywords(item, &format!("{path}[{index}]"), hits);
                }
            }
            Value::Object(map) => {
                for (key, child) in map {
                    let next = format!("{path}.{key}");
                    if key == "properties" {
                        if let Value::Object(props) = child {
                            for (prop_name, prop_val) in props {
                                find_forbidden_keywords(
                                    prop_val,
                                    &format!("{next}.{prop_name}"),
                                    hits,
                                );
                            }
                        }
                        continue;
                    }
                    if matches!(
                        key.as_str(),
                        "$schema"
                            | "$id"
                            | "$defs"
                            | "definitions"
                            | "$ref"
                            | "additionalProperties"
                            | "propertyNames"
                            | "title"
                    ) {
                        hits.push(next.clone());
                    }
                    if key == "type" && child.is_array() {
                        hits.push(format!("{next} (array type)"));
                    }
                    find_forbidden_keywords(child, &next, hits);
                }
            }
            _ => {}
        }
    }

    #[test]
    fn localhost_role_leaves_schemas_untouched() {
        let mut tools = tool_definitions_with_options(ToolOptions {
            allow_shell_exec: true,
            enable_delegate: true,
            allow_read_image: true,
        });
        let before: Vec<Value> = tools
            .iter()
            .map(|tool| serde_json::to_value(tool).unwrap())
            .collect();

        sanitize_tools_for_role(&mut tools, RequestRole::LocalHost);

        let after: Vec<Value> = tools
            .iter()
            .map(|tool| serde_json::to_value(tool).unwrap())
            .collect();
        assert_eq!(before, after);
        assert_eq!(
            after[0]["inputSchema"]["additionalProperties"],
            json!(false)
        );
    }

    #[test]
    fn web_roles_sanitize_all_real_tool_definitions_cleanly() {
        for role in [RequestRole::Worker, RequestRole::WebLead] {
            let mut tools = tool_definitions_with_options(ToolOptions {
                allow_shell_exec: true,
                enable_delegate: true,
                allow_read_image: true,
            });
            sanitize_tools_for_role(&mut tools, role);

            for tool in &tools {
                let mut hits = Vec::new();
                let input = Value::Object((*tool.input_schema).clone());
                find_forbidden_keywords(&input, tool.name.as_ref(), &mut hits);
                assert!(hits.is_empty(), "{role:?} inputSchema leaks: {hits:?}");
                assert_eq!(input["type"], "object");

                if let Some(output_schema) = &tool.output_schema {
                    let output = Value::Object((**output_schema).clone());
                    find_forbidden_keywords(
                        &output,
                        &format!("{}.outputSchema", tool.name),
                        &mut hits,
                    );
                    assert!(hits.is_empty(), "{role:?} outputSchema leaks: {hits:?}");
                }
            }
        }
    }

    #[test]
    fn inlines_refs_breaks_cycles_flattens_nullables_and_preserves_property_names() {
        let raw = json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "title": "RootSchema",
            "type": "OBJECT",
            "additionalProperties": false,
            "$defs": {
                "Mode": {
                    "oneOf": [
                        { "const": "compact" },
                        { "const": "full" }
                    ]
                },
                "Node": {
                    "type": "object",
                    "properties": {
                        "next": { "$ref": "#/$defs/Node" }
                    }
                }
            },
            "properties": {
                "title": {
                    "type": ["string", "null"],
                    "description": "User-provided title field"
                },
                "mode": {
                    "anyOf": [
                        { "$ref": "#/$defs/Mode" },
                        { "type": "null" }
                    ],
                    "description": "Output mode"
                },
                "tree": { "$ref": "#/$defs/Node" },
                "limit": {
                    "type": "integer",
                    "format": "uint64",
                    "minimum": 0,
                    "maximum": 18446744073709551615_u64
                }
            },
            "required": ["mode"]
        });

        let cleaned = sanitize_schema_object(raw.as_object().unwrap());
        assert_eq!(cleaned.get("type"), Some(&json!("object")));
        assert!(!cleaned.contains_key("$schema"));
        assert!(!cleaned.contains_key("$defs"));
        assert!(!cleaned.contains_key("additionalProperties"));
        assert!(!cleaned.contains_key("title"));
        assert_eq!(cleaned.get("required"), Some(&json!(["mode"])));

        let props = cleaned["properties"].as_object().unwrap();
        assert_eq!(props["title"]["type"], json!("string"));
        assert_eq!(props["title"]["nullable"], json!(true));
        assert_eq!(
            props["title"]["description"],
            json!("User-provided title field")
        );

        assert_eq!(props["mode"]["type"], json!("string"));
        assert_eq!(props["mode"]["enum"], json!(["compact", "full"]));
        assert_eq!(props["mode"]["nullable"], json!(true));
        assert_eq!(props["mode"]["description"], json!("Output mode"));

        assert_eq!(props["tree"]["type"], json!("object"));
        assert_eq!(props["tree"]["properties"]["next"]["type"], json!("object"));

        assert_eq!(props["limit"]["type"], json!("integer"));
        assert_eq!(props["limit"]["minimum"], json!(0));
        assert!(props["limit"].get("maximum").is_none());
        assert!(props["limit"].get("format").is_none());
    }
}
