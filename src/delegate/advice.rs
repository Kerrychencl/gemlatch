use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

use serde::Serialize;

use super::TaskReasoning;
use super::batch::{
    BatchDefaults, BatchManifest, BatchTaskItem, DEFAULT_MAX_PARALLEL, MAX_PARALLEL_LIMIT,
    StringOrVec, TaskAccess, write_patterns_overlap,
};

const POLICY_SOURCE_DEFAULT: &str = "builtin_conservative_defaults";
const POLICY_SOURCE_ENV: &str = "environment_overrides";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdvicePolicy {
    pub standard_ceiling: usize,
    pub deep_ceiling: usize,
    pub unknown_ceiling: usize,
    pub global_ceiling: usize,
    pub source: String,
}

impl AdvicePolicy {
    pub fn conservative(global_ceiling: usize) -> Self {
        Self {
            standard_ceiling: 4,
            deep_ceiling: 2,
            unknown_ceiling: 1,
            global_ceiling: global_ceiling.clamp(1, MAX_PARALLEL_LIMIT),
            source: POLICY_SOURCE_DEFAULT.into(),
        }
    }

    pub fn from_environment(global_ceiling: usize) -> Self {
        let mut policy = Self::conservative(global_ceiling);
        let mut overridden = false;
        for (name, slot) in [
            (
                "GEMLATCH_CONCURRENCY_STANDARD_CEILING",
                &mut policy.standard_ceiling,
            ),
            (
                "GEMLATCH_CONCURRENCY_DEEP_CEILING",
                &mut policy.deep_ceiling,
            ),
            (
                "GEMLATCH_CONCURRENCY_UNKNOWN_CEILING",
                &mut policy.unknown_ceiling,
            ),
        ] {
            if let Some(value) = std::env::var(name)
                .ok()
                .and_then(|value| parse_ceiling(&value))
            {
                *slot = value;
                overridden = true;
            }
        }
        if overridden {
            policy.source = POLICY_SOURCE_ENV.into();
        }
        policy
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ConcurrencyAdvice {
    pub schema_version: u8,
    pub read_only: bool,
    pub applied: bool,
    pub task_count: usize,
    pub dependency_depth: usize,
    pub dag_width: usize,
    pub effective_width: usize,
    pub requested_max_parallel: usize,
    pub recommended_max_parallel: usize,
    pub global_ceiling: usize,
    pub model_ceiling: usize,
    pub cooldown_ceiling: usize,
    pub exclusive_groups: Vec<ExclusiveGroupSummary>,
    pub write_conflicts: Vec<WriteConflict>,
    pub model_tiers: Vec<ModelTierSummary>,
    pub blocked_tasks: Vec<String>,
    pub active_cooldowns: BTreeMap<String, u64>,
    pub policy: AdvicePolicySummary,
    pub reasons: Vec<AdviceReason>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ExclusiveGroupSummary {
    pub name: String,
    pub tasks: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct WriteConflict {
    pub left: String,
    pub right: String,
    pub left_patterns: Vec<String>,
    pub right_patterns: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ModelTierSummary {
    pub tier: String,
    pub tasks: Vec<String>,
    pub ceiling: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AdvicePolicySummary {
    pub source: String,
    pub standard_model_ceiling: usize,
    pub deep_model_ceiling: usize,
    pub unknown_model_ceiling: usize,
    pub global_ceiling: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AdviceReason {
    pub code: String,
    pub message: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum ModelTier {
    Auto,
    Standard,
    Deep,
    Unknown,
}

impl ModelTier {
    fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Standard => "standard",
            Self::Deep => "deep",
            Self::Unknown => "unknown",
        }
    }
}

struct Graph {
    ids: Vec<String>,
    adjacency: Vec<Vec<usize>>,
    indegree: Vec<usize>,
    reachable: Vec<Vec<bool>>,
}

fn parse_ceiling(value: &str) -> Option<usize> {
    value
        .trim()
        .parse::<usize>()
        .ok()
        .filter(|value| (1..=MAX_PARALLEL_LIMIT).contains(value))
}

fn task_id(item: &BatchTaskItem, index: usize) -> String {
    item.id
        .clone()
        .unwrap_or_else(|| format!("item_{}", index + 1))
}

fn task_is_write(item: &BatchTaskItem) -> bool {
    item.access == Some(TaskAccess::Write)
        || (item.access.is_none()
            && !item
                .template
                .is_some_and(|template| template.is_read_only()))
}

fn build_graph(manifest: &BatchManifest) -> Result<Graph, String> {
    if manifest.tasks.is_empty() {
        return Err("batch manifest must contain at least one task".into());
    }
    let ids: Vec<String> = manifest
        .tasks
        .iter()
        .enumerate()
        .map(|(index, item)| task_id(item, index))
        .collect();
    let mut id_to_index = HashMap::with_capacity(ids.len());
    for (index, id) in ids.iter().enumerate() {
        if id.trim().is_empty() {
            return Err(format!("task at index {index} has an empty id"));
        }
        if id_to_index.insert(id.clone(), index).is_some() {
            return Err(format!("duplicate task id '{id}' in batch manifest"));
        }
    }
    let mut adjacency = vec![Vec::new(); ids.len()];
    let mut indegree = vec![0usize; ids.len()];
    for (index, item) in manifest.tasks.iter().enumerate() {
        let mut seen = HashSet::new();
        for dependency in &item.depends_on {
            if dependency == &ids[index] {
                return Err(format!("task '{}' cannot depend on itself", ids[index]));
            }
            let Some(&dependency_index) = id_to_index.get(dependency) else {
                return Err(format!(
                    "task '{}' depends_on unknown task '{dependency}'",
                    ids[index]
                ));
            };
            if seen.insert(dependency_index) {
                adjacency[dependency_index].push(index);
                indegree[index] += 1;
            }
        }
    }
    let mut remaining = indegree.clone();
    let mut queue: VecDeque<usize> = remaining
        .iter()
        .enumerate()
        .filter_map(|(index, degree)| (*degree == 0).then_some(index))
        .collect();
    let mut visited = 0usize;
    while let Some(current) = queue.pop_front() {
        visited += 1;
        for &next in &adjacency[current] {
            remaining[next] -= 1;
            if remaining[next] == 0 {
                queue.push_back(next);
            }
        }
    }
    if visited != ids.len() {
        return Err("dependency cycle detected in batch manifest depends_on graph".into());
    }
    let mut reachable = vec![vec![false; ids.len()]; ids.len()];
    for start in 0..ids.len() {
        let mut stack = adjacency[start].clone();
        while let Some(next) = stack.pop() {
            if !reachable[start][next] {
                reachable[start][next] = true;
                stack.extend_from_slice(&adjacency[next]);
            }
        }
    }
    Ok(Graph {
        ids,
        adjacency,
        indegree,
        reachable,
    })
}

fn dependency_depth(graph: &Graph) -> usize {
    let mut indegree = graph.indegree.clone();
    let mut depth = vec![0usize; graph.ids.len()];
    let mut queue: VecDeque<usize> = indegree
        .iter()
        .enumerate()
        .filter_map(|(index, degree)| (*degree == 0).then_some(index))
        .collect();
    while let Some(current) = queue.pop_front() {
        for &next in &graph.adjacency[current] {
            depth[next] = depth[next].max(depth[current] + 1);
            indegree[next] -= 1;
            if indegree[next] == 0 {
                queue.push_back(next);
            }
        }
    }
    depth.into_iter().max().map_or(0, |depth| depth + 1)
}

fn simulate_width(
    graph: &Graph,
    manifest: &BatchManifest,
    excluded: &HashSet<usize>,
    conflicts: &[(usize, usize)],
    apply_exclusive_groups: bool,
) -> usize {
    let mut indegree = graph.indegree.clone();
    let mut started = vec![false; graph.ids.len()];
    let mut width = 0usize;
    loop {
        let ready: Vec<usize> = (0..graph.ids.len())
            .filter(|index| !started[*index] && !excluded.contains(index) && indegree[*index] == 0)
            .collect();
        if ready.is_empty() {
            break;
        }
        let mut selected = Vec::new();
        let mut groups = BTreeSet::new();
        for index in ready {
            if apply_exclusive_groups
                && let Some(group) = manifest.tasks[index]
                    .exclusive_group
                    .as_deref()
                    .map(str::trim)
                    .filter(|group| !group.is_empty())
                && !groups.insert(group.to_owned())
            {
                continue;
            }
            if conflicts.iter().any(|(left, right)| {
                (*left == index && selected.contains(right))
                    || (*right == index && selected.contains(left))
            }) {
                continue;
            }
            selected.push(index);
        }
        if selected.is_empty() {
            break;
        }
        width = width.max(selected.len());
        for index in selected {
            started[index] = true;
            for &next in &graph.adjacency[index] {
                indegree[next] -= 1;
            }
        }
    }
    width
}

fn write_conflicts(graph: &Graph, manifest: &BatchManifest) -> Vec<WriteConflict> {
    let mut conflicts = Vec::new();
    for left in 0..manifest.tasks.len() {
        if !task_is_write(&manifest.tasks[left]) || manifest.tasks[left].allow_write.is_empty() {
            continue;
        }
        for right in (left + 1)..manifest.tasks.len() {
            if !task_is_write(&manifest.tasks[right])
                || manifest.tasks[right].allow_write.is_empty()
                || graph.reachable[left][right]
                || graph.reachable[right][left]
            {
                continue;
            }
            let left_group = manifest.tasks[left]
                .exclusive_group
                .as_deref()
                .map(str::trim)
                .filter(|group| !group.is_empty());
            let right_group = manifest.tasks[right]
                .exclusive_group
                .as_deref()
                .map(str::trim)
                .filter(|group| !group.is_empty());
            if left_group.is_some() && left_group == right_group {
                continue;
            }
            if manifest.tasks[left].allow_write.iter().any(|left_pattern| {
                manifest.tasks[right]
                    .allow_write
                    .iter()
                    .any(|right_pattern| write_patterns_overlap(left_pattern, right_pattern))
            }) {
                conflicts.push(WriteConflict {
                    left: graph.ids[left].clone(),
                    right: graph.ids[right].clone(),
                    left_patterns: manifest.tasks[left].allow_write.clone(),
                    right_patterns: manifest.tasks[right].allow_write.clone(),
                });
            }
        }
    }
    conflicts
}

fn model_candidates(
    item: &BatchTaskItem,
    defaults: &BatchDefaults,
) -> (Vec<String>, Option<TaskReasoning>) {
    let explicit = item.web_model.as_ref().or(defaults.web_model.as_ref());
    if let Some(models) = explicit {
        let values = match models {
            StringOrVec::One(model) => vec![model.clone()],
            StringOrVec::Many(models) => models.clone(),
        };
        return (
            values
                .into_iter()
                .flat_map(|value| {
                    value
                        .split(',')
                        .map(str::trim)
                        .filter(|part| !part.is_empty())
                        .map(str::to_owned)
                        .collect::<Vec<_>>()
                })
                .collect(),
            None,
        );
    }
    (Vec::new(), item.task_reasoning.or(defaults.task_reasoning))
}

fn model_tier(candidates: &[String], reasoning: Option<TaskReasoning>) -> ModelTier {
    if candidates.is_empty() {
        return match reasoning {
            Some(TaskReasoning::Deep) => ModelTier::Deep,
            Some(TaskReasoning::Everyday) | Some(TaskReasoning::Auto) => ModelTier::Standard,
            None => ModelTier::Auto,
        };
    }
    let mut tier = ModelTier::Standard;
    for candidate in candidates {
        let lower = candidate.to_ascii_lowercase();
        if ["neon", "pro", "thinking", "deep"]
            .iter()
            .any(|needle| lower.contains(needle))
        {
            tier = ModelTier::Deep;
        } else if ["helium", "hydrogen", "flash", "everyday"]
            .iter()
            .any(|needle| lower.contains(needle))
        {
        } else {
            tier = ModelTier::Unknown;
        }
    }
    tier
}

fn normalized_tokens(value: &str) -> Vec<String> {
    value
        .to_ascii_lowercase()
        .split(|ch: char| !ch.is_ascii_alphanumeric())
        .filter(|token| !token.is_empty())
        .map(str::to_owned)
        .collect()
}

fn model_matches(cooldown: &str, candidate: &str) -> bool {
    let expected = normalized_tokens(cooldown);
    let observed = normalized_tokens(candidate);
    !expected.is_empty() && expected.iter().all(|token| observed.contains(token))
}

fn task_model_blocked(
    candidates: &[String],
    reasoning: Option<TaskReasoning>,
    cooldowns: &BTreeMap<String, u64>,
) -> bool {
    if cooldowns.contains_key("*") {
        return true;
    }
    if candidates.is_empty() {
        let synthetic: Vec<String> = reasoning
            .map(|r| {
                r.web_model_candidates()
                    .iter()
                    .map(|model| model.to_ascii_lowercase())
                    .collect()
            })
            .unwrap_or_default();
        if synthetic.is_empty() {
            return false;
        }
        return synthetic.iter().all(|candidate| {
            cooldowns
                .keys()
                .filter(|key| key.as_str() != "*")
                .any(|key| model_matches(key, candidate))
        });
    }
    candidates.iter().all(|candidate| {
        cooldowns
            .keys()
            .filter(|key| key.as_str() != "*")
            .any(|key| model_matches(key, candidate))
    })
}

fn ceiling_for(tier: ModelTier, policy: &AdvicePolicy) -> usize {
    match tier {
        ModelTier::Auto | ModelTier::Standard => policy.standard_ceiling,
        ModelTier::Deep => policy.deep_ceiling,
        ModelTier::Unknown => policy.unknown_ceiling,
    }
}

pub fn advise(
    manifest: &BatchManifest,
    requested_max_parallel: Option<usize>,
    cooldowns: &BTreeMap<String, u64>,
    policy: &AdvicePolicy,
) -> Result<ConcurrencyAdvice, String> {
    let graph = build_graph(manifest)?;
    let explicit_cap = requested_max_parallel.or(manifest.max_parallel);
    let requested = explicit_cap.unwrap_or(DEFAULT_MAX_PARALLEL);
    if !(1..=MAX_PARALLEL_LIMIT).contains(&requested) {
        return Err(format!(
            "max_parallel must be between 1 and {MAX_PARALLEL_LIMIT}, got {requested}"
        ));
    }
    let requested_cap = explicit_cap.unwrap_or(policy.global_ceiling);
    let dag_width = simulate_width(&graph, manifest, &HashSet::new(), &[], false);
    let conflicts = write_conflicts(&graph, manifest);
    let conflict_indices: Vec<(usize, usize)> = conflicts
        .iter()
        .filter_map(|conflict| {
            let left = graph.ids.iter().position(|id| id == &conflict.left)?;
            let right = graph.ids.iter().position(|id| id == &conflict.right)?;
            Some((left, right))
        })
        .collect();

    let mut groups: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut tier_tasks: BTreeMap<&'static str, Vec<String>> = BTreeMap::new();
    let mut blocked_tasks = Vec::new();
    let mut blocked_indices = HashSet::new();
    let global_cooldown = cooldowns.contains_key("*");
    for (index, item) in manifest.tasks.iter().enumerate() {
        if let Some(group) = item
            .exclusive_group
            .as_deref()
            .map(str::trim)
            .filter(|group| !group.is_empty())
        {
            groups
                .entry(group.to_owned())
                .or_default()
                .push(graph.ids[index].clone());
        }
        let (candidates, reasoning) = model_candidates(item, &manifest.defaults);
        let tier = model_tier(&candidates, reasoning);
        tier_tasks
            .entry(tier.as_str())
            .or_default()
            .push(graph.ids[index].clone());
        if task_model_blocked(&candidates, reasoning, cooldowns) {
            blocked_tasks.push(graph.ids[index].clone());
            blocked_indices.insert(index);
        }
    }
    if global_cooldown {
        blocked_tasks = graph.ids.clone();
        blocked_indices = (0..graph.ids.len()).collect();
    }

    let mut model_tiers = Vec::new();
    let mut model_ceiling = 0usize;
    for (tier_name, tasks) in &tier_tasks {
        let tier = match *tier_name {
            "auto" => ModelTier::Auto,
            "standard" => ModelTier::Standard,
            "deep" => ModelTier::Deep,
            _ => ModelTier::Unknown,
        };
        let ceiling = ceiling_for(tier, policy);
        model_ceiling = model_ceiling.saturating_add(ceiling);
        model_tiers.push(ModelTierSummary {
            tier: (*tier_name).to_owned(),
            tasks: tasks.clone(),
            ceiling,
        });
    }
    let effective_width =
        simulate_width(&graph, manifest, &blocked_indices, &conflict_indices, true);
    let cooldown_ceiling = if blocked_indices.is_empty() {
        policy.global_ceiling
    } else {
        effective_width
    };
    let recommended = effective_width
        .min(model_ceiling)
        .min(cooldown_ceiling)
        .min(requested_cap)
        .min(policy.global_ceiling);

    let mut reasons = Vec::new();
    reasons.push(AdviceReason {
        code: "dag_width".into(),
        message: format!(
            "The dependency graph exposes at most {dag_width} concurrently ready task(s)."
        ),
    });
    if !groups.is_empty() {
        reasons.push(AdviceReason {
            code: "exclusive_groups".into(),
            message: format!(
                "{} exclusive group(s) serialize same-group tasks; effective width is {}.",
                groups.len(),
                effective_width
            ),
        });
    }
    if !conflicts.is_empty() {
        reasons.push(AdviceReason {
            code: "write_overlap".into(),
            message: format!(
                "{} overlapping write pair(s) are treated as serialized until separated by depends_on or exclusive_group.",
                conflicts.len()
            ),
        });
    }
    reasons.push(AdviceReason {
        code: "model_tier_ceiling".into(),
        message: format!(
            "Model tier policy ({}) caps this mix at {model_ceiling} concurrent task(s).",
            policy.source
        ),
    });
    if !cooldowns.is_empty() {
        reasons.push(AdviceReason {
            code: "model_cooldown".into(),
            message: if global_cooldown {
                "A global model cooldown is active; wait before dispatching.".into()
            } else {
                format!(
                    "Active model cooldown(s) leave {} runnable slot(s); {} task(s) are currently blocked.",
                    cooldown_ceiling,
                    blocked_tasks.len()
                )
            },
        });
    }
    if recommended < requested_cap {
        reasons.push(AdviceReason {
            code: "requested_cap_reduced".into(),
            message: format!(
                "The requested cap of {requested_cap} is reduced to {recommended}; no manifest field was changed."
            ),
        });
    } else {
        reasons.push(AdviceReason {
            code: "no_change_applied".into(),
            message: format!(
                "The requested cap of {requested_cap} is supported. This advice is read-only and was not applied."
            ),
        });
    }

    Ok(ConcurrencyAdvice {
        schema_version: 1,
        read_only: true,
        applied: false,
        task_count: manifest.tasks.len(),
        dependency_depth: dependency_depth(&graph),
        dag_width,
        effective_width,
        requested_max_parallel: requested_cap,
        recommended_max_parallel: recommended,
        global_ceiling: policy.global_ceiling,
        model_ceiling,
        cooldown_ceiling,
        exclusive_groups: groups
            .into_iter()
            .map(|(name, tasks)| ExclusiveGroupSummary { name, tasks })
            .collect(),
        write_conflicts: conflicts,
        model_tiers,
        blocked_tasks,
        active_cooldowns: cooldowns.clone(),
        policy: AdvicePolicySummary {
            source: policy.source.clone(),
            standard_model_ceiling: policy.standard_ceiling,
            deep_model_ceiling: policy.deep_ceiling,
            unknown_model_ceiling: policy.unknown_ceiling,
            global_ceiling: policy.global_ceiling,
        },
        reasons,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::task_bus::TaskTemplate;
    use serde_json::json;

    fn task(id: &str, depends_on: &[&str]) -> BatchTaskItem {
        BatchTaskItem {
            id: Some(id.into()),
            prompt: Some(format!("Implement {id}")),
            template: Some(TaskTemplate::Build),
            access: Some(TaskAccess::Write),
            depends_on: depends_on.iter().map(|value| (*value).to_owned()).collect(),
            ..Default::default()
        }
    }

    fn manifest(tasks: Vec<BatchTaskItem>) -> BatchManifest {
        BatchManifest {
            tasks,
            ..Default::default()
        }
    }

    #[test]
    fn computes_dag_width_and_exclusive_group_serialization() {
        let mut left = task("left", &[]);
        let mut right = task("right", &[]);
        let mut join = task("join", &["left", "right"]);
        let mut review = task("review", &[]);
        review.template = Some(TaskTemplate::Review);
        review.access = Some(TaskAccess::ReadOnly);
        left.exclusive_group = Some("shared".into());
        right.exclusive_group = Some("shared".into());
        join.exclusive_group = None;
        let advice = advise(
            &manifest(vec![left, right, join, review]),
            Some(8),
            &BTreeMap::new(),
            &AdvicePolicy::conservative(8),
        )
        .unwrap();
        assert_eq!(advice.dag_width, 3);
        assert_eq!(advice.effective_width, 2);
        assert_eq!(advice.recommended_max_parallel, 2);
        assert_eq!(advice.exclusive_groups.len(), 1);
        assert!(!advice.applied);
    }

    #[test]
    fn applies_model_tier_ceiling_without_modifying_manifest() {
        let mut deep = task("deep", &[]);
        deep.web_model = Some(StringOrVec::One("Neon".into()));
        let mut standard = task("standard", &[]);
        standard.web_model = Some(StringOrVec::One("Helium".into()));
        let mut legacy = task("legacy", &[]);
        legacy.web_model = Some(StringOrVec::One("Hydrogen".into()));
        let mut unknown = task("unknown", &[]);
        unknown.web_model = Some(StringOrVec::One("future-model".into()));
        let original =
            serde_json::to_value(manifest(vec![deep, standard, legacy, unknown])).unwrap();
        let manifest_value: BatchManifest = serde_json::from_value(original.clone()).unwrap();
        let advice = advise(
            &manifest_value,
            Some(8),
            &BTreeMap::new(),
            &AdvicePolicy::conservative(8),
        )
        .unwrap();
        assert_eq!(advice.model_ceiling, 7);
        assert_eq!(advice.recommended_max_parallel, 4);
        let standard_tier = advice
            .model_tiers
            .iter()
            .find(|entry| entry.tier == "standard")
            .unwrap();
        assert_eq!(standard_tier.tasks, vec!["standard", "legacy"]);
        assert_eq!(serde_json::to_value(&manifest_value).unwrap(), original);
        assert_eq!(advice.policy.deep_model_ceiling, 2);
    }

    #[test]
    fn cooldowns_and_write_overlap_reduce_safe_concurrency() {
        let mut first = task("first", &[]);
        first.allow_write = vec!["src/**".into()];
        first.web_model = Some(StringOrVec::One("Neon".into()));
        let mut second = task("second", &[]);
        second.allow_write = vec!["src/lib.rs".into()];
        let mut third = task("third", &[]);
        third.web_model = Some(StringOrVec::One("Hydrogen".into()));
        let cooldowns = BTreeMap::from([("neon".into(), 30)]);
        let advice = advise(
            &manifest(vec![first, second, third]),
            Some(8),
            &cooldowns,
            &AdvicePolicy::conservative(8),
        )
        .unwrap();
        assert_eq!(advice.blocked_tasks, vec!["first"]);
        assert_eq!(advice.write_conflicts.len(), 1);
        assert_eq!(advice.effective_width, 2);
        assert_eq!(advice.active_cooldowns["neon"], 30);
        assert!(
            advice
                .reasons
                .iter()
                .any(|reason| reason.code == "model_cooldown")
        );
    }

    #[test]
    fn rejects_invalid_graphs_and_bounds_requested_parallelism() {
        let duplicate = manifest(vec![task("same", &[]), task("same", &[])]);
        assert!(
            advise(
                &duplicate,
                None,
                &BTreeMap::new(),
                &AdvicePolicy::conservative(8)
            )
            .unwrap_err()
            .contains("duplicate")
        );
        let mut a = task("a", &["b"]);
        let b = task("b", &["a"]);
        a.depends_on = vec!["b".into()];
        let cycle = manifest(vec![a, b]);
        assert!(
            advise(
                &cycle,
                None,
                &BTreeMap::new(),
                &AdvicePolicy::conservative(8)
            )
            .unwrap_err()
            .contains("cycle")
        );
        assert!(
            advise(
                &manifest(vec![task("one", &[])]),
                Some(9),
                &BTreeMap::new(),
                &AdvicePolicy::conservative(8)
            )
            .is_err()
        );
    }

    #[test]
    fn policy_parsing_and_json_contract_are_deterministic() {
        assert_eq!(parse_ceiling(" 2 "), Some(2));
        assert_eq!(parse_ceiling("0"), None);
        assert_eq!(parse_ceiling("9"), None);
        let advice = advise(
            &manifest(vec![task("one", &[])]),
            Some(4),
            &BTreeMap::new(),
            &AdvicePolicy::conservative(8),
        )
        .unwrap();
        let value = serde_json::to_value(advice).unwrap();
        assert_eq!(value["schema_version"], json!(1));
        assert_eq!(value["read_only"], json!(true));
        assert_eq!(value["applied"], json!(false));
        assert!(
            value["reasons"]
                .as_array()
                .is_some_and(|reasons| !reasons.is_empty())
        );
    }
}
