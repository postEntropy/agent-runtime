//! Structured post-action verification predicates.
//!
//! Predicates observe accessible UI state across consecutive samples and
//! require `stable_samples` matching observations before confirming.
//! Confirmation records `predicate_stable_match:...` and never claims causal
//! proof that the preceding input caused the observed state change.

use agent_runtime_protocol::StageRecord;
use serde::{Deserialize, Serialize};

pub const DEFAULT_VERIFY_TIMEOUT_MS: u64 = 1_500;
pub const MAX_VERIFY_TIMEOUT_MS: u64 = 10_000;
const MAX_VERIFY_SAMPLES: u64 = 10_000;

fn default_stable_samples() -> u32 {
    1
}

fn default_timeout_ms() -> u64 {
    DEFAULT_VERIFY_TIMEOUT_MS
}

/// Declarative post-action predicate evaluated against sampled observable nodes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyPredicate {
    #[serde(default)]
    pub role: Option<String>,
    #[serde(default)]
    pub label_contains: Option<String>,
    #[serde(default)]
    pub value_equals: Option<String>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub selected: Option<bool>,
    #[serde(default)]
    pub exists: Option<bool>,
    #[serde(default = "default_stable_samples")]
    pub stable_samples: u32,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
}

impl Default for VerifyPredicate {
    fn default() -> Self {
        Self {
            role: None,
            label_contains: None,
            value_equals: None,
            enabled: None,
            selected: None,
            exists: None,
            stable_samples: default_stable_samples(),
            timeout_ms: default_timeout_ms(),
        }
    }
}

impl VerifyPredicate {
    /// At least 1 consecutive matching sample is always required.
    pub fn effective_stable_samples(&self) -> u32 {
        self.stable_samples.max(1)
    }

    /// Timeout is capped at `MAX_VERIFY_TIMEOUT_MS` to prevent unbounded polling.
    pub fn effective_timeout_ms(&self) -> u64 {
        self.timeout_ms.min(MAX_VERIFY_TIMEOUT_MS)
    }

    /// Returns true if at least one attribute selector is specified.
    ///
    /// Predicates without any selector are rejected to prevent accidental
    /// match-all false verifications.
    pub fn has_selector(&self) -> bool {
        self.role.is_some()
            || self.label_contains.is_some()
            || self.value_equals.is_some()
            || self.enabled.is_some()
            || self.selected.is_some()
    }
}

/// Minimal observable node snapshot used by pure predicate evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservableNode {
    pub role: String,
    pub label: String,
    pub value: String,
    pub enabled: bool,
    pub selected: bool,
    #[serde(default)]
    pub sensitive: bool,
}

/// Result of evaluating a predicate against a single observation sample.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SampleOutcome {
    pub matched: bool,
    pub match_count: usize,
    pub sensitive_encountered: bool,
    pub reason: String,
}

fn node_matches(predicate: &VerifyPredicate, node: &ObservableNode) -> bool {
    if let Some(role) = predicate.role.as_deref()
        && !node.role.eq_ignore_ascii_case(role.trim())
    {
        return false;
    }
    if let Some(label_sub) = predicate.label_contains.as_deref()
        && !node.label.contains(label_sub)
    {
        return false;
    }
    if let Some(expected_val) = predicate.value_equals.as_deref()
        && node.value != expected_val
    {
        return false;
    }
    if let Some(enabled) = predicate.enabled
        && node.enabled != enabled
    {
        return false;
    }
    if let Some(selected) = predicate.selected
        && node.selected != selected
    {
        return false;
    }
    true
}

fn build_selector_summary(predicate: &VerifyPredicate, redact_value: bool) -> String {
    let mut parts = Vec::new();
    if let Some(role) = predicate.role.as_deref() {
        parts.push(format!("role={role}"));
    }
    if let Some(label_sub) = predicate.label_contains.as_deref() {
        parts.push(format!("label_contains={label_sub}"));
    }
    if predicate.value_equals.is_some() {
        if redact_value {
            parts.push("value_equals=[REDACTED]".to_string());
        } else {
            parts.push("value_equals=<set>".to_string());
        }
    }
    if let Some(enabled) = predicate.enabled {
        parts.push(format!("enabled={enabled}"));
    }
    if let Some(selected) = predicate.selected {
        parts.push(format!("selected={selected}"));
    }
    let want_exists = predicate.exists.unwrap_or(true);
    parts.push(format!("exists={want_exists}"));
    parts.join(",")
}

/// Pure single-sample evaluator.
///
/// Never exposes raw `value` of any `sensitive == true` node (or raw
/// `value_equals` expectation) in `reason`/provenance strings.
pub fn evaluate_sample(predicate: &VerifyPredicate, nodes: &[ObservableNode]) -> SampleOutcome {
    if !predicate.has_selector() {
        return SampleOutcome {
            matched: false,
            match_count: 0,
            sensitive_encountered: false,
            reason: "predicate_invalid:no_selectors".to_string(),
        };
    }

    if let Some(role) = predicate.role.as_deref()
        && role.trim().is_empty()
    {
        return SampleOutcome {
            matched: false,
            match_count: 0,
            sensitive_encountered: false,
            reason: "predicate_invalid:empty_role".to_string(),
        };
    }

    if let Some(label_sub) = predicate.label_contains.as_deref()
        && label_sub.is_empty()
    {
        return SampleOutcome {
            matched: false,
            match_count: 0,
            sensitive_encountered: false,
            reason: "predicate_invalid:empty_label_contains".to_string(),
        };
    }

    let sensitive_encountered = nodes.iter().any(|n| n.sensitive);
    let mut match_count = 0usize;
    let mut sensitive_matched = false;

    for node in nodes {
        if node_matches(predicate, node) {
            match_count += 1;
            if node.sensitive {
                sensitive_matched = true;
            }
        }
    }

    let want_exists = predicate.exists.unwrap_or(true);
    let matched = if want_exists {
        match_count > 0
    } else {
        match_count == 0
    };

    let summary = build_selector_summary(predicate, sensitive_encountered);
    let reason = if matched {
        format!(
            "matched:count={match_count},sensitive={sensitive_matched},selector=({summary})"
        )
    } else if want_exists {
        format!(
            "no_match:nodes={},sensitive={sensitive_encountered},selector=({summary})",
            nodes.len()
        )
    } else {
        format!(
            "unexpected_match:count={match_count},sensitive={sensitive_matched},selector=({summary})"
        )
    };

    SampleOutcome {
        matched,
        match_count,
        sensitive_encountered,
        reason,
    }
}

/// Evaluates `predicate` repeatedly using `sampler` and `clock_ms` until
/// `stable_samples` consecutive matches are observed, a sampler error occurs,
/// or `timeout_ms` elapses.
///
/// On success, returns `StageRecord::confirmed("predicate_stable_match:...")`
/// — never claiming causal proof.
pub fn verify_with_sampler<S, C>(
    predicate: &VerifyPredicate,
    mut sampler: S,
    mut clock_ms: C,
) -> StageRecord
where
    S: FnMut() -> Result<Vec<ObservableNode>, String>,
    C: FnMut() -> u64,
{
    if !predicate.has_selector() {
        return StageRecord::failed("predicate_invalid:no_selectors");
    }
    if let Some(role) = predicate.role.as_deref()
        && role.trim().is_empty()
    {
        return StageRecord::failed("predicate_invalid:empty_role");
    }
    if let Some(label_sub) = predicate.label_contains.as_deref()
        && label_sub.is_empty()
    {
        return StageRecord::failed("predicate_invalid:empty_label_contains");
    }

    let required_stable = predicate.effective_stable_samples();
    let timeout_ms = predicate.effective_timeout_ms();
    let start_ms = clock_ms();

    let mut consecutive_matches: u32 = 0;
    let mut total_samples: u64 = 0;
    let mut saw_sensitive = false;
    let mut last_reason;

    loop {
        match sampler() {
            Ok(nodes) => {
                total_samples += 1;
                let sample = evaluate_sample(predicate, &nodes);
                saw_sensitive |= sample.sensitive_encountered;
                last_reason = sample.reason;

                if sample.matched {
                    consecutive_matches = consecutive_matches.saturating_add(1);
                    if consecutive_matches >= required_stable {
                        let elapsed = clock_ms().saturating_sub(start_ms);
                        return StageRecord::confirmed(format!(
                            "predicate_stable_match:consecutive={consecutive_matches}/{required_stable},samples={total_samples},elapsed_ms={elapsed},sensitive={saw_sensitive}"
                        ));
                    }
                } else {
                    consecutive_matches = 0;
                }
            }
            Err(err) => {
                total_samples += 1;
                let reason = err.replace(['\n', '\r'], " ");
                return StageRecord::unknown(format!(
                    "predicate_sampler_error:samples={total_samples},consecutive={consecutive_matches}/{required_stable},reason={reason}"
                ));
            }
        }

        let elapsed = clock_ms().saturating_sub(start_ms);
        if elapsed >= timeout_ms {
            return StageRecord::failed(format!(
                "predicate_timeout:elapsed_ms={elapsed},timeout_ms={timeout_ms},consecutive={consecutive_matches}/{required_stable},samples={total_samples},last={last_reason}"
            ));
        }

        if total_samples >= MAX_VERIFY_SAMPLES {
            return StageRecord::unknown(format!(
                "predicate_sample_limit:samples={total_samples},elapsed_ms={elapsed},consecutive={consecutive_matches}/{required_stable},last={last_reason}"
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_runtime_protocol::StageStatus;
    use std::cell::Cell;

    fn node(role: &str, label: &str, value: &str, enabled: bool, selected: bool) -> ObservableNode {
        ObservableNode {
            role: role.to_string(),
            label: label.to_string(),
            value: value.to_string(),
            enabled,
            selected,
            sensitive: false,
        }
    }

    #[test]
    fn hundred_semantic_actions_and_negative_controls_have_zero_false_verifications() {
        let mut false_verifications = 0usize;
        let mut true_verifications = 0usize;

        for i in 0..100u32 {
            let expected_label = format!("Save document #{i}");
            let expected_value = format!("state-{i}");
            let predicate = VerifyPredicate {
                role: Some("push button".to_string()),
                label_contains: Some(expected_label.clone()),
                value_equals: Some(expected_value.clone()),
                enabled: Some(true),
                selected: Some(i % 2 == 0),
                exists: Some(true),
                stable_samples: 2,
                timeout_ms: 1_000,
            };

            // Positive case: matches across 2 consecutive samples.
            let target = node("push button", &expected_label, &expected_value, true, i % 2 == 0);
            let now = Cell::new(0u64);
            let pos = verify_with_sampler(
                &predicate,
                || Ok(vec![target.clone()]),
                || {
                    let t = now.get();
                    now.set(t + 50);
                    t
                },
            );
            assert_eq!(pos.status, StageStatus::Confirmed, "case {i} positive failed");
            assert!(pos.provenance.starts_with("predicate_stable_match:"));
            true_verifications += 1;

            // Negative controls: mutate one field at a time and ensure NONE confirm.
            let negatives = vec![
                vec![node("text", &expected_label, &expected_value, true, i % 2 == 0)],
                vec![node("push button", &format!("Other #{i}"), &expected_value, true, i % 2 == 0)],
                vec![node("push button", &expected_label, &format!("wrong-{i}"), true, i % 2 == 0)],
                vec![node("push button", &expected_label, &expected_value, false, i % 2 == 0)],
                vec![node("push button", &expected_label, &expected_value, true, i % 2 != 0)],
                vec![],
            ];

            for neg_nodes in negatives {
                let neg_now = Cell::new(0u64);
                let res = verify_with_sampler(
                    &predicate,
                    || Ok(neg_nodes.clone()),
                    || {
                        let t = neg_now.get();
                        neg_now.set(t + 250);
                        t
                    },
                );
                if res.status == StageStatus::Confirmed {
                    false_verifications += 1;
                }
            }
        }

        assert_eq!(true_verifications, 100);
        assert_eq!(false_verifications, 0);
    }

    #[test]
    fn flickering_node_fails_stable_samples_three() {
        let predicate = VerifyPredicate {
            role: Some("checkbox".to_string()),
            selected: Some(true),
            stable_samples: 3,
            timeout_ms: 500,
            ..Default::default()
        };

        // Pattern: match, match, mismatch, match, match, mismatch (never 3 in a row)
        let samples = [true, true, false, true, true, false, true];
        let mut idx = 0usize;
        let now = Cell::new(0u64);

        let record = verify_with_sampler(
            &predicate,
            || {
                let sel = samples[idx % samples.len()];
                idx += 1;
                Ok(vec![node("checkbox", "Accept", "", true, sel)])
            },
            || {
                let t = now.get();
                now.set(t + 100);
                t
            },
        );

        assert_eq!(record.status, StageStatus::Failed);
        assert!(record.provenance.starts_with("predicate_timeout:"));
    }

    #[test]
    fn sensitive_node_never_leaks_raw_value_in_provenance() {
        let secret = "s3cr3t-password-value-98765";
        let predicate = VerifyPredicate {
            role: Some("password text".to_string()),
            value_equals: Some(secret.to_string()),
            stable_samples: 1,
            timeout_ms: 200,
            ..Default::default()
        };

        let sensitive_node = ObservableNode {
            role: "password text".to_string(),
            label: "Password".to_string(),
            value: "different-secret-value-12345".to_string(),
            enabled: true,
            selected: false,
            sensitive: true,
        };

        let single = evaluate_sample(&predicate, std::slice::from_ref(&sensitive_node));
        assert!(!single.matched);
        assert!(single.sensitive_encountered);
        assert!(!single.reason.contains(secret));
        assert!(!single.reason.contains(&sensitive_node.value));
        assert!(single.reason.contains("[REDACTED]"));

        let now = Cell::new(0u64);
        let record = verify_with_sampler(
            &predicate,
            || Ok(vec![sensitive_node.clone()]),
            || {
                let t = now.get();
                now.set(t + 250);
                t
            },
        );
        assert_eq!(record.status, StageStatus::Failed);
        assert!(!record.provenance.contains(secret));
        assert!(!record.provenance.contains(&sensitive_node.value));
        assert!(record.provenance.contains("[REDACTED]"));
    }

    #[test]
    fn empty_predicate_is_rejected_and_timeout_is_capped() {
        let empty = VerifyPredicate::default();
        assert_eq!(empty.effective_stable_samples(), 1);
        assert_eq!(
            VerifyPredicate {
                timeout_ms: 999_999,
                ..Default::default()
            }
            .effective_timeout_ms(),
            MAX_VERIFY_TIMEOUT_MS
        );

        let record = verify_with_sampler(&empty, || Ok(vec![]), || 0);
        assert_eq!(record.status, StageStatus::Failed);
        assert_eq!(record.provenance, "predicate_invalid:no_selectors");
    }

    #[test]
    fn exists_false_confirms_only_when_matching_node_is_absent() {
        let predicate = VerifyPredicate {
            role: Some("dialog".to_string()),
            label_contains: Some("Confirm".to_string()),
            exists: Some(false),
            stable_samples: 2,
            timeout_ms: 500,
            ..Default::default()
        };

        let absent = evaluate_sample(&predicate, &[]);
        assert!(absent.matched);

        let present = evaluate_sample(
            &predicate,
            &[node("dialog", "Confirm exit", "", true, false)],
        );
        assert!(!present.matched);
    }

    #[test]
    fn sampler_error_returns_unknown_without_auto_confirming() {
        let predicate = VerifyPredicate {
            role: Some("button".to_string()),
            ..Default::default()
        };

        let record = verify_with_sampler(&predicate, || Err("peer disconnected".to_string()), || 0);
        assert_eq!(record.status, StageStatus::Unknown);
        assert!(record.provenance.starts_with("predicate_sampler_error:"));
    }
}
