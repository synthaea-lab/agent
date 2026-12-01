//! Data structures for a parsed Sigma rule.

use std::collections::HashMap;

use schema::detection::Severity;
use serde::{Deserialize, Deserializer};

/// Sigma rule as loaded from the YAML.
#[derive(Debug, Deserialize)]
pub struct SigmaRule {
    /// Human-readable rule name; copied into [`SigmaAlert::title`].
    pub title: String,
    /// Free-text explanation of what the rule detects; empty when the YAML omits it.
    #[serde(default)]
    pub description: String,
    /// Sigma tags, such as `attack.execution` or `attack.t1059.001`; the ATT&CK technique ids
    /// of an alert are derived from them.
    #[serde(default)]
    pub tags: Vec<String>,
    /// Required by `validate()` for any rule shipped through
    /// [`crate::SigmaEngine::load_rule`] — `Option` here (rather than a plain
    /// required field) so a missing value is one validation error among several,
    /// not a deserialize failure that would also break every hand-parsed YAML
    /// fixture in unit tests that don't care about metadata.
    ///
    /// Upstream Sigma's field is `level` (review, Jihair54/Sollykhan), not
    /// `severity` — `informational`/`low`/`medium`/`high`/`critical`. This crate
    /// targets sigmahq.io and already keeps `falsepositives` for that
    /// compatibility reason; a rule shipped as `severity:` instead was
    /// non-standard and would reject any real `SigmaHQ` rule as-is. `severity`
    /// stays this crate's own name for the mapped value (matching
    /// `schema::detection::Severity` used everywhere else); `informational`
    /// maps to `Low`, the closest existing rung.
    #[serde(default, rename = "level", deserialize_with = "deserialize_level")]
    pub severity: Option<Severity>,
    /// Upstream Sigma field name. Required non-empty by `validate()`.
    #[serde(default)]
    pub falsepositives: Vec<String>,
    /// Upstream Sigma's `logsource` (#719). Absent means `process_creation`, the only category
    /// this engine maps (every rule shipped in `rules/sigma/` omits it); when present,
    /// `validate()` refuses anything this engine would evaluate against the wrong events.
    #[serde(default)]
    pub logsource: Option<LogSource>,
    /// Selections and the condition that combines them.
    pub detection: Detection,
    /// The condition, parsed once (at validation, or on first evaluation of a rule that was
    /// never validated): what evaluation runs, so the text is never re-parsed per event.
    #[serde(skip)]
    compiled:
        std::sync::OnceLock<Result<crate::condition::Compiled, crate::condition::ConditionError>>,
    /// The `re` values of the blocks the condition refers to, compiled once like the condition
    /// and keyed by the value as written.
    #[serde(skip)]
    regexes: std::sync::OnceLock<Result<crate::eval::Regexes, String>>,
}

impl SigmaRule {
    /// The parsed condition, or the reason it is outside the grammar.
    pub(crate) fn compiled(
        &self,
    ) -> &Result<crate::condition::Compiled, crate::condition::ConditionError> {
        self.compiled.get_or_init(|| {
            crate::condition::compile(&self.detection.condition, &self.detection.selections)
        })
    }

    /// The compiled `re` values, or why one of them does not compile.
    pub(crate) fn regexes(&self) -> &Result<crate::eval::Regexes, String> {
        self.regexes
            .get_or_init(|| crate::eval::compile_regexes(self))
    }
}

/// Maps upstream Sigma's `level` string onto `schema::detection::Severity`.
/// `informational` (the one upstream rung with no direct match) becomes `Low`.
/// An unrecognized non-empty value is a deserialize error, not a silent `None`
/// — a typo in `level:` must surface as "bad value", not be indistinguishable
/// from a rule that never set it at all.
fn deserialize_level<'de, D>(deserializer: D) -> Result<Option<Severity>, D::Error>
where
    D: Deserializer<'de>,
{
    let Some(raw) = Option::<String>::deserialize(deserializer)? else {
        return Ok(None);
    };
    match raw.to_lowercase().as_str() {
        "informational" | "low" => Ok(Some(Severity::Low)),
        "medium" => Ok(Some(Severity::Medium)),
        "high" => Ok(Some(Severity::High)),
        "critical" => Ok(Some(Severity::Critical)),
        other => Err(serde::de::Error::custom(format!(
            "unrecognized Sigma `level` value `{other}` (expected \
             informational/low/medium/high/critical)"
        ))),
    }
}

/// `logsource` block of a Sigma rule: which telemetry the rule was written against. Other keys
/// (`definition`, a free-text note for the operator) are ignored.
#[derive(Debug, Default, Deserialize)]
pub struct LogSource {
    /// Event family, such as `process_creation` or `network_connection`.
    #[serde(default)]
    pub category: Option<String>,
    /// Operating system or product, such as `windows`, `linux` or `macos`.
    #[serde(default)]
    pub product: Option<String>,
    /// A specific log channel, such as `security` or `sysmon`.
    #[serde(default)]
    pub service: Option<String>,
}

/// `detection` block of a Sigma rule.
#[derive(Debug, Deserialize)]
pub struct Detection {
    /// Named selections: selection, selection1, filter, etc.
    #[serde(flatten)]
    pub selections: HashMap<String, Selection>,
    /// Condition expression over the named blocks above: see [`crate::condition`] for the
    /// grammar (`and`/`or`/`not`, parentheses, `1 of`/`all of`).
    pub condition: String,
    /// Sigma's `timeframe`: only meaningful with an aggregation, which is not supported. Read so
    /// that the loader can refuse it by name instead of failing to parse it as a block.
    #[serde(default)]
    pub timeframe: Option<String>,
}

/// A selection = map of field → list of values (OR between values).
/// Example:
/// ```yaml
/// selection:
///   Image|endswith: '\cmd.exe'
///   CommandLine|contains: 'payload'
/// ```
///
/// A selection can also be written as a **list** of such maps — OR between the maps, implicit
/// AND inside each one, same as a lone map (issue #982):
/// ```yaml
/// selection:
///   - Image|endswith: '\cmd.exe'
///   - OriginalFileName: 'Cmd.Exe'
/// ```
/// A list of plain strings is still the keyword form below; `serde`'s untagged matching picks
/// the variant by shape, so a list mixing a map and a plain string matches neither and is
/// refused at load (`SigmaError::Yaml`) rather than guessed at.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub enum Selection {
    /// Map of field → values
    FieldMap(HashMap<String, ValueList>),
    /// List of maps: OR between the maps, each one an implicit AND like `FieldMap`
    OrOfMaps(Vec<HashMap<String, ValueList>>),
    /// List of keywords
    Keywords(Vec<String>),
}

/// A Sigma value can be a scalar or a list (implicit OR).
#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub enum ValueList {
    /// One scalar value.
    Single(String),
    /// A YAML list of values: a match on any of them is a match (implicit OR).
    Many(Vec<String>),
}

impl ValueList {
    /// Borrows the values as a vector of `&str`, whether the YAML held a single scalar or a
    /// list. Allocates; the order is the YAML order.
    #[must_use]
    pub fn as_slice(&self) -> Vec<&str> {
        match self {
            ValueList::Single(s) => vec![s.as_str()],
            ValueList::Many(v) => v.iter().map(|s| s.as_str()).collect(),
        }
    }
}

/// Alert emitted when a Sigma rule matches.
#[derive(Debug, Clone)]
pub struct SigmaAlert {
    /// Title of the rule that matched.
    pub title: String,
    /// Raw tag list of the rule, tactic tags included.
    pub tags: Vec<String>,
    /// Description of the rule that matched; empty if the rule has none.
    pub description: String,
    /// Mapped from the rule's `level` (`informational` and `low` both give `Low`); `Low` for a rule
    /// that never went through `validate()` and so has no `level`.
    pub severity: Severity,
    /// ATT&CK technique ids (`T1234`, `T1234.001`) extracted from `tags`, normalized
    /// to bare uppercase form — issue #74. `tags` keeps the full raw list (tactic
    /// tags included); this is the filtered, structured subset of it.
    pub techniques: Vec<String>,
}
