//! Evaluation of validated rules against events. Everything here assumes the rule
//! passed [`crate::validate`] — the defensive `false` arms exist only for direct
//! evaluation of hand-constructed rules in tests.

use std::{cell::OnceCell, collections::HashMap};

use regex::Regex;
use schema::{ExecEvent, detection::Severity};

use crate::{
    rule::{Selection, SigmaAlert, SigmaRule, ValueList},
    validate::technique_id,
};

/// A rule's compiled `re` values, keyed by the value as written in the rule.
pub(crate) type Regexes = HashMap<String, Regex>;

/// Upper bound on one compiled `re` value. The `regex` crate's default is 10 MiB per pattern;
/// a rule set of a few hundred rules must not be able to reach that per value.
const REGEX_SIZE_LIMIT: usize = 1 << 20;

/// Evaluates a validated rule against an `ExecEvent`: its condition over its blocks. A rule
/// whose condition is outside the grammar (never validated) matches nothing.
pub(crate) fn eval_rule_exec(rule: &SigmaRule, event: &ExecEvent) -> Option<SigmaAlert> {
    let (Ok(compiled), Ok(regexes)) = (rule.compiled(), rule.regexes()) else {
        return None;
    };
    let haystacks = Haystacks::new(event, regexes);
    let matched = compiled.eval(|index| {
        rule.detection
            .selections
            .get(&compiled.blocks[index])
            .is_some_and(|selection| eval_selection_exec(selection, event, &haystacks))
    });
    if matched {
        Some(SigmaAlert {
            title: rule.title.clone(),
            tags: rule.tags.clone(),
            description: rule.description.clone(),
            // `validate()` rejects a missing severity for anything shipped through
            // `SigmaEngine::load_rule` — the fallback only fires for a
            // hand-constructed rule evaluated directly in a test.
            severity: rule.severity.unwrap_or(Severity::Low),
            techniques: rule.tags.iter().filter_map(|t| technique_id(t)).collect(),
        })
    } else {
        None
    }
}

/// Compiles the `re` values of the blocks `rule`'s condition refers to; a block it does not refer
/// to is never evaluated, the same as for every other check. A rule whose condition does not
/// parse has none: its condition error is what refuses it.
///
/// # Errors
///
/// A value the `regex` crate refuses (look-around and backreferences are not in its syntax) or
/// that compiles over [`REGEX_SIZE_LIMIT`], named with the crate's reason on one line.
pub(crate) fn compile_regexes(rule: &SigmaRule) -> Result<Regexes, String> {
    let mut regexes = Regexes::new();
    let Ok(compiled) = rule.compiled() else {
        return Ok(regexes);
    };
    let maps = compiled
        .blocks
        .iter()
        .filter_map(|name| rule.detection.selections.get(name))
        .flat_map(|selection| match selection {
            Selection::FieldMap(fields) => std::slice::from_ref(fields),
            Selection::OrOfMaps(maps) => maps.as_slice(),
            Selection::Keywords(_) => &[],
        });
    for fields in maps {
        for (spec, values) in fields {
            if !is_regex_spec(spec) {
                continue;
            }
            for value in values.as_slice() {
                if regexes.contains_key(value) {
                    continue;
                }
                let regex = regex::RegexBuilder::new(value)
                    .size_limit(REGEX_SIZE_LIMIT)
                    .build()
                    .map_err(|error| {
                        let reason = error.to_string();
                        let reason = reason.split_whitespace().collect::<Vec<_>>().join(" ");
                        format!("`re` value `{value}` in `{spec}`: {reason}")
                    })?;
                regexes.insert(value.to_string(), regex);
            }
        }
    }
    Ok(regexes)
}

/// Whether a field specification's matching modifier is `re`.
fn is_regex_spec(spec: &str) -> bool {
    parse_field_spec(spec)
        .modifiers
        .next()
        .is_some_and(|modifier| modifier.eq_ignore_ascii_case("re"))
}

/// A field this engine reads from an `ExecEvent`.
#[derive(Clone, Copy)]
enum Field {
    Image,
    CommandLine,
    ParentImage,
    ParentCommandLine,
    OriginalFileName,
    Company,
    Description,
    Product,
}

impl Field {
    /// The field a Sigma field name designates, ignoring case; `None` for a field this engine
    /// does not read.
    fn parse(name: &str) -> Option<Self> {
        [
            ("image", Self::Image),
            ("commandline", Self::CommandLine),
            ("parentimage", Self::ParentImage),
            ("parentcommandline", Self::ParentCommandLine),
            ("originalfilename", Self::OriginalFileName),
            ("company", Self::Company),
            ("description", Self::Description),
            ("product", Self::Product),
        ]
        .into_iter()
        .find_map(|(known, field)| name.eq_ignore_ascii_case(known).then_some(field))
    }

    /// The field's value as the sensor reported it; `None` when the event lacks it.
    fn raw(self, event: &ExecEvent) -> Option<&str> {
        match self {
            Self::Image => Some(&event.image_path),
            Self::CommandLine => Some(&event.cmdline),
            Self::ParentImage => event.parent_image_path.as_deref(),
            Self::ParentCommandLine => event.parent_cmdline.as_deref(),
            Self::OriginalFileName => event.original_file_name.as_deref(),
            Self::Company => event.company_name.as_deref(),
            Self::Description => event.file_description.as_deref(),
            Self::Product => event.product_name.as_deref(),
        }
    }
}

/// The lowercased fields of one event, each made at most once however many blocks and field
/// specifications read it: a condition over many blocks costs three allocations, not one per
/// field specification. `re` reads the fields as reported instead, without allocating.
struct Haystacks<'a> {
    event: &'a ExecEvent,
    regexes: &'a Regexes,
    image: OnceCell<String>,
    cmdline: OnceCell<String>,
    parent_image: OnceCell<Option<String>>,
    parent_cmdline: OnceCell<Option<String>>,
    original_file_name: OnceCell<Option<String>>,
    company: OnceCell<Option<String>>,
    description: OnceCell<Option<String>>,
    product: OnceCell<Option<String>>,
}

impl<'a> Haystacks<'a> {
    fn new(event: &'a ExecEvent, regexes: &'a Regexes) -> Self {
        Self {
            event,
            regexes,
            image: OnceCell::new(),
            cmdline: OnceCell::new(),
            parent_image: OnceCell::new(),
            parent_cmdline: OnceCell::new(),
            original_file_name: OnceCell::new(),
            company: OnceCell::new(),
            description: OnceCell::new(),
            product: OnceCell::new(),
        }
    }

    /// The lowercased value of a supported field; `None` for `ParentImage` and
    /// `ParentCommandLine` when the sensor provided no lineage, for the PE version-resource
    /// fields (`OriginalFileName`, `Company`, `Description`, `Product`) when enrichment found
    /// none (no PE version resource, parse failure, or the image was over `enrich`'s size
    /// budget — #983), and for a field no validated rule uses.
    fn get(&self, field: Field) -> Option<&str> {
        let event = self.event;
        let raw = field.raw(event);
        match field {
            Field::Image => Some(self.image.get_or_init(|| event.image_path.to_lowercase())),
            Field::CommandLine => Some(self.cmdline.get_or_init(|| event.cmdline.to_lowercase())),
            Field::ParentImage => lowered(&self.parent_image, raw),
            Field::ParentCommandLine => lowered(&self.parent_cmdline, raw),
            Field::OriginalFileName => lowered(&self.original_file_name, raw),
            Field::Company => lowered(&self.company, raw),
            Field::Description => lowered(&self.description, raw),
            Field::Product => lowered(&self.product, raw),
        }
    }
}

/// `value` lowercased, made once into `cell`.
fn lowered<'c>(cell: &'c OnceCell<Option<String>>, value: Option<&str>) -> Option<&'c str> {
    cell.get_or_init(|| value.map(str::to_lowercase)).as_deref()
}

/// Evaluates a selection against an `ExecEvent`.
fn eval_selection_exec(
    selection: &Selection,
    event: &ExecEvent,
    haystacks: &Haystacks<'_>,
) -> bool {
    match selection {
        Selection::FieldMap(fields) => eval_field_map(fields, haystacks),
        // OR between the maps; each one keeps `FieldMap`'s implicit AND between fields.
        Selection::OrOfMaps(maps) => maps.iter().any(|fields| eval_field_map(fields, haystacks)),
        Selection::Keywords(keywords) => eval_keywords(keywords, &event.cmdline),
    }
}

/// Implicit AND between a map's fields — the body shared by `FieldMap` and every element of
/// `OrOfMaps`.
fn eval_field_map(
    fields: &std::collections::HashMap<String, ValueList>,
    haystacks: &Haystacks<'_>,
) -> bool {
    fields
        .iter()
        .all(|(field_spec, values)| eval_field(field_spec, values, haystacks))
}

/// OR over the full command line; keywords share the field values' wildcard
/// semantics (`*mimikatz*` must strip its stars, not be matched literally). A bare
/// keyword means substring containment.
fn eval_keywords(keywords: &[String], cmdline: &str) -> bool {
    let lower = cmdline.to_lowercase();
    keywords.iter().any(|kw| {
        let k = kw.to_lowercase();
        if k.contains('*') {
            glob_match(&lower, &k)
        } else {
            lower.contains(&k)
        }
    })
}

/// Evaluates one Sigma field. `ParentImage` and `ParentCommandLine` match only when the
/// sensor provided lineage (see `schema::ExecEvent::parent_image_path` and `parent_cmdline`).
fn eval_field(field_spec: &str, values: &ValueList, haystacks: &Haystacks<'_>) -> bool {
    let parsed = parse_field_spec(field_spec);
    let Some((modifier, all)) = parse_modifiers(parsed.modifiers) else {
        return false;
    };
    // `None` (unreachable for validated rules; defensive for direct eval of a hand-constructed
    // rule): a field this engine does not know.
    let Some(field) = Field::parse(parsed.field) else {
        return false;
    };
    let modifier = modifier.map(str::to_lowercase);
    let modifier = modifier.as_deref();

    if modifier == Some("re") {
        // Sigma's `re` is case-sensitive: it reads the field as reported, not lowercased. A
        // value missing from the compiled set (a hand-constructed rule) matches nothing.
        let Some(raw) = field.raw(haystacks.event) else {
            return false;
        };
        return any_or_all(values, all, |value| {
            haystacks
                .regexes
                .get(value)
                .is_some_and(|regex| regex.is_match(raw))
        });
    }
    // `None`: no lineage, or no PE version resource.
    let Some(haystack) = haystacks.get(field) else {
        return false;
    };
    any_or_all(values, all, |value| match_value(haystack, value, modifier))
}

/// A value list's OR, or its AND with `|all`, of `matches`.
fn any_or_all(values: &ValueList, all: bool, matches: impl Fn(&str) -> bool) -> bool {
    match values {
        ValueList::Single(value) => matches(value),
        ValueList::Many(values) if all => {
            !values.is_empty() && values.iter().all(|value| matches(value))
        }
        ValueList::Many(values) => values.iter().any(|value| matches(value)),
    }
}

/// The matching modifier and the `|all` flag of a field specification's modifiers: at most
/// one matching modifier, optionally followed by `all`. `None` for any other shape, which
/// evaluation treats as never matching. [`crate::validate`] refuses the same shapes with a
/// specific message; a test keeps the two in agreement.
pub(crate) fn parse_modifiers<'a>(
    mut modifiers: impl Iterator<Item = &'a str>,
) -> Option<(Option<&'a str>, bool)> {
    let mut matching = None;
    let mut all = false;
    if let Some(first) = modifiers.next() {
        if first.eq_ignore_ascii_case("all") {
            return None;
        }
        matching = Some(first);
        if let Some(second) = modifiers.next() {
            if !second.eq_ignore_ascii_case("all") || modifiers.next().is_some() {
                return None;
            }
            all = true;
        }
    }
    Some((matching, all))
}

/// Parses a field specification into its field name and modifiers without allocating.
pub(crate) fn parse_field_spec(spec: &str) -> ParsedFieldSpec<'_> {
    let mut parts = spec.split('|');
    let field = parts.next().unwrap_or(spec);
    ParsedFieldSpec {
        field,
        modifiers: parts,
    }
}

pub(crate) struct ParsedFieldSpec<'a> {
    pub field: &'a str,
    pub modifiers: std::str::Split<'a, char>,
}

/// Tests whether `haystack` matches `pattern` according to the Sigma modifier. The haystack
/// and the modifier arrive already lowercased (see `eval_field`): validation accepts
/// modifiers case-insensitively and evaluation must agree (`Image|EndsWith` loaded fine but
/// silently glob-matched before that was fixed).
fn match_value(haystack: &str, pattern: &str, modifier: Option<&str>) -> bool {
    let p = pattern.to_lowercase();
    match modifier {
        None => glob_match(haystack, &p),
        Some("contains") => haystack.contains(&p),
        Some("startswith") => haystack.starts_with(&p),
        Some("endswith") => haystack.ends_with(&p),
        _ => glob_match(haystack, &p),
    }
}

/// Minimal wildcard glob: `*` at the start/end only.
pub(crate) fn glob_match(haystack: &str, pattern: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    let starts_star = pattern.starts_with('*');
    let ends_star = pattern.ends_with('*');
    let inner = pattern.trim_matches('*');
    match (starts_star, ends_star) {
        (true, true) => haystack.contains(inner),
        (true, false) => haystack.ends_with(inner),
        (false, true) => haystack.starts_with(inner),
        (false, false) => haystack == pattern,
    }
}
