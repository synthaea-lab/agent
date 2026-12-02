//! # sigma
//!
//! Minimal Sigma evaluation engine (<https://sigmahq.io>), migrated from
//! `old/crates/synthaea-sigma`. Supported subset:
//! - `logsource` `category: process_creation` (or none), with a `product` matching the rule's
//!   platform directory; other categories and log channels are refused (#719)
//! - `Image`, `CommandLine`, `ParentImage` and `ParentCommandLine` fields mapped onto
//!   [`schema::ExecEvent`] (the two parent fields use the lineage sensors fill when they can — a
//!   field selection on one simply never matches events without it, so a `not` filter on one
//!   does not apply and the rule still fires), and on Windows rules the PE
//!   version-resource strings `OriginalFileName`, `Company`, `Description` and `Product`
//! - Simple `selection` conditions (implicit AND between fields, OR between values by default;
//!   `|all` requires every listed value to match), a selection written as a list of maps (OR
//!   between the maps, issue #982), keyword lists
//! - `contains`/`startswith`/`endswith` modifiers, optionally followed by `|all`, and `*`
//!   wildcards at start/end; case-only duplicate field specs are refused
//! - the `re` modifier, optionally followed by `|all`: case-sensitive, in the `regex` crate's
//!   syntax (no look-around or backreferences: such a value is refused at load), compiled once
//!   per rule
//! - conditions over any number of named blocks: `and`, `or`, `not` (that precedence),
//!   parentheses, `1 of` / `all of` a block, a `prefix*` pattern or `them` — see [`condition`]
//!   for the grammar and its bounds
//!
//! Anything outside the subset is rejected **loudly at load time** — a rule with an
//! unsupported condition, field, or modifier fails to load with a precise error
//! instead of silently never matching (the old engine's behavior, fixed per issue #11).

mod condition;
pub mod engine;
mod eval;
pub mod rule;
mod validate;

#[cfg(test)]
mod condition_tests;
#[cfg(test)]
mod tests;

pub use engine::{Platform, SigmaEngine, SigmaError};
pub use rule::SigmaAlert;
