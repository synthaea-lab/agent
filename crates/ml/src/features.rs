//! Feature extractors: the single definition of every model feature. The training reads
//! them through `agent ml-features` ([`crate::export`]), so a model is trained on the
//! numbers this code computes at inference; the golden files in `tests/fixtures/` pin the
//! values so a change to one is a deliberate change (and a retraining).

pub mod cmdline;
pub mod common_set;
pub mod correlation;
pub mod correlation_v2;
pub mod lineage;
pub mod rarity;
pub mod t1;
