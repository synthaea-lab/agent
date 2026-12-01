//! Loading the signed response policy the installed service arms response from (issue #25).
//!
//! The watchdog starts the agent as `agent run --alerts <path>` with no response flags, so a
//! packaged install passes neither `--enable-kill` nor `--enable-quarantine`: it observes only.
//! This module is the one path by which that install can arm a kill or a quarantine — and only
//! when a signed [`policy::Policy`] document explicitly enables the action AND verifies against
//! the embedded policy key ([`updater::key::POLICY_PUBLIC_KEY`]).
//!
//! ## Off by default is sacred
//!
//! [`load`] never fails open and never returns an error. No policy file, an unreadable one, a
//! malformed one, an unsigned or wrongly-signed one, one signed by the wrong key, one with a
//! mismatching schema, or one with the response section absent — every one of these yields
//! [`ResponsePolicy::default()`] (all actions disabled, observe-only). An action is armed only on
//! the single happy path: a document that parses, carries the current schema, verifies against the
//! trusted key, and sets the flag. The reason for any rejection travels in [`Provenance`] so the
//! agent can audit, on a live host, exactly why response is or is not armed.
//!
//! ## Key management
//!
//! The policy document is verified with [`policy::verify`], whose key this build pins at compile
//! time through [`updater::key::POLICY_PUBLIC_KEY`] — the same embedded, role-separated,
//! fail-closed trust set that verifies releases and content, with `policy` its own role so a
//! content signer can never also arm a kill. A production build with no provisioned policy signer
//! embeds no key, so it can never be armed from a document (fail closed); only a `test-key` (lab)
//! build trusts one, and against the public test key, which [`Provenance`] flags loudly.

use std::path::{Path, PathBuf};

use policy::{Policy, ResponsePolicy};

/// The conventional file name the service looks for beside `agent.toml` when `[response]
/// policy_path` is not set.
const DEFAULT_POLICY_FILE: &str = "response-policy.json";

/// How many leading hex characters of the signature identify a verified policy in the audit log —
/// enough to tell two policy publishes apart without quoting the whole 128-character signature.
const SIGNATURE_ID_LEN: usize = 16;

/// Where a response policy came from, for the start-up audit line. Carries enough for an operator
/// to see on a live host whether response is armed and, if not, why not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Provenance {
    /// No policy file was configured and none was found at the default path: observe-only.
    NoPolicy,
    /// A signed document verified and is in force. `test_key` is true when it was verified against
    /// the public test key (a `test-key` build), never a production signer.
    Verified {
        /// The document's monotized issue version ([`policy::PolicyMetadata::policy_version`]).
        policy_version: u64,
        /// The first [`SIGNATURE_ID_LEN`] hex characters of the verified signature.
        signature_id: String,
        /// Whether the trusted key was the public test key.
        test_key: bool,
    },
    /// A policy file was considered but could not be trusted; observe-only. `reason` is safe to log
    /// (it never quotes document bytes).
    Rejected {
        /// Why the document was refused, in operator-facing words.
        reason: String,
    },
}

impl Provenance {
    /// A one-line, operator-facing summary for the start-up audit record.
    #[must_use]
    pub fn describe(&self) -> String {
        match self {
            Self::NoPolicy => "no signed policy (observe-only)".to_string(),
            Self::Verified {
                policy_version,
                signature_id,
                test_key,
            } => {
                let key = if *test_key { " [PUBLIC TEST KEY]" } else { "" };
                format!("signed policy v{policy_version} (sig {signature_id}){key}")
            }
            Self::Rejected { reason } => format!("policy rejected, observe-only: {reason}"),
        }
    }
}

/// The outcome of loading a response policy: the [`ResponsePolicy`] to enforce (always the safe
/// value — [`ResponsePolicy::default()`] on anything but a verified, flag-setting document) and the
/// [`Provenance`] that explains it.
#[derive(Debug, Clone)]
pub struct ResponsePolicyLoad {
    /// The policy to feed to the sink. Never arms an action the trusted path did not confirm.
    pub policy: ResponsePolicy,
    /// Where the policy came from, for the audit line.
    pub provenance: Provenance,
    /// The path that was considered, for the audit line.
    pub source: PathBuf,
}

/// Loads the signed response policy for the installed service.
///
/// `configured` is `[response] policy_path` from `agent.toml` (validated absolute already);
/// `config_path` is the `agent.toml` the agent actually read, so the default policy file is its
/// sibling `response-policy.json` — the same "follow where the config was discovered" rule the
/// agent uses for its other derived paths.
///
/// Never fails: see the module doc. Every unhappy outcome is observe-only.
#[must_use]
pub fn load(configured: Option<&Path>, config_path: &Path) -> ResponsePolicyLoad {
    let (path, explicit) = resolve_path(configured, config_path);
    load_from_path(&path, explicit, trusted_key().as_ref(), is_test_key())
}

/// Combines the hand-started CLI flags with a signed document, per action: an action is armed if
/// *either* source armed it. The signed policy is what the installed service runs on; the
/// `--enable-kill`/`--enable-quarantine` flags remain the hand-start override, and neither source
/// can switch off what the other turned on (off is expressed by removing the opt-in, not by a
/// second one). With no flags and no signed policy, every action is off — off by default holds by
/// construction (`docs/response.md`, "Why it is built this way").
#[must_use]
pub fn combine(cli_flags: ResponsePolicy, signed: ResponsePolicy) -> ResponsePolicy {
    ResponsePolicy {
        kill_enabled: cli_flags.kill_enabled || signed.kill_enabled,
        quarantine_enabled: cli_flags.quarantine_enabled || signed.quarantine_enabled,
        isolate_enabled: cli_flags.isolate_enabled || signed.isolate_enabled,
    }
}

/// The trusted policy verify key this build pins, or `None` when none is provisioned.
fn trusted_key() -> Option<[u8; 32]> {
    *updater::key::POLICY_PUBLIC_KEY
}

/// Whether the trusted set is the public test set (a `test-key` build), to flag it in the audit.
fn is_test_key() -> bool {
    updater::key::SYNTHAEA_UPDATER_TEST_KEY
}

/// The policy path to read and whether it was named explicitly (which changes how a missing file
/// is reported: an explicit path that is missing is a rejection the operator should see; a missing
/// default file is just the unconfigured, observe-only case).
fn resolve_path(configured: Option<&Path>, config_path: &Path) -> (PathBuf, bool) {
    match configured {
        Some(path) => (path.to_path_buf(), true),
        None => {
            let default = config_path
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join(DEFAULT_POLICY_FILE);
            (default, false)
        }
    }
}

/// Reads the file at `path` and evaluates it. A missing default file is [`Provenance::NoPolicy`]; a
/// missing explicit file, or any other read failure, is a rejection. Never returns an error.
fn load_from_path(
    path: &Path,
    explicit: bool,
    trusted_key: Option<&[u8; 32]>,
    test_key: bool,
) -> ResponsePolicyLoad {
    let observe_only = |provenance| ResponsePolicyLoad {
        policy: ResponsePolicy::default(),
        provenance,
        source: path.to_path_buf(),
    };
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound && !explicit => {
            return observe_only(Provenance::NoPolicy);
        }
        Err(error) => {
            return observe_only(Provenance::Rejected {
                reason: format!("cannot read {}: {error}", path.display()),
            });
        }
    };
    let mut load = evaluate(&bytes, trusted_key, test_key);
    load.source = path.to_path_buf();
    load
}

/// Interprets already-read document bytes against `trusted_key`. Pure, so every off-by-default
/// case is a unit test with no file on disk. `source` is filled in by the caller.
fn evaluate(bytes: &[u8], trusted_key: Option<&[u8; 32]>, test_key: bool) -> ResponsePolicyLoad {
    let observe_only = |reason: String| ResponsePolicyLoad {
        policy: ResponsePolicy::default(),
        provenance: Provenance::Rejected { reason },
        source: PathBuf::new(),
    };

    let document: Policy = match serde_json::from_slice(bytes) {
        Ok(document) => document,
        Err(error) => return observe_only(format!("not a valid policy document: {error}")),
    };
    if document.metadata.schema_version != policy::SCHEMA_VERSION {
        return observe_only(format!(
            "schema version {} is not the supported {}",
            document.metadata.schema_version,
            policy::SCHEMA_VERSION
        ));
    }
    // No trusted key (a production build with no provisioned signer): the document cannot be
    // verified, so it cannot arm anything. Fail closed.
    let Some(key) = trusted_key else {
        return observe_only(
            "this build embeds no policy signing key, so a response policy cannot be verified"
                .to_string(),
        );
    };
    if let Err(error) = policy::verify(&document, key) {
        return observe_only(format!("signature does not verify: {error}"));
    }

    // Verified. The response section is optional; absent means every action off, which is a
    // perfectly valid (observe-only) signed policy, not a rejection.
    let response = document.payload.response.unwrap_or_default();
    ResponsePolicyLoad {
        policy: ResponsePolicy {
            kill_enabled: response.kill_enabled,
            quarantine_enabled: response.quarantine_enabled,
            isolate_enabled: response.isolate_enabled,
        },
        provenance: Provenance::Verified {
            policy_version: document.metadata.policy_version,
            signature_id: signature_id(&document.metadata.signature),
            test_key,
        },
        source: PathBuf::new(),
    }
}

/// The short identifier of a signature for the audit line: its first [`SIGNATURE_ID_LEN`]
/// characters, or the whole string when it is shorter (a malformed signature never reaches here —
/// verification ran first).
fn signature_id(signature: &str) -> String {
    signature.chars().take(SIGNATURE_ID_LEN).collect()
}

#[cfg(test)]
mod tests {
    use policy::{PolicyMetadata, PolicyPayload, ResponseSection, SCHEMA_VERSION};
    use ring::signature::Ed25519KeyPair;
    use updater::key::{test_policy_key_pair, test_recovery_key_pair};

    use super::*;

    /// The public half of the test policy key — the trusted key in these tests.
    fn trusted() -> [u8; 32] {
        *updater::key::POLICY_PUBLIC_KEY
            .as_ref()
            .expect("test-key build provisions a policy key")
    }

    fn document(response: Option<ResponseSection>) -> Policy {
        Policy {
            metadata: PolicyMetadata {
                schema_version: SCHEMA_VERSION,
                policy_version: 7,
                issued_at_ns: 0,
                signature: String::new(),
            },
            payload: PolicyPayload {
                response,
                ..PolicyPayload::default()
            },
        }
    }

    fn signed_bytes(mut doc: Policy, key: &Ed25519KeyPair) -> Vec<u8> {
        policy::sign(&mut doc, key).unwrap();
        serde_json::to_vec(&doc).unwrap()
    }

    fn enabled() -> ResponseSection {
        ResponseSection {
            kill_enabled: true,
            quarantine_enabled: true,
            isolate_enabled: false,
        }
    }

    fn eval(bytes: &[u8]) -> ResponsePolicyLoad {
        evaluate(bytes, Some(&trusted()), true)
    }

    #[test]
    fn a_valid_signed_kill_policy_arms_kill_and_quarantine() {
        let bytes = signed_bytes(document(Some(enabled())), &test_policy_key_pair());
        let load = eval(&bytes);
        assert!(load.policy.kill_enabled, "{:?}", load.provenance);
        assert!(load.policy.quarantine_enabled);
        assert!(matches!(
            load.provenance,
            Provenance::Verified {
                policy_version: 7,
                test_key: true,
                ..
            }
        ));
    }

    #[test]
    fn a_verified_policy_with_no_response_section_is_observe_only_not_rejected() {
        // Absent response section is a valid signed policy that arms nothing — not a rejection.
        let bytes = signed_bytes(document(None), &test_policy_key_pair());
        let load = eval(&bytes);
        assert_eq!(load.policy, ResponsePolicy::default());
        assert!(matches!(load.provenance, Provenance::Verified { .. }));
    }

    #[test]
    fn an_unsigned_policy_is_observe_only() {
        // Serialized without ever signing: the signature field is the empty placeholder.
        let bytes = serde_json::to_vec(&document(Some(enabled()))).unwrap();
        let load = eval(&bytes);
        assert_eq!(load.policy, ResponsePolicy::default());
        assert!(matches!(load.provenance, Provenance::Rejected { .. }));
    }

    #[test]
    fn a_policy_signed_by_the_wrong_key_is_observe_only() {
        // Signed by the recovery key, verified against the policy key: a role-separation failure.
        let bytes = signed_bytes(document(Some(enabled())), &test_recovery_key_pair());
        let load = eval(&bytes);
        assert_eq!(load.policy, ResponsePolicy::default());
        assert!(matches!(load.provenance, Provenance::Rejected { .. }));
    }

    #[test]
    fn a_tampered_signed_policy_is_observe_only() {
        // Sign an observe-only document, then flip the kill flag after signing: the canonical
        // bytes change, so the signature no longer verifies.
        let mut doc = document(Some(ResponseSection {
            kill_enabled: false,
            ..enabled()
        }));
        policy::sign(&mut doc, &test_policy_key_pair()).unwrap();
        doc.payload.response = Some(enabled());
        let bytes = serde_json::to_vec(&doc).unwrap();
        let load = eval(&bytes);
        assert!(!load.policy.kill_enabled);
        assert!(matches!(load.provenance, Provenance::Rejected { .. }));
    }

    #[test]
    fn a_corrupt_document_is_observe_only() {
        let load = eval(b"{ this is not json");
        assert_eq!(load.policy, ResponsePolicy::default());
        assert!(matches!(load.provenance, Provenance::Rejected { .. }));
    }

    #[test]
    fn a_mismatching_schema_version_is_observe_only() {
        let mut doc = document(Some(enabled()));
        doc.metadata.schema_version = SCHEMA_VERSION + 1;
        let bytes = signed_bytes(doc, &test_policy_key_pair());
        let load = eval(&bytes);
        assert_eq!(load.policy, ResponsePolicy::default());
        assert!(matches!(load.provenance, Provenance::Rejected { .. }));
    }

    #[test]
    fn a_build_without_a_trusted_key_never_arms_even_a_valid_signature() {
        // Simulate a production build with no provisioned signer: the signature is genuine, but
        // the build cannot verify it, so it must stay observe-only. Fail closed.
        let bytes = signed_bytes(document(Some(enabled())), &test_policy_key_pair());
        let load = evaluate(&bytes, None, false);
        assert_eq!(load.policy, ResponsePolicy::default());
        assert!(matches!(load.provenance, Provenance::Rejected { .. }));
    }

    #[test]
    fn a_missing_default_file_is_observe_only_without_an_alarm() {
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("agent.toml");
        let load = load(None, &config_path);
        assert_eq!(load.policy, ResponsePolicy::default());
        assert_eq!(load.provenance, Provenance::NoPolicy);
        assert_eq!(load.source, dir.path().join(DEFAULT_POLICY_FILE));
    }

    #[test]
    fn a_missing_explicit_file_is_rejected_not_silent() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("nope.json");
        let load = load(Some(&missing), &dir.path().join("agent.toml"));
        assert_eq!(load.policy, ResponsePolicy::default());
        assert!(matches!(load.provenance, Provenance::Rejected { .. }));
    }

    #[test]
    fn a_valid_signed_policy_on_disk_is_loaded_from_the_default_path() {
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("agent.toml");
        let bytes = signed_bytes(document(Some(enabled())), &test_policy_key_pair());
        std::fs::write(dir.path().join(DEFAULT_POLICY_FILE), bytes).unwrap();
        let load = load(None, &config_path);
        assert!(load.policy.kill_enabled);
        assert!(matches!(load.provenance, Provenance::Verified { .. }));
    }

    #[test]
    fn combine_is_a_per_action_or_and_off_by_default_holds() {
        let off = ResponsePolicy::default();
        assert_eq!(combine(off, off), off, "nothing on either side stays off");

        let kill_flag = ResponsePolicy {
            kill_enabled: true,
            ..off
        };
        let quarantine_signed = ResponsePolicy {
            quarantine_enabled: true,
            ..off
        };
        let merged = combine(kill_flag, quarantine_signed);
        assert!(merged.kill_enabled, "the CLI flag arms kill");
        assert!(
            merged.quarantine_enabled,
            "the signed policy arms quarantine"
        );
    }
}
