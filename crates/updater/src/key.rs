//! The updater's embedded trust set: five Ed25519 public keys, each with one job
//!. `release` verifies binary release manifests, `content` verifies content
//! manifests, `snapshot` verifies the common-set snapshot manifest and nothing else (its custody
//! is not decided, <https://github.com/synthaea-lab/agent/issues/43>), `recovery` is held offline and reserved for a key-rotation release
//! ([`crate::rotation`]), and `policy` verifies the signed response-policy document the agent
//! loads at start-up ([`POLICY_PUBLIC_KEY`]; `docs/response.md`, "Response in an installed agent").
//! `policy` is its own role so a content signer can never also arm a kill.
//!
//! A production build embeds the keys in `crates/updater/keys/*.pub` (hex). Since 2026-11-12 they
//! hold TEMPORARY `release`, `content` and `recovery` keys, generated outside the signing-key
//! design ceremony
//! and replaced when the real ones exist; `snapshot` stays `unprovisioned`. A file that says `unprovisioned` makes its static `None` and nothing verifies: the
//! build fails closed instead of trusting a public seed.
//!
//! The public test set (a seed checked into the repository) exists only under the
//! `test-key` cargo feature or `cfg(test)`, so a build without either cannot ship it by
//! omission. In that set `release` and `content` are one key (the content-ring design's development
//! shortcut), `recovery` is a second one and `snapshot` a third, so a snapshot manifest never
//! verifies as a content or release manifest or the other way round.

use std::sync::LazyLock;

#[cfg(any(test, feature = "test-key"))]
use ring::signature::{Ed25519KeyPair, KeyPair};

use crate::hash::hex_decode;

/// `true` when the embedded trust set is the public test set, never a hand-flipped constant:
/// it follows the feature that compiles the test seed in.
pub const SYNTHAEA_UPDATER_TEST_KEY: bool = cfg!(any(test, feature = "test-key"));

/// Present in a binary only if it carries the test set: `tools/check-no-test-key.sh` looks for
/// it in the packaged build (and in a test-set build, to prove the check can see it).
#[cfg(feature = "test-key")]
const TEST_KEY_MARKER: &[u8] = b"SYNTHAEA-PUBLIC-TEST-KEY-SET-V1";

/// Seed of the bundled test `release`/`content` key. Deliberately trivial: public, checked in,
/// and signing nothing beyond local dev builds and tests.
#[cfg(any(test, feature = "test-key"))]
const TEST_KEY_SEED: [u8; 32] = [0x42; 32];

/// Seed of the bundled test `recovery` key.
#[cfg(any(test, feature = "test-key"))]
const TEST_RECOVERY_SEED: [u8; 32] = [0x43; 32];

/// Seed of the bundled test `policy` key. Signs the response-policy document a `test-key`
/// build verifies at start-up; distinct from every other role's seed so a content or release
/// signer can never pass as a policy signer.
#[cfg(any(test, feature = "test-key"))]
const TEST_POLICY_SEED: [u8; 32] = [0x45; 32];

/// Seed of the bundled test `snapshot` key. The server's public test signer
/// (`server/lib/snapshot-manifest.ts`, `TEST_SNAPSHOT_SEED`) derives the same key from the same
/// constant, and `server/tests/fixtures/snapshot-manifest-golden.json` is signed by it.
#[cfg(any(test, feature = "test-key"))]
const TEST_SNAPSHOT_SEED: [u8; 32] = [0x44; 32];

/// The test keypair that signs snapshot manifests in tests and lab builds.
///
/// # Panics
///
/// Never: [`TEST_SNAPSHOT_SEED`] is a fixed, valid 32-byte Ed25519 seed.
#[cfg(any(test, feature = "test-key"))]
#[must_use]
pub fn test_snapshot_key_pair() -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed_unchecked(&TEST_SNAPSHOT_SEED)
        .expect("TEST_SNAPSHOT_SEED is a fixed, valid 32-byte Ed25519 seed")
}

/// The test keypair that signs key rotations in tests and lab builds.
///
/// # Panics
///
/// Never: [`TEST_RECOVERY_SEED`] is a fixed, valid 32-byte Ed25519 seed.
#[cfg(any(test, feature = "test-key"))]
#[must_use]
pub fn test_recovery_key_pair() -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed_unchecked(&TEST_RECOVERY_SEED)
        .expect("TEST_RECOVERY_SEED is a fixed, valid 32-byte Ed25519 seed")
}

/// The test keypair that signs releases and content in tests and lab builds.
///
/// # Panics
///
/// Never: [`TEST_KEY_SEED`] is a fixed, valid 32-byte Ed25519 seed.
#[cfg(any(test, feature = "test-key"))]
#[must_use]
pub fn test_key_pair() -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed_unchecked(&TEST_KEY_SEED)
        .expect("TEST_KEY_SEED is a fixed, valid 32-byte Ed25519 seed")
}

/// The test keypair that signs response-policy documents in tests and lab builds.
///
/// # Panics
///
/// Never: [`TEST_POLICY_SEED`] is a fixed, valid 32-byte Ed25519 seed.
#[cfg(any(test, feature = "test-key"))]
#[must_use]
pub fn test_policy_key_pair() -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed_unchecked(&TEST_POLICY_SEED)
        .expect("TEST_POLICY_SEED is a fixed, valid 32-byte Ed25519 seed")
}

#[cfg(any(test, feature = "test-key"))]
fn public_of(seed: &[u8; 32]) -> Option<[u8; 32]> {
    Ed25519KeyPair::from_seed_unchecked(seed)
        .ok()?
        .public_key()
        .as_ref()
        .try_into()
        .ok()
}

/// A key file's public key: the first line that is not blank or a `#` comment, 64 hex
/// characters. Anything else (`unprovisioned`, a typo, a truncated key) is `None`.
#[cfg_attr(any(test, feature = "test-key"), allow(dead_code))]
fn parse_key_file(text: &str) -> Option<[u8; 32]> {
    let line = text
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with('#'))?;
    hex_decode(line)?.try_into().ok()
}

/// Which key of the trust set.
#[derive(Clone, Copy)]
enum Role {
    Release,
    Content,
    Snapshot,
    Recovery,
    Policy,
}

/// The test set, when this build has one: derived from the seeds, not copied.
#[cfg(any(test, feature = "test-key"))]
fn embedded(role: Role, _file: &str) -> Option<[u8; 32]> {
    // Reached whenever a key is read, so the linker keeps the marker in the final binary.
    #[cfg(feature = "test-key")]
    std::hint::black_box(TEST_KEY_MARKER);
    public_of(match role {
        Role::Release | Role::Content => &TEST_KEY_SEED,
        Role::Snapshot => &TEST_SNAPSHOT_SEED,
        Role::Recovery => &TEST_RECOVERY_SEED,
        Role::Policy => &TEST_POLICY_SEED,
    })
}

/// The committed key file; no seed exists in this build.
#[cfg(not(any(test, feature = "test-key")))]
fn embedded(_role: Role, file: &str) -> Option<[u8; 32]> {
    parse_key_file(file)
}

/// Verifies binary release manifests. `None` when no key is provisioned.
pub static RELEASE_PUBLIC_KEY: LazyLock<Option<[u8; 32]>> =
    LazyLock::new(|| embedded(Role::Release, include_str!("../keys/release.pub")));

/// Verifies content manifests. `None` when no key is provisioned. Equal to
/// [`RELEASE_PUBLIC_KEY`] in the test set only.
pub static CONTENT_PUBLIC_KEY: LazyLock<Option<[u8; 32]>> =
    LazyLock::new(|| embedded(Role::Content, include_str!("../keys/content.pub")));

/// Verifies the common-set snapshot manifest and nothing else. `None` when no key is
/// provisioned, which also keeps the agent's snapshot fetch loop off (fail closed). Its custody is
/// the open question of <https://github.com/synthaea-lab/agent/issues/43>; until then only the test set provides one.
pub static SNAPSHOT_PUBLIC_KEY: LazyLock<Option<[u8; 32]>> =
    LazyLock::new(|| embedded(Role::Snapshot, include_str!("../keys/snapshot.pub")));

/// The offline key that signs key rotations and nothing else:
/// [`crate::rotation::KeyRotationManifest`] verifies against it. `None` when no key is provisioned.
pub static RECOVERY_PUBLIC_KEY: LazyLock<Option<[u8; 32]>> =
    LazyLock::new(|| embedded(Role::Recovery, include_str!("../keys/recovery.pub")));

/// Verifies the signed response-policy document the agent loads at start-up
/// (`delivery::response_policy`). `None` when no key is provisioned, which keeps automated
/// response observe-only (the document cannot be verified, so it cannot arm a kill: fail
/// closed). Like [`RECOVERY_PUBLIC_KEY`] it is the embedded key and is not rotated in v1
/// (`docs/response.md`, "Why it is built this way").
pub static POLICY_PUBLIC_KEY: LazyLock<Option<[u8; 32]>> =
    LazyLock::new(|| embedded(Role::Policy, include_str!("../keys/policy.pub")));

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_test_set_release_key_matches_the_test_key_pair() {
        let derived: [u8; 32] = test_key_pair().public_key().as_ref().try_into().unwrap();
        assert_eq!(*RELEASE_PUBLIC_KEY, Some(derived));
        assert_eq!(*CONTENT_PUBLIC_KEY, Some(derived));
    }

    #[test]
    fn the_test_snapshot_key_is_its_own_key_not_the_release_or_recovery_one() {
        let derived: [u8; 32] = test_snapshot_key_pair()
            .public_key()
            .as_ref()
            .try_into()
            .unwrap();
        assert_eq!(*SNAPSHOT_PUBLIC_KEY, Some(derived));
        assert_ne!(*SNAPSHOT_PUBLIC_KEY, *RELEASE_PUBLIC_KEY);
        assert_ne!(*SNAPSHOT_PUBLIC_KEY, *CONTENT_PUBLIC_KEY);
        assert_ne!(*SNAPSHOT_PUBLIC_KEY, *RECOVERY_PUBLIC_KEY);
    }

    #[test]
    fn the_test_recovery_key_is_not_the_release_key() {
        assert!(RECOVERY_PUBLIC_KEY.is_some());
        assert_ne!(*RECOVERY_PUBLIC_KEY, *RELEASE_PUBLIC_KEY);
    }

    #[test]
    fn the_test_policy_key_is_its_own_key_not_the_content_release_or_recovery_one() {
        // A content or release signer must never pass as a policy signer: that separation is
        // the whole reason policy has its own role (it arms a kill).
        let derived: [u8; 32] = test_policy_key_pair()
            .public_key()
            .as_ref()
            .try_into()
            .unwrap();
        assert_eq!(*POLICY_PUBLIC_KEY, Some(derived));
        assert_ne!(*POLICY_PUBLIC_KEY, *RELEASE_PUBLIC_KEY);
        assert_ne!(*POLICY_PUBLIC_KEY, *CONTENT_PUBLIC_KEY);
        assert_ne!(*POLICY_PUBLIC_KEY, *RECOVERY_PUBLIC_KEY);
        assert_ne!(*POLICY_PUBLIC_KEY, *SNAPSHOT_PUBLIC_KEY);
    }

    #[test]
    fn a_committed_key_file_is_a_valid_key_and_never_the_public_test_key() {
        // The files are provisioned (temporarily, see their header): each holds a key, and none
        // of them is the public test set, whose seed anyone can read in this file.
        let test_keys = [
            public_of(&TEST_KEY_SEED).unwrap(),
            public_of(&TEST_SNAPSHOT_SEED).unwrap(),
            public_of(&TEST_RECOVERY_SEED).unwrap(),
        ];
        for file in ["release", "content", "snapshot", "recovery", "policy"] {
            let text =
                std::fs::read_to_string(format!("{}/keys/{file}.pub", env!("CARGO_MANIFEST_DIR")))
                    .unwrap();
            // `snapshot` and `policy` stay `unprovisioned` on purpose: a snapshot key turns the
            // agent's snapshot fetch loop on (undecided custody), and a policy key would let a
            // production install be armed from a signed document before a real signer exists.
            let Some(key) = parse_key_file(&text) else {
                assert!(
                    file == "snapshot" || file == "policy",
                    "{file}.pub does not hold one 64-hex key"
                );
                continue;
            };
            assert!(
                !test_keys.contains(&key),
                "{file}.pub holds a public test key"
            );
        }
    }

    #[test]
    fn a_key_file_holds_one_hex_key_after_its_comments() {
        let hex = "ab".repeat(32);
        assert_eq!(
            parse_key_file(&format!("# the key\n\n  {hex}  \n")),
            Some([0xab; 32])
        );
        assert_eq!(parse_key_file(&hex[..62]), None, "a truncated key");
        assert_eq!(
            parse_key_file(&format!("{hex}00")),
            None,
            "a key that is too long"
        );
        assert_eq!(parse_key_file("# only a comment\n"), None);
    }

    #[test]
    fn every_committed_key_file_is_unprovisioned_or_a_valid_key() {
        // A typo or a truncated key parses to `None`, which at run time reads as "no
        // production key" and hides the real cause. Catch it where the file is committed.
        // `unprovisioned` stays accepted: it is how a file is put back to the fail-closed state.
        for file in ["release", "content", "snapshot", "recovery", "policy"] {
            let text =
                std::fs::read_to_string(format!("{}/keys/{file}.pub", env!("CARGO_MANIFEST_DIR")))
                    .unwrap();
            let line = text
                .lines()
                .map(str::trim)
                .find(|l| !l.is_empty() && !l.starts_with('#'))
                .unwrap_or_else(|| panic!("{file}.pub has no key line"));
            assert!(
                line == "unprovisioned" || parse_key_file(&text).is_some(),
                "{file}.pub is neither `unprovisioned` nor 64 hex characters: {line:?}"
            );
        }
    }

    #[test]
    fn committed_keys_are_distinct_per_role_and_not_all_zero() {
        // Identical files would silently collapse the role separation: a
        // content signer could then sign releases. Vacuous for a file that is `unprovisioned`.
        let keys: Vec<(&str, [u8; 32])> = ["release", "content", "snapshot", "recovery", "policy"]
            .into_iter()
            .filter_map(|file| {
                let text = std::fs::read_to_string(format!(
                    "{}/keys/{file}.pub",
                    env!("CARGO_MANIFEST_DIR")
                ))
                .unwrap();
                parse_key_file(&text).map(|key| (file, key))
            })
            .collect();
        for (file, key) in &keys {
            assert_ne!(*key, [0u8; 32], "{file}.pub is all zeros");
        }
        for (i, (a_file, a)) in keys.iter().enumerate() {
            for (b_file, b) in &keys[i + 1..] {
                assert_ne!(a, b, "{a_file}.pub and {b_file}.pub hold the same key");
            }
        }
    }
}
