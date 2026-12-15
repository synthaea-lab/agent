//! # updater
//!
//! The update client: self-update of the agent binaries (staged, verified, with
//! rollback) and download/verification of detection content and ML models via canary
//! rings. Must keep working when everything else is degraded — an agent that cannot
//! update is an agent an attacker gets to keep.
//!
//! This first slice implements the updater design's Linux-first scope: binary self-update —
//! manifest signing/verification ([`manifest`]), the `bootstrap`/`current`/`versions`
//! layout and its atomic symlink swap (`layout`, Linux-only), and the local ban
//! list ([`banlist`]) that `rollback` (Linux-only) reads and writes. Windows/macOS
//! binary self-update is out of scope: neither has a layout yet.
//!
//! Content distribution (rules/models via canary rings, issues #73/#49)
//! adds [`content`]: verification of a signed [`ContentManifest`] against the
//! same embedded key, and per-entry hash comparison against what's already
//! applied. Fetching the manifest over the network, downloading artifacts, and
//! reloading rules/models into a running agent are still the binary's job, not
//! this crate's — same LEAF-crate reasoning as below.
//!
//! Deliberately library-only: wiring this into `agent`/`watchdog` (heartbeat
//! registration via `tamper::heartbeat::SilenceMonitor`, supervised restart,
//! download transport) is the `agent` binary's job, not this crate's — `updater` is
//! a LEAF crate and may not depend on `tamper` or `transport`
//! (`tools/check-deps.py`); only a binary may compose all three.

pub mod banlist;
pub mod content;
pub mod error;
pub mod fsutil;
pub mod hash;
pub mod key;
#[cfg(target_os = "linux")]
pub mod layout;
pub mod manifest;
pub mod ml_threshold;
pub mod rotation;
mod signed;
#[cfg(test)]
mod signing_golden;
pub mod snapshot;
pub mod trust_state;

pub use content::{ContentEntry, ContentManifest};
pub use error::UpdaterError;
pub use manifest::ReleaseManifest;
pub use ml_threshold::SiteCalibrationManifest;
pub use rotation::KeyRotationManifest;
pub use snapshot::SnapshotManifest;

/// The binary release installed under `state_dir`, or `None` on day 0 and on the OSes
/// that have no self-update layout yet. Key rotations share this counter.
#[must_use]
pub fn installed_release_version(state_dir: &std::path::Path) -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        layout::Layout::new(state_dir).current_release_version()
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = state_dir;
        None
    }
}

/// Rolls back from a release that failed its health check:
/// repoints `current` at `previous` (or `bootstrap` if `previous` is `None` — the
/// very first release after `bootstrap` failed), then bans `failed` so it is
/// refused even if offered again.
///
/// # Errors
///
/// Propagates [`UpdaterError::Io`] from the symlink swap or the ban-list write.
/// The symlink swap runs first: if the ban-list write then fails, `current` has
/// already moved off the failed release — the higher-priority half of rollback —
/// even though the anti-repeat guard did not get recorded that time.
///
/// Removing the failed release's directory is best effort and its failure is not an
/// error here, but it is not silent either: it comes back in
/// [`RollbackReport::cleanup_error`] for the caller to log (#657).
#[cfg(target_os = "linux")]
pub fn rollback(
    layout: &layout::Layout,
    ban_list_path: &std::path::Path,
    previous: Option<u64>,
    failed: u64,
) -> Result<RollbackReport, UpdaterError> {
    match previous {
        Some(release_version) => layout.promote(release_version)?,
        None => layout.reset_to_bootstrap()?,
    }
    let mut banned = banlist::BannedVersions::load(ban_list_path)?;
    banned.ban(failed);
    banned.save(ban_list_path)?;
    // The ban list keeps the release from being re-staged, but its directory
    // would still be picked as a rollback target or kept by pruning; remove it
    // so nothing can select it again (PR #533 review). Best effort: a leftover
    // directory costs disk, and `Layout::rollback_target` skips banned releases
    // regardless.
    Ok(RollbackReport {
        cleanup_error: layout.prune(failed).err(),
    })
}

/// What [`rollback`] did beyond the repoint and the ban, which are errors when they
/// fail.
#[cfg(target_os = "linux")]
#[derive(Debug)]
pub struct RollbackReport {
    /// Why the failed release's directory could not be removed, if it could not
    /// (a banned release's files stay on disk until someone removes them).
    pub cleanup_error: Option<UpdaterError>,
}

#[cfg(all(test, target_os = "linux"))]
mod integration_tests {
    use std::{collections::BTreeMap, fs, path::PathBuf};

    use crate::{
        UpdaterError, hash::hash_file, key::test_key_pair, layout::Layout,
        manifest::ReleaseManifest, rollback,
    };

    /// End-to-end happy path: sign a manifest, stage a release, verify it,
    /// promote it, then roll it back and confirm the failed version is banned
    /// and refused on a second offer — the full the updater design/5/6 chain in
    /// one test, not just its parts in isolation.
    #[test]
    fn sign_stage_verify_promote_then_rollback_and_ban() {
        let base = tempfile::tempdir().unwrap();
        let layout = Layout::new(base.path());
        fs::create_dir_all(layout.bootstrap_dir()).unwrap();
        fs::create_dir_all(layout.versions_dir()).unwrap();
        std::os::unix::fs::symlink(layout.bootstrap_dir(), layout.current_link()).unwrap();

        // Stage release 1 and promote it as the known-good "previous" release.
        let release_1_dir = layout.version_dir(1);
        fs::create_dir_all(&release_1_dir).unwrap();
        fs::write(release_1_dir.join("agent"), b"release 1 binary").unwrap();
        layout.promote(1).unwrap();

        // Stage release 2: signed manifest, per-file hash verification, promote.
        let release_2_dir = layout.version_dir(2);
        fs::create_dir_all(&release_2_dir).unwrap();
        fs::write(release_2_dir.join("agent"), b"release 2 binary").unwrap();
        let hash = hash_file(&release_2_dir.join("agent")).unwrap();
        let mut entries = BTreeMap::new();
        entries.insert(PathBuf::from("agent"), hash);
        let mut manifest = ReleaseManifest::new(2, entries);
        manifest.sign(&test_key_pair());

        manifest.verify_signature().unwrap();
        manifest
            .check_release_version(layout.current_release_version())
            .unwrap();
        layout.verify_staged(&manifest).unwrap();
        layout.persist_manifest(&manifest).unwrap();
        layout.promote(2).unwrap();
        assert_eq!(layout.current_release_version(), Some(2));

        // A later, unrelated process (the agent's periodic self-integrity check,
        // issue #71) reads the manifest back from disk and re-verifies its
        // signature before trusting it as a root of trust — the exact sequence
        // `agent::integrity` runs on a cadence.
        let reloaded = layout.read_manifest(2).unwrap();
        assert_eq!(reloaded, manifest);
        reloaded.verify_signature().unwrap();

        // Release 2's health check fails: roll back to release 1, ban release 2.
        let ban_list_path = base.path().join("banned_versions.json");
        rollback(&layout, &ban_list_path, Some(1), 2).unwrap();
        assert_eq!(layout.current_release_version(), Some(1));

        let banned = crate::banlist::BannedVersions::load(&ban_list_path).unwrap();
        assert!(banned.is_banned(2));
        assert!(
            !layout.version_dir(2).exists(),
            "the failed release's directory is removed so nothing can pick it again"
        );

        // A second offer of the exact same failed release is refused — the same
        // manifest that verified and staged cleanly the first time is now
        // rejected once the ban list is consulted, independent of its signature
        // or release_version ordering staying perfectly valid.
        assert!(matches!(
            banned.check(manifest.release_version),
            Err(UpdaterError::ReleaseBanned(2))
        ));
    }

    #[test]
    fn a_manifest_whose_release_version_regresses_is_rejected_before_staging() {
        let base = tempfile::tempdir().unwrap();
        let layout = Layout::new(base.path());
        fs::create_dir_all(layout.bootstrap_dir()).unwrap();
        fs::create_dir_all(layout.versions_dir()).unwrap();
        std::os::unix::fs::symlink(layout.bootstrap_dir(), layout.current_link()).unwrap();
        fs::create_dir_all(layout.version_dir(5)).unwrap();
        layout.promote(5).unwrap();

        let mut manifest = ReleaseManifest::new(3, BTreeMap::new());
        manifest.sign(&test_key_pair());

        assert!(matches!(
            manifest.check_release_version(layout.current_release_version()),
            Err(UpdaterError::ReleaseNotNewer {
                offered: 3,
                current: 5
            })
        ));
    }

    #[test]
    fn a_failed_cleanup_is_reported_and_does_not_abort_the_rollback() {
        let base = tempfile::tempdir().unwrap();
        let layout = Layout::new(base.path());
        fs::create_dir_all(layout.bootstrap_dir()).unwrap();
        fs::create_dir_all(layout.version_dir(1)).unwrap();
        fs::write(layout.version_dir(2), b"not a directory").unwrap();
        std::os::unix::fs::symlink(layout.bootstrap_dir(), layout.current_link()).unwrap();
        layout.promote(1).unwrap();
        let ban_list_path = base.path().join("banned_versions.json");

        let report = rollback(&layout, &ban_list_path, Some(1), 2).unwrap();

        assert!(report.cleanup_error.is_some(), "the leftover is reported");
        assert_eq!(layout.current_release_version(), Some(1));
        assert!(
            crate::banlist::BannedVersions::load(&ban_list_path)
                .unwrap()
                .is_banned(2)
        );
    }
}
