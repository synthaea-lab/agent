//! The tenant this host enrolled into, kept in the agent's state directory.
//!
//! `cli enroll` writes the `tenantId` the control plane returns to `<state_dir>/tenant_id`; the
//! agent reads it at startup and pins tenant-scoped signed artifacts (the per-site ML threshold
//! manifest) to it, so a manifest minted for another tenant cannot be replayed here. It lives in
//! the state directory, not in `agent.toml`: enrolment cannot rewrite an operator-owned config
//! file, and the state directory is where the agent already keeps what it learns at runtime.
//! A host with no such file (enrolled before the server returned the tenant) is unpinned and
//! behaves as it did before.

use std::{
    io,
    path::{Path, PathBuf},
};

/// File name of the persisted tenant id, directly under `storage.state_dir`.
pub const TENANT_ID_FILE: &str = "tenant_id";

/// Upper bound on a persisted tenant id, in bytes. Ids are short (UUID-sized); a longer file is
/// not one.
const MAX_TENANT_ID_BYTES: usize = 256;

/// Where the tenant id of the host enrolled with `state_dir` is kept.
#[must_use]
pub fn tenant_id_path(state_dir: &Path) -> PathBuf {
    state_dir.join(TENANT_ID_FILE)
}

fn is_valid(id: &str) -> bool {
    !id.is_empty() && id.len() <= MAX_TENANT_ID_BYTES && !id.chars().any(char::is_control)
}

/// Records `tenant_id` as this host's tenant, creating `state_dir` if needed. `None` removes any
/// recorded tenant: a host re-enrolled against a server that returns none must not keep pinning
/// to the tenant of its previous enrolment.
///
/// # Errors
///
/// Returns the I/O error if the file cannot be written or removed, or
/// [`io::ErrorKind::InvalidInput`] if `tenant_id` is empty, too long, or has control characters.
pub fn write_tenant_id(state_dir: &Path, tenant_id: Option<&str>) -> io::Result<()> {
    let path = tenant_id_path(state_dir);
    let Some(id) = tenant_id else {
        return match std::fs::remove_file(&path) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        };
    };
    if !is_valid(id) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "tenant id is empty, too long, or contains control characters",
        ));
    }
    std::fs::create_dir_all(state_dir)?;
    // Written beside the target and renamed over it, so a reader never sees a half-written id.
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, format!("{id}\n"))?;
    std::fs::rename(&tmp, &path)
}

/// The tenant this host enrolled into, or `None` when none is recorded.
///
/// # Errors
///
/// Returns the I/O error if the file exists but cannot be read, or
/// [`io::ErrorKind::InvalidData`] if it holds an invalid id. The caller decides what an
/// unreadable record means; this does not guess.
pub fn read_tenant_id(state_dir: &Path) -> io::Result<Option<String>> {
    let text = match std::fs::read_to_string(tenant_id_path(state_dir)) {
        Ok(text) => text,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let id = text.trim();
    if !is_valid(id) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "recorded tenant id is empty, too long, or contains control characters",
        ));
    }
    Ok(Some(id.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_written_tenant_is_read_back() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
        write_tenant_id(&state, Some("tenant-alpha")).unwrap();
        assert_eq!(
            read_tenant_id(&state).unwrap().as_deref(),
            Some("tenant-alpha")
        );
    }

    #[test]
    fn no_record_reads_as_none() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(read_tenant_id(dir.path()).unwrap(), None);
        assert_eq!(read_tenant_id(&dir.path().join("missing")).unwrap(), None);
    }

    #[test]
    fn writing_none_forgets_the_previous_tenant_and_is_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        write_tenant_id(dir.path(), Some("tenant-alpha")).unwrap();
        write_tenant_id(dir.path(), None).unwrap();
        assert_eq!(read_tenant_id(dir.path()).unwrap(), None);
        write_tenant_id(dir.path(), None).unwrap();
    }

    #[test]
    fn re_enrolment_replaces_the_tenant() {
        let dir = tempfile::tempdir().unwrap();
        write_tenant_id(dir.path(), Some("tenant-alpha")).unwrap();
        write_tenant_id(dir.path(), Some("tenant-beta")).unwrap();
        assert_eq!(
            read_tenant_id(dir.path()).unwrap().as_deref(),
            Some("tenant-beta")
        );
    }

    #[test]
    fn an_invalid_id_is_refused_on_write_and_reported_on_read() {
        let dir = tempfile::tempdir().unwrap();
        for bad in ["", "a\nb", &"x".repeat(MAX_TENANT_ID_BYTES + 1)] {
            let err = write_tenant_id(dir.path(), Some(bad)).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{bad:?}");
        }
        std::fs::write(tenant_id_path(dir.path()), "  \n").unwrap();
        let err = read_tenant_id(dir.path()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }
}
