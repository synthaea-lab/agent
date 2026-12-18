//! What the detection pipeline must know about the OS it was built for, in one place.
//!
//! These are facts about the platform's sensor and account model, not behaviour: the code
//! that uses them is the same on every OS.

/// The ML correlation `(model_family, model_version)` candidates of this platform,
/// in preference order (newest primary first, older versions and legacy fallback after).
#[cfg(target_os = "linux")]
pub(crate) const MODEL_CANDIDATES: &[(&str, &str)] = &[
    ("correlation-gbm-linux", "0.3.0"),
    ("correlation-gbm-linux", "0.2.0"),
    ("correlation-gbm-linux", "0.1.0"),
    ("correlation-iforest-linux", "0.1.0"),
];
/// The ML correlation `(model_family, model_version)` candidates of this platform,
/// in preference order.
#[cfg(target_os = "windows")]
pub(crate) const MODEL_CANDIDATES: &[(&str, &str)] = &[("correlation-iforest-windows", "0.1.0")];
/// The ML correlation `(model_family, model_version)` candidates of this platform,
/// in preference order.
#[cfg(target_os = "macos")]
pub(crate) const MODEL_CANDIDATES: &[(&str, &str)] = &[("correlation-iforest-macos", "0.1.0")];

/// The primary ML correlation model family of this platform.
pub(crate) const MODEL_FAMILY: &str = MODEL_CANDIDATES[0].0;
/// The primary ML correlation model version of this platform.
pub(crate) const MODEL_VERSION: &str = MODEL_CANDIDATES[0].1;

/// Whether a signature verdict on an exec event means the certificate chain was verified.
/// Only the Windows sensor verifies it; `codesign` and the Endpoint Security flags call
/// ad-hoc signatures valid too.
pub(crate) const SIGNATURE_CHAIN_VERIFIED: bool = cfg!(windows);

/// Whether the platform's sensor records the image's identity at exec time. Only the
/// Windows ETW sensor does (#688).
pub(crate) const EXEC_IDENTITY_CAPTURED: bool = cfg!(windows);

/// Whether events carry a uid a file read can be checked against.
pub(crate) const USERS_HAVE_UID: bool = cfg!(unix);

/// The uid the agent runs as, where the platform has one.
pub(crate) fn own_uid() -> Option<u32> {
    #[cfg(unix)]
    {
        // SAFETY: `geteuid` takes no arguments, touches no memory and cannot fail.
        Some(unsafe { libc::geteuid() })
    }
    #[cfg(not(unix))]
    {
        None
    }
}
