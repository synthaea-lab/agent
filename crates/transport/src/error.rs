//! Transport error types.

use thiserror::Error;

/// Transport operation result.
pub type Result<T> = std::result::Result<T, TransportError>;

/// Errors that can occur during transport operations.
#[derive(Debug, Error)]
pub enum TransportError {
    /// Server returned an error status code.
    #[error("server error: {status} - {message}")]
    ServerError {
        /// HTTP status code of the response.
        status: u16,
        /// The server's `error`, `message` or `reason` string, else the response body, else
        /// `http status: N` when the body is empty. The body is read up to 2 KiB, and control and
        /// bidi characters are stripped, so a log reader can trust it is one printable line.
        message: String,
    },

    /// Network error (connection refused, timeout, etc.).
    #[error("network error: {0}")]
    Network(String),

    /// The server responded (status was read successfully) but the body
    /// could not be parsed as the expected JSON shape — e.g. a misconfigured
    /// reverse proxy answering 200 with an HTML error page. Deliberately
    /// distinct from [`Self::Network`] (issue #414 follow-up): the server
    /// was reached and answered, so this is server-side/deterministic, not a
    /// connectivity blip, and must not get the longer network retry budget.
    #[error("invalid response body: {0}")]
    InvalidResponse(String),

    /// TLS/certificate error.
    #[error("TLS error: {0}")]
    Tls(String),

    /// Serialization error.
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    /// I/O error (reading certs, etc.).
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Configuration error.
    #[error("configuration error: {0}")]
    Config(String),

    /// Generating the enrolment keypair or its certificate-signing request failed: a local crypto
    /// error, not a network one, so it is never retryable.
    #[error("enrollment key generation error: {0}")]
    KeyGeneration(String),

    /// Events of a drained segment could not be shortened to the body limit (#1131). Nothing is
    /// lost silently: the segment is not acknowledged, so the next drain delivers it again, and
    /// only the attempt budget skips it, with a warning that counts what was dropped.
    #[error("{count} event(s) cannot be sent under the body limit")]
    Unsendable {
        /// How many events of the segment could not be shortened.
        count: usize,
    },

    /// Server is unreachable (for graceful degradation).
    #[error("server unreachable")]
    Unreachable,
}

impl TransportError {
    /// Returns true if this error should trigger a retry.
    #[must_use]
    pub fn is_retryable(&self) -> bool {
        match self {
            TransportError::Network(_) | TransportError::Unreachable => true,
            TransportError::InvalidResponse(_) | TransportError::Unsendable { .. } => true,
            TransportError::ServerError { status, .. } => *status >= 500,
            _ => false,
        }
    }

    /// The server's reason when it answered `423 Locked`: the resource is
    /// deliberately withheld (a halted content ring), which is an
    /// intended, temporary state rather than a failure.
    #[must_use]
    pub fn locked_reason(&self) -> Option<&str> {
        match self {
            TransportError::ServerError {
                status: 423,
                message,
            } => Some(message),
            _ => None,
        }
    }

    /// Returns true for a pure connectivity failure (DNS, connection refused,
    /// timeout) as opposed to a response the server actually sent (even a
    /// rejection). Used to give connectivity blips their own, longer
    /// same-segment retry budget than server-side rejections (issue #394).
    #[must_use]
    pub fn is_network_error(&self) -> bool {
        matches!(
            self,
            TransportError::Network(_) | TransportError::Unreachable
        )
    }
}
