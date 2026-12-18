//! Host-side agent enrolment: generate the keypair the agent keeps, the certificate-signing
//! request it presents, and the response the server returns.
//!
//! The agent never names its own identity. It generates an ECDSA P-256 keypair, signs a CSR with
//! it (proving key possession), and sends the CSR with a one-time enrollment token to
//! `POST /api/v1/enroll`. The server ignores the CSR's subject, assigns the enrollment id, and
//! returns the signed certificate. The matching private key never leaves the host.

use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair, PKCS_ECDSA_P256_SHA256};
use serde::{Deserialize, Serialize};

use crate::error::{Result, TransportError};

/// A freshly generated enrolment keypair: the private key the host keeps and the CSR it presents.
pub struct EnrollmentKeyMaterial {
    /// The PKCS#8 private key, PEM-encoded. The host writes it to its `mtls_key` path and keeps it;
    /// it is never sent to the server.
    pub private_key_pem: String,
    /// The PKCS#10 certificate-signing request, PEM-encoded, sent to the server to be signed.
    pub csr_pem: String,
}

/// Generates an ECDSA P-256 keypair and a PKCS#10 CSR that the key signs. The subject is a
/// placeholder (`CN=unenrolled`): the server ignores it and assigns the certificate's CN itself,
/// so what the request carries that matters is the public key and the self-signature proving the
/// host holds the private key.
///
/// # Errors
///
/// Returns [`TransportError::KeyGeneration`] if the key or the request cannot be generated.
pub fn generate_enrollment_key_material() -> Result<EnrollmentKeyMaterial> {
    let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(|e| {
        TransportError::KeyGeneration(format!("cannot generate the enrolment key: {e}"))
    })?;

    let mut params = CertificateParams::new(Vec::new()).map_err(|e| {
        TransportError::KeyGeneration(format!("cannot build the certificate-signing request: {e}"))
    })?;
    let mut subject = DistinguishedName::new();
    subject.push(DnType::CommonName, "unenrolled");
    params.distinguished_name = subject;

    let csr = params.serialize_request(&key_pair).map_err(|e| {
        TransportError::KeyGeneration(format!("cannot sign the certificate-signing request: {e}"))
    })?;
    let csr_pem = csr.pem().map_err(|e| {
        TransportError::KeyGeneration(format!(
            "cannot encode the certificate-signing request: {e}"
        ))
    })?;

    Ok(EnrollmentKeyMaterial {
        private_key_pem: key_pair.serialize_pem(),
        csr_pem,
    })
}

/// The body of a `POST /api/v1/enroll` request.
#[derive(Serialize)]
pub(crate) struct EnrollmentRequestBody<'a> {
    pub token: &'a str,
    pub csr: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostname: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<&'a str>,
}

/// What the server returns from a successful enrolment: the agent's identity and its certificate.
#[derive(Debug, Deserialize)]
pub struct EnrollmentResponse {
    /// The agent row's id.
    #[serde(rename = "agentId")]
    pub agent_id: String,
    /// The enrollment id the server assigned; the certificate's subject CN.
    #[serde(rename = "enrollmentId")]
    pub enrollment_id: String,
    /// The tenant the enrollment token carried. Absent from servers that predate the field, so it
    /// defaults to `None`; the host pins ML threshold manifests to it when present.
    #[serde(rename = "tenantId", default)]
    pub tenant_id: Option<String>,
    /// The ring the agent joined.
    pub ring: String,
    /// The signed client certificate, PEM-encoded, for the host to write beside its key.
    #[serde(rename = "certificatePem")]
    pub certificate_pem: String,
    /// The CA certificate the issued certificate chains to, PEM-encoded, when the server returns it.
    #[serde(rename = "caCertificatePem")]
    pub ca_certificate_pem: Option<String>,
    /// When the certificate expires, as an ISO-8601 string.
    #[serde(rename = "notAfter")]
    pub not_after: String,
}

/// What the server returns from a successful renewal: the new certificate and its expiry.
#[derive(Debug, Deserialize)]
pub struct RenewalResponse {
    /// The renewed client certificate, PEM-encoded.
    #[serde(rename = "certificatePem")]
    pub certificate_pem: String,
    /// When the renewed certificate expires, as an ISO-8601 string.
    #[serde(rename = "notAfter")]
    pub not_after: String,
}

/// The body of a `POST /api/v1/enroll/renew` request.
#[derive(Serialize)]
pub(crate) struct RenewalRequestBody<'a> {
    pub csr: &'a str,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_a_pkcs8_key_and_a_pkcs10_request() {
        let material = generate_enrollment_key_material().expect("generation succeeds");
        assert!(material.private_key_pem.contains("BEGIN PRIVATE KEY"));
        assert!(material.csr_pem.contains("BEGIN CERTIFICATE REQUEST"));
    }

    #[test]
    fn each_generation_is_a_fresh_keypair() {
        let first = generate_enrollment_key_material().expect("generation succeeds");
        let second = generate_enrollment_key_material().expect("generation succeeds");
        assert_ne!(first.private_key_pem, second.private_key_pem);
        assert_ne!(first.csr_pem, second.csr_pem);
    }

    fn response_json(tenant_field: &str) -> String {
        format!(
            r#"{{"status":"enrolled","agentId":"a1","enrollmentId":"agent-0","ring":"prod",{tenant_field}"certificatePem":"CERT","caCertificatePem":"CA","notAfter":"2027-01-01T00:00:00.000Z"}}"#
        )
    }

    #[test]
    fn the_response_carries_the_tenant_when_the_server_returns_it() {
        let response: EnrollmentResponse =
            serde_json::from_str(&response_json(r#""tenantId":"tenant-alpha","#)).unwrap();
        assert_eq!(response.tenant_id.as_deref(), Some("tenant-alpha"));
    }

    #[test]
    fn a_server_that_predates_the_tenant_field_still_enrols() {
        let response: EnrollmentResponse = serde_json::from_str(&response_json("")).unwrap();
        assert_eq!(response.tenant_id, None);
        assert_eq!(response.agent_id, "a1");
    }
}
