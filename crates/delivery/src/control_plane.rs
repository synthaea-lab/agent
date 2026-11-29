//! The control plane a command talks to, resolved once from its command line and `agent.toml`.
//!
//! Every command follows the same rule (#658): a server named with `--server` is presented the
//! client certificate the command line gives and never the configured one, because a
//! certificate is a credential; the CA is a trust anchor that can only make verification
//! stricter, so it applies to either server.

use std::path::PathBuf;

use transport::{TransportClient, TransportConfig};

/// What a command line says about the control plane, before `agent.toml` fills the gaps.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ControlPlaneOverrides {
    /// `--server`: the control plane's base URL. `None` means this install's own,
    /// `server.control_plane_url`.
    pub server: Option<String>,
    /// `--cert`: the client certificate to present (PEM).
    pub cert: Option<PathBuf>,
    /// `--key`: the private key of the client certificate (PEM).
    pub key: Option<PathBuf>,
    /// `--ca-cert`: PEM bundle of the only CA(s) trusted for the server's certificate.
    pub ca_cert: Option<PathBuf>,
}

/// Where the control plane is and how the agent authenticates to it and verifies it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlPlaneEndpoint {
    /// The control plane's base URL.
    pub url: String,
    /// PEM bundle of the only CA(s) trusted for the server's certificate; `None` trusts the
    /// built-in public roots.
    pub ca_cert: Option<PathBuf>,
    /// `(certificate, key)`, both PEM, presented for mTLS; `None` connects without a client
    /// certificate.
    pub client_cert: Option<(PathBuf, PathBuf)>,
}

impl ControlPlaneEndpoint {
    /// Reconciles `overrides` with `configured`. Without `--server` it is this install's own
    /// control plane with the configured mTLS pair, `--cert` and `--key` each replacing their
    /// half of it. With `--server` it is exactly that server, with a client certificate only
    /// when both `--cert` and `--key` are given. The CA is `--ca-cert`, else `server.ca_cert`,
    /// else none, for either server.
    #[must_use]
    pub fn resolve(overrides: ControlPlaneOverrides, configured: &config::ServerConfig) -> Self {
        let ControlPlaneOverrides {
            server,
            cert,
            key,
            ca_cert,
        } = overrides;
        let ca_cert = ca_cert.or_else(|| configured.ca_cert.clone());
        match server {
            Some(url) => Self {
                url,
                ca_cert,
                client_cert: cert.zip(key),
            },
            None => Self {
                url: configured.control_plane_url.clone(),
                ca_cert,
                client_cert: Some((
                    cert.unwrap_or_else(|| configured.mtls_cert.clone()),
                    key.unwrap_or_else(|| configured.mtls_key.clone()),
                )),
            },
        }
    }

    /// The transport config every client of this endpoint starts from.
    pub(crate) fn transport_config(&self) -> TransportConfig {
        let mut config = crate::upload::transport_config_for(&self.url);
        if let Some(ca_cert) = &self.ca_cert {
            config = config.with_ca_cert(ca_cert.clone());
        }
        if let Some((cert, key)) = &self.client_cert {
            config = config.with_client_cert(cert.clone(), key.clone());
        }
        config
    }

    /// A client for this endpoint.
    ///
    /// # Errors
    ///
    /// The client certificate or the CA bundle cannot be loaded.
    pub(crate) fn client(&self) -> anyhow::Result<TransportClient> {
        Ok(TransportClient::new(self.transport_config())?)
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    fn configured() -> config::ServerConfig {
        config::ServerConfig {
            control_plane_url: "https://cp.example".to_string(),
            mtls_cert: PathBuf::from("/etc/synthaea/certs/client.crt"),
            mtls_key: PathBuf::from("/etc/synthaea/certs/client.key"),
            mtls_passphrase: config::SecretRef::EnvVar("SYNTHAEA_MTLS_PASSPHRASE".to_string()),
            ca_cert: None,
            offline_fallback: true,
        }
    }

    fn path(path: &str) -> Option<PathBuf> {
        Some(PathBuf::from(path))
    }

    fn pair(cert: &str, key: &str) -> Option<(PathBuf, PathBuf)> {
        Some((PathBuf::from(cert), PathBuf::from(key)))
    }

    fn named(url: &str) -> ControlPlaneOverrides {
        ControlPlaneOverrides {
            server: Some(url.to_string()),
            ..ControlPlaneOverrides::default()
        }
    }

    const CONFIGURED_PAIR: (&str, &str) = (
        "/etc/synthaea/certs/client.crt",
        "/etc/synthaea/certs/client.key",
    );

    #[test]
    fn without_a_server_it_is_the_configured_control_plane_with_its_mtls_pair() {
        let endpoint =
            ControlPlaneEndpoint::resolve(ControlPlaneOverrides::default(), &configured());
        assert_eq!(endpoint.url, "https://cp.example");
        assert_eq!(
            endpoint.client_cert,
            pair(CONFIGURED_PAIR.0, CONFIGURED_PAIR.1)
        );
        assert_eq!(endpoint.ca_cert, None);
    }

    #[test]
    fn a_server_named_by_hand_never_receives_the_configured_client_certificate() {
        let endpoint = ControlPlaneEndpoint::resolve(named("http://127.0.0.1:3000"), &configured());
        assert_eq!(endpoint.url, "http://127.0.0.1:3000");
        assert_eq!(endpoint.client_cert, None);
    }

    #[test]
    fn a_server_named_by_hand_gets_a_client_certificate_only_with_both_halves() {
        let both = ControlPlaneOverrides {
            cert: path("/pki/c.crt"),
            key: path("/pki/c.key"),
            ..named("https://lab")
        };
        let cert_only = ControlPlaneOverrides {
            cert: path("/pki/c.crt"),
            ..named("https://lab")
        };
        assert_eq!(
            ControlPlaneEndpoint::resolve(both, &configured()).client_cert,
            pair("/pki/c.crt", "/pki/c.key")
        );
        assert_eq!(
            ControlPlaneEndpoint::resolve(cert_only, &configured()).client_cert,
            None
        );
    }

    #[test]
    fn an_explicit_cert_overrides_the_configured_one_but_keeps_the_configured_key() {
        let overrides = ControlPlaneOverrides {
            cert: path("/tmp/other.crt"),
            ..ControlPlaneOverrides::default()
        };
        let endpoint = ControlPlaneEndpoint::resolve(overrides, &configured());
        assert_eq!(
            endpoint.client_cert,
            pair("/tmp/other.crt", CONFIGURED_PAIR.1)
        );
    }

    #[test]
    fn the_ca_is_the_flag_else_the_configured_one_for_either_server() {
        let mut server = configured();
        server.ca_cert = path("/etc/synthaea/certs/ca.pem");
        for named_server in [None, Some("https://lab".to_string())] {
            let configured_ca = ControlPlaneOverrides {
                server: named_server.clone(),
                ..ControlPlaneOverrides::default()
            };
            let flagged_ca = ControlPlaneOverrides {
                server: named_server,
                ca_cert: path("/pki/ca.pem"),
                ..ControlPlaneOverrides::default()
            };
            assert_eq!(
                ControlPlaneEndpoint::resolve(configured_ca, &server).ca_cert,
                path("/etc/synthaea/certs/ca.pem")
            );
            assert_eq!(
                ControlPlaneEndpoint::resolve(flagged_ca, &server).ca_cert,
                path("/pki/ca.pem")
            );
        }
    }

    #[test]
    fn the_ca_and_the_client_certificate_reach_the_transport_config() {
        let full = ControlPlaneEndpoint {
            url: "https://cp.example".to_string(),
            ca_cert: path("/etc/synthaea/certs/ca.pem"),
            client_cert: pair(CONFIGURED_PAIR.0, CONFIGURED_PAIR.1),
        }
        .transport_config();
        assert_eq!(
            full.ca_cert_path.as_deref(),
            Some(Path::new("/etc/synthaea/certs/ca.pem"))
        );
        assert_eq!(
            full.client_cert_path.as_deref(),
            Some(Path::new(CONFIGURED_PAIR.0))
        );
        assert_eq!(
            full.client_key_path.as_deref(),
            Some(Path::new(CONFIGURED_PAIR.1))
        );

        let bare = ControlPlaneEndpoint {
            url: "https://cp.example".to_string(),
            ca_cert: None,
            client_cert: None,
        }
        .transport_config();
        assert_eq!(bare.ca_cert_path, None);
        assert!(!bare.has_client_cert());
    }
}
