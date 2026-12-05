//! TLS (WSS) support on the `ring` provider — never aws-lc-rs, never
//! native-tls/openssl.
//!
//! Provides:
//! * CA verification against the embedded webpki roots plus optional custom
//!   PEM bundles;
//! * `-tls-skip-verify` for self-signed lab endpoints;
//! * SHA-256 certificate fingerprint pinning;
//! * SNI override;
//! * mTLS on both ends (client cert presentment, server-side verification).

use std::sync::{Arc, OnceLock};

use anyhow::{bail, Context};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, ServerConfig, SignatureScheme};

use crate::transport::config::{TlsClientConfig, TlsServerConfig};
use crate::transport::fingerprint::{parse_fingerprint, sha256, to_hex};

/// Install the `ring` crypto provider as the process default exactly once.
/// Every config built here also passes the provider explicitly, so the
/// process never accidentally links or selects aws-lc-rs.
pub(crate) fn ensure_ring_provider() {
    static ONCE: OnceLock<()> = OnceLock::new();
    ONCE.get_or_init(|| {
        let provider = ring_provider();
        let _ = provider.install_default();
    });
}

/// The `ring` provider, selected explicitly. The crate enables *only* the
/// `ring` feature of rustls (aws-lc-rs is never compiled in), and we pass
/// the provider into every config so no implicit selection can occur.
fn ring_provider() -> CryptoProvider {
    #[allow(deprecated)] // "no support for post-quantum algorithms": by design
    {
        rustls::crypto::ring::default_provider()
    }
}

/// Build a client `ClientConfig` from the dial-side policy. The verification
/// name (SNI) is resolved separately by [`server_name`].
pub(crate) fn client_config(cfg: &TlsClientConfig) -> anyhow::Result<ClientConfig> {
    let provider = ring_provider();
    let sig_algs = provider.signature_verification_algorithms;

    let builder = ClientConfig::builder_with_provider(provider.into())
        .with_safe_default_protocol_versions()
        .context("tls protocol versions")?;

    let builder = if let Some(pin) = &cfg.fingerprint {
        let pin = parse_fingerprint(pin).context("invalid certificate fingerprint")?;
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(FingerprintVerifier {
                expected: pin,
                sig_algs,
            }))
    } else if cfg.skip_verify {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(SkipVerify { sig_algs }))
    } else {
        let mut roots = RootCertStore::empty();
        if !cfg.only_custom_ca {
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        }
        for ca in &cfg.ca_files {
            let pem =
                std::fs::read(ca).with_context(|| format!("read CA bundle {}", ca.display()))?;
            add_pem_certs(&mut roots, &pem)
                .with_context(|| format!("parse CA bundle {}", ca.display()))?;
        }
        if roots.is_empty() {
            bail!("no trust anchors configured for TLS verification");
        }
        builder.with_root_certificates(roots)
    };

    let mut config = match (&cfg.client_cert, &cfg.client_key) {
        (Some(cert), Some(key)) => {
            let (certs, key) = load_cert_and_key(cert, key)?;
            builder
                .with_client_auth_cert(certs, key)
                .context("client auth cert")?
        }
        (None, None) => builder.with_no_client_auth(),
        _ => bail!("client_cert and client_key must be configured together"),
    };

    let mut alpn = cfg.alpn.clone();
    if alpn.is_empty() {
        alpn.push("http/1.1".into());
    }
    config.alpn_protocols = alpn.into_iter().map(|p| p.into_bytes()).collect();
    Ok(config)
}

/// Build a server `ServerConfig` from the listener-side policy.
pub(crate) fn server_config(cfg: &TlsServerConfig) -> anyhow::Result<ServerConfig> {
    let provider = ring_provider();
    let builder = ServerConfig::builder_with_provider(provider.into())
        .with_safe_default_protocol_versions()
        .context("tls protocol versions")?;

    let builder = match &cfg.client_ca_file {
        Some(ca) => {
            let pem = std::fs::read(ca)
                .with_context(|| format!("read client CA bundle {}", ca.display()))?;
            let mut roots = RootCertStore::empty();
            add_pem_certs(&mut roots, &pem)
                .with_context(|| format!("parse client CA bundle {}", ca.display()))?;
            if roots.is_empty() {
                bail!("client CA bundle contains no certificates");
            }
            let verifier = rustls::server::WebPkiClientVerifier::builder(roots.into());
            let verifier = if cfg.client_cert_optional {
                verifier.allow_unauthenticated()
            } else {
                verifier
            };
            builder.with_client_cert_verifier(verifier.build().context("client cert verifier")?)
        }
        None => builder.with_no_client_auth(),
    };

    let (certs, key) = load_cert_and_key(&cfg.cert_file, &cfg.key_file)?;
    builder
        .with_single_cert(certs, key)
        .context("tls server certificate/key")
}

/// SHA-256 fingerprint of the first PEM certificate in `pem` (hex, lowercase).
#[allow(dead_code)] // test + future core-layer use
pub(crate) fn pem_fingerprint(pem: &[u8]) -> anyhow::Result<String> {
    let certs = parse_pem_certs(pem).context("parse certificate PEM")?;
    let first = certs.first().context("PEM contains no certificate")?;
    Ok(to_hex(&sha256(first.as_ref())))
}

// ---------------------------------------------------------------------------
// helpers

fn load_cert_and_key(
    cert: &std::path::Path,
    key: &std::path::Path,
) -> anyhow::Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    let cert_pem =
        std::fs::read(cert).with_context(|| format!("read certificate {}", cert.display()))?;
    let certs = parse_pem_certs(&cert_pem)
        .with_context(|| format!("parse certificate {}", cert.display()))?;
    if certs.is_empty() {
        bail!("certificate file {} is empty", cert.display());
    }
    let key_pem = std::fs::read(key).with_context(|| format!("read key {}", key.display()))?;
    let key = rustls_pemfile::private_key(&mut key_pem.as_slice())
        .context("parse private key")?
        .with_context(|| format!("no private key found in {}", key.display()))?;
    Ok((certs, key))
}

fn parse_pem_certs(pem: &[u8]) -> anyhow::Result<Vec<CertificateDer<'static>>> {
    rustls_pemfile::certs(&mut std::io::Cursor::new(pem))
        .collect::<Result<Vec<_>, _>>()
        .context("parse PEM certificates")
}

fn add_pem_certs(store: &mut RootCertStore, pem: &[u8]) -> anyhow::Result<()> {
    for cert in parse_pem_certs(pem)? {
        store.add(cert)?;
    }
    Ok(())
}

/// Resolve the TLS SNI / verification name: explicit override wins, else the
/// dial host with IPv6 brackets stripped.
pub(crate) fn server_name(
    cfg: &TlsClientConfig,
    host: &str,
) -> anyhow::Result<ServerName<'static>> {
    let name = cfg.server_name.as_deref().unwrap_or(host);
    let name = name.trim_matches(|c| c == '[' || c == ']');
    ServerName::try_from(name.to_string()).context("tls server name")
}

// ---------------------------------------------------------------------------
// custom server verifiers

/// Accepts any server certificate; handshake signatures are still checked
/// cryptographically, so the peer must hold the private key it presents.
#[derive(Debug)]
struct SkipVerify {
    sig_algs: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for SkipVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.sig_algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.sig_algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.sig_algs.supported_schemes()
    }
}

/// Pins the SHA-256 fingerprint of the server's leaf certificate; replaces
/// chain and name validation entirely (TOFU-style trust-on-first-pin).
#[derive(Debug)]
struct FingerprintVerifier {
    expected: [u8; 32],
    sig_algs: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for FingerprintVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let got = sha256(end_entity.as_ref());
        if got == self.expected {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(format!(
                "certificate fingerprint mismatch: pinned {}, got {}",
                to_hex(&self.expected),
                to_hex(&got)
            )))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.sig_algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.sig_algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.sig_algs.supported_schemes()
    }
}
