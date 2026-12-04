//! Certificate validation shared by IMAP and SMTP.

use crate::error::{CoreError, Result};
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime, pem::PemObject};
use rustls::{CertificateError, DigitallySignedStruct, Error as TlsError, SignatureScheme};
use std::sync::Arc;
use tokio_rustls::TlsConnector;

pub type SecureStream = tokio_rustls::client::TlsStream<tokio::net::TcpStream>;

pub(crate) struct Connector(TlsConnector);

impl Connector {
    pub(crate) async fn connect(
        self,
        host: &str,
        tcp: tokio::net::TcpStream,
    ) -> Result<SecureStream> {
        let name =
            ServerName::try_from(host.to_owned()).map_err(|e| CoreError::Tls(e.to_string()))?;
        self.0
            .connect(name, tcp)
            .await
            .map_err(|e| CoreError::Tls(e.to_string()))
    }
}

/// Development escape hatch: COMAIL_TLS_INSECURE=1 disables certificate
/// verification (e.g. a local self-signed Dovecot). Debug builds only, so a
/// stray environment variable can never expose a release build's passwords
/// and tokens; self-hosted servers use an account's trusted certificate.
pub fn tls_insecure() -> bool {
    cfg!(debug_assertions)
        && std::env::var("COMAIL_TLS_INSECURE")
            .map(|v| v == "1")
            .unwrap_or(false)
}

#[derive(Debug)]
struct NoVerify(Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, TlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// Verifier for accounts with an explicit `trusted_certificate` PEM bundle.
///
/// 1. Standard WebPKI chain validation runs first against ONLY the imported
///    certificates (no system or public WebPKI roots). This handles custom CAs
///    signing normal leaf certificates.
/// 2. If WebPKI rejects (for example Proton Mail Bridge's self-signed `CA:TRUE`
///    server certificate with a 20-year validity period, which both WebPKI and
///    macOS's 825-day platform policy reject), exact byte-for-byte pinned
///    certificates are still checked for validity dates, server-auth EKU, SAN
///    hostname/IP match, and TLS handshake signature possession.
#[derive(Debug)]
struct TrustedCertVerifier {
    webpki: Arc<WebPkiServerVerifier>,
    pinned: Vec<CertificateDer<'static>>,
}

impl TrustedCertVerifier {
    fn new(
        certs: Vec<CertificateDer<'static>>,
        provider: Arc<rustls::crypto::CryptoProvider>,
    ) -> Result<Self> {
        let mut roots = rustls::RootCertStore::empty();
        for cert in &certs {
            roots
                .add(cert.clone())
                .map_err(|_| CoreError::Tls("invalid trust certificate".into()))?;
        }
        let webpki = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider)
            .build()
            .map_err(|e| CoreError::Tls(e.to_string()))?;
        Ok(Self {
            webpki,
            pinned: certs,
        })
    }
}

fn verify_pinned_end_entity(
    end_entity: &CertificateDer<'_>,
    server_name: &ServerName<'_>,
    now: UnixTime,
) -> std::result::Result<ServerCertVerified, TlsError> {
    let (rem, parsed) = x509_parser::parse_x509_certificate(end_entity.as_ref())
        .map_err(|_| TlsError::InvalidCertificate(CertificateError::BadEncoding))?;
    if !rem.is_empty() {
        return Err(TlsError::InvalidCertificate(CertificateError::BadEncoding));
    }

    let now_secs = i64::try_from(now.as_secs())
        .map_err(|_| TlsError::InvalidCertificate(CertificateError::BadEncoding))?;
    let at = x509_parser::time::ASN1Time::from_timestamp(now_secs)
        .map_err(|_| TlsError::InvalidCertificate(CertificateError::BadEncoding))?;
    if at < parsed.validity().not_before {
        return Err(TlsError::InvalidCertificate(CertificateError::NotValidYet));
    }
    if at > parsed.validity().not_after {
        return Err(TlsError::InvalidCertificate(CertificateError::Expired));
    }

    match parsed.extended_key_usage() {
        Ok(Some(eku)) if !eku.value.server_auth => {
            return Err(TlsError::InvalidCertificate(
                CertificateError::InvalidPurpose,
            ));
        }
        Err(_) => {
            return Err(TlsError::InvalidCertificate(CertificateError::BadEncoding));
        }
        Ok(None) | Ok(Some(_)) => {}
    }

    let ee = webpki::EndEntityCert::try_from(end_entity)
        .map_err(|_| TlsError::InvalidCertificate(CertificateError::BadEncoding))?;
    ee.verify_is_valid_for_subject_name(server_name)
        .map_err(|_| TlsError::InvalidCertificate(CertificateError::NotValidForName))?;

    Ok(ServerCertVerified::assertion())
}

impl ServerCertVerifier for TrustedCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, TlsError> {
        match self.webpki.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        ) {
            Ok(verified) => Ok(verified),
            Err(err) => {
                if self
                    .pinned
                    .iter()
                    .any(|pinned| pinned.as_ref() == end_entity.as_ref())
                {
                    verify_pinned_end_entity(end_entity, server_name, now)
                } else {
                    Err(err)
                }
            }
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        self.webpki.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        self.webpki.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.webpki.supported_verify_schemes()
    }
}

fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    rustls::crypto::CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| Arc::new(rustls::crypto::ring::default_provider()))
}

pub fn tls_connector() -> TlsConnector {
    static CONFIG: once_cell::sync::Lazy<Arc<rustls::ClientConfig>> =
        once_cell::sync::Lazy::new(|| Arc::new(client_config()));
    TlsConnector::from(CONFIG.clone())
}

pub(crate) fn connector(trusted_certificate: Option<&str>) -> Result<Connector> {
    match trusted_certificate {
        None => Ok(Connector(tls_connector())),
        Some(pem) => {
            let provider = crypto_provider();
            let certs = certificates(pem)?;
            let verifier = TrustedCertVerifier::new(certs, Arc::clone(&provider))?;
            let config = rustls::ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS12, &rustls::version::TLS13])
                .map_err(|e| CoreError::Tls(e.to_string()))?
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(verifier))
                .with_no_client_auth();
            Ok(Connector(TlsConnector::from(Arc::new(config))))
        }
    }
}

/// Public certificates only. Bound pasted input before decoding it.
pub(crate) fn certificates(pem: &str) -> Result<Vec<CertificateDer<'static>>> {
    if pem.len() > 64 * 1024 || pem.contains("PRIVATE KEY-----") {
        return Err(CoreError::Tls(
            "expected a certificate bundle of at most 64 KiB".into(),
        ));
    }
    let certs = CertificateDer::pem_slice_iter(pem.as_bytes())
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|_| CoreError::Tls("invalid PEM certificate".into()))?;
    if certs.is_empty() {
        return Err(CoreError::Tls("no PEM certificate found".into()));
    }
    let mut roots = rustls::RootCertStore::empty();
    for cert in &certs {
        roots
            .add(cert.clone())
            .map_err(|_| CoreError::Tls("invalid trust certificate".into()))?;
    }
    Ok(certs)
}

/// Store only the parsed certificates. Clipboard text outside PEM blocks can contain secrets.
pub(crate) fn certificate_bundle_for_storage(input: &str) -> Result<String> {
    let blocks = certificates(input)?
        .into_iter()
        .map(|der| pem::Pem::new("CERTIFICATE", der.to_vec()))
        .collect::<Vec<_>>();
    let canonical = pem::encode_many_config(
        &blocks,
        pem::EncodeConfig::new().set_line_ending(pem::LineEnding::LF),
    );
    if canonical.len() > 64 * 1024 {
        return Err(CoreError::Tls("certificate bundle exceeds 64 KiB".into()));
    }
    Ok(canonical)
}

fn client_config() -> rustls::ClientConfig {
    let provider = crypto_provider();
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .expect("default rustls protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    if tls_insecure() {
        tracing::warn!("COMAIL_TLS_INSECURE=1: TLS certificate verification is DISABLED");
        config
            .dangerous()
            .set_certificate_verifier(Arc::new(NoVerify(provider)));
    }
    config
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair};
    use std::net::Ipv4Addr;

    fn make_bridge_cert(
        not_before_offset_days: i64,
        not_after_offset_days: i64,
        ekus: Vec<ExtendedKeyUsagePurpose>,
    ) -> CertificateDer<'static> {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        let now = time::OffsetDateTime::now_utc();
        params.not_before = now + time::Duration::days(not_before_offset_days);
        params.not_after = now + time::Duration::days(not_after_offset_days);
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.distinguished_name = rcgen::DistinguishedName::new();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "127.0.0.1");
        params.subject_alt_names = vec![rcgen::SanType::IpAddress(Ipv4Addr::LOCALHOST.into())];
        params.extended_key_usages = ekus;
        CertificateDer::from(params.self_signed(&key).unwrap().der().to_vec())
    }

    #[test]
    fn pasted_trust_material_must_be_a_bounded_public_certificate() {
        let certificate = include_str!("../tests/fixtures/tls/ca.pem");
        assert_eq!(certificates(certificate).unwrap().len(), 1);
        for input in [
            String::new(),
            "not a certificate".into(),
            "-----BEGIN CERTIFICATE-----\ninvalid!\n-----END CERTIFICATE-----".into(),
            format!("{certificate}\n-----BEGIN PRIVATE KEY-----"),
            "x".repeat(65_537),
        ] {
            assert!(certificates(&input).is_err());
        }
    }

    #[test]
    fn trusted_verifier_accepts_20_year_pinned_bridge_cert_and_rejects_violations() {
        let now = UnixTime::now();
        let ip = ServerName::try_from("127.0.0.1").unwrap();
        let localhost = ServerName::try_from("localhost").unwrap();

        let bridge = make_bridge_cert(
            -1,
            20 * 365,
            vec![
                ExtendedKeyUsagePurpose::ServerAuth,
                ExtendedKeyUsagePurpose::ClientAuth,
            ],
        );
        let verifier = TrustedCertVerifier::new(vec![bridge.clone()], crypto_provider()).unwrap();
        assert!(
            verifier
                .verify_server_cert(&bridge, &[], &ip, &[], now)
                .is_ok(),
            "20-year pinned Bridge cert must be accepted for matching IP"
        );
        assert!(
            matches!(
                verifier.verify_server_cert(&bridge, &[], &localhost, &[], now),
                Err(TlsError::InvalidCertificate(
                    CertificateError::NotValidForName
                ))
            ),
            "pinned Bridge cert must still enforce SAN hostname/IP"
        );

        let other = make_bridge_cert(-1, 30, vec![ExtendedKeyUsagePurpose::ServerAuth]);
        assert!(
            verifier
                .verify_server_cert(&other, &[], &ip, &[], now)
                .is_err(),
            "unpinned peer cert must be rejected"
        );

        let future = make_bridge_cert(2, 30, vec![ExtendedKeyUsagePurpose::ServerAuth]);
        let future_verifier =
            TrustedCertVerifier::new(vec![future.clone()], crypto_provider()).unwrap();
        assert!(matches!(
            future_verifier.verify_server_cert(&future, &[], &ip, &[], now),
            Err(TlsError::InvalidCertificate(CertificateError::NotValidYet))
        ));

        let expired = make_bridge_cert(-30, -1, vec![ExtendedKeyUsagePurpose::ServerAuth]);
        let expired_verifier =
            TrustedCertVerifier::new(vec![expired.clone()], crypto_provider()).unwrap();
        assert!(matches!(
            expired_verifier.verify_server_cert(&expired, &[], &ip, &[], now),
            Err(TlsError::InvalidCertificate(CertificateError::Expired))
        ));

        let client_only = make_bridge_cert(-1, 30, vec![ExtendedKeyUsagePurpose::ClientAuth]);
        let client_only_verifier =
            TrustedCertVerifier::new(vec![client_only.clone()], crypto_provider()).unwrap();
        assert!(matches!(
            client_only_verifier.verify_server_cert(&client_only, &[], &ip, &[], now),
            Err(TlsError::InvalidCertificate(
                CertificateError::InvalidPurpose
            ))
        ));
    }
}
