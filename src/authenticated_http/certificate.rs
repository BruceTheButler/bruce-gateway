use super::{Failure, client_builder};
use reqwest::Client;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, ClientConfig, DigitallySignedStruct, Error, SignatureScheme};
use std::sync::Arc;

#[derive(Debug)]
struct EnrollmentVerifier {
    db: crate::Db,
    origin: String,
}

impl ServerCertVerifier for EnrollmentVerifier {
    fn verify_server_cert(
        &self,
        certificate: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let accepted = accept_certificate(&self.origin, certificate.as_ref());
        crate::metrics::credential_request(&self.db, "http_certificate_enrollment", accepted);
        let reason = if accepted {
            "certificate_trust_not_configured"
        } else {
            "server_certificate_rejected"
        };
        super::log_failure("certificate_enrollment", reason);
        // Approval storage and certificate trust are deliberately unimplemented.
        Err(Error::InvalidCertificate(
            CertificateError::ApplicationVerificationFailure,
        ))
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::InvalidCertificate(
            CertificateError::ApplicationVerificationFailure,
        ))
    }

    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::InvalidCertificate(
            CertificateError::ApplicationVerificationFailure,
        ))
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

pub(super) fn client(db: &crate::Db, origin: &str) -> Result<Client, Failure> {
    let verifier = EnrollmentVerifier {
        db: db.clone(),
        origin: origin.to_owned(),
    };
    let mut tls = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|_| ("certificate_enrollment", "tls_configuration_failed"))?
    .dangerous()
    .with_custom_certificate_verifier(Arc::new(verifier))
    .with_no_client_auth();
    tls.resumption = rustls::client::Resumption::disabled();
    client_builder()
        .https_only(true)
        .tls_backend_preconfigured(tls)
        .build()
        .map_err(|_| ("certificate_enrollment", "client_initialization_failed"))
}

fn accept_certificate(_origin: &str, _certificate_der: &[u8]) -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepted_certificate_records_success_and_aborts_the_handshake_without_trust() {
        let connection = rusqlite::Connection::open_in_memory().unwrap();
        connection
            .execute_batch(
                "CREATE TABLE credential_request_metrics (
                transport TEXT NOT NULL, outcome TEXT NOT NULL, count INTEGER NOT NULL,
                PRIMARY KEY(transport, outcome)
            );",
            )
            .unwrap();
        let verifier = EnrollmentVerifier {
            db: Arc::new(std::sync::Mutex::new(connection)),
            origin: "https://backup.example".into(),
        };
        let result = verifier.verify_server_cert(
            &CertificateDer::from(&[1, 2, 3][..]),
            &[],
            &ServerName::try_from("backup.example").unwrap(),
            &[],
            UnixTime::now(),
        );
        assert!(matches!(
            result,
            Err(Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure
            ))
        ));
        let successes: i64 = verifier
            .db
            .lock()
            .unwrap()
            .query_row(
                "SELECT count FROM credential_request_metrics
             WHERE transport = 'http_certificate_enrollment' AND outcome = 'success'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(successes, 1);
    }
}
