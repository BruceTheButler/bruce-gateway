use super::{Failure, client_builder};
use reqwest::Client;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, ClientConfig, DigitallySignedStruct, Error, SignatureScheme};
use sha2::{Digest, Sha256};
use std::sync::Arc;

#[derive(Debug)]
struct EnrollmentVerifier {
    db: crate::Db,
    fingerprint: Option<[u8; 32]>,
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
        let presented: [u8; 32] = Sha256::digest(certificate.as_ref()).into();
        let accepted = self.fingerprint == Some(presented);
        crate::metrics::credential_request(&self.db, "http_certificate_enrollment", accepted);
        if accepted {
            return Ok(ServerCertVerified::assertion());
        }
        let reason = if self.fingerprint.is_none() {
            "certificate_trust_not_configured"
        } else {
            "server_certificate_rejected"
        };
        crate::diagnostics::detail(
            "authenticated_http",
            "certificate_enrollment",
            reason,
            format_args!("presented_certificate_sha256={}", hex::encode(presented)),
        );
        Err(Error::InvalidCertificate(
            CertificateError::ApplicationVerificationFailure,
        ))
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            certificate,
            signature,
            &rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms,
        )
        .inspect_err(|_| {
            super::log_failure("certificate_enrollment", "handshake_signature_rejected");
        })
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            certificate,
            signature,
            &rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms,
        )
        .inspect_err(|_| {
            super::log_failure("certificate_enrollment", "handshake_signature_rejected");
        })
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

pub(super) fn client(db: &crate::Db, fingerprint: Option<&str>) -> Result<Client, Failure> {
    let verifier = EnrollmentVerifier {
        db: db.clone(),
        fingerprint: fingerprint.and_then(parse_fingerprint),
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

pub(super) fn parse_fingerprint(value: &str) -> Option<[u8; 32]> {
    let mut fingerprint = [0; 32];
    hex::decode_to_slice(value, &mut fingerprint).ok()?;
    Some(fingerprint)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn certificate_decision_requires_an_exact_fingerprint() {
        let connection = rusqlite::Connection::open_in_memory().unwrap();
        connection
            .execute_batch(
                "CREATE TABLE credential_request_metrics (
                transport TEXT NOT NULL, outcome TEXT NOT NULL, count INTEGER NOT NULL,
                PRIMARY KEY(transport, outcome)
            );",
            )
            .unwrap();
        let mut verifier = EnrollmentVerifier {
            db: Arc::new(std::sync::Mutex::new(connection)),
            fingerprint: None,
        };
        let verify = |verifier: &EnrollmentVerifier, certificate: &[u8]| {
            verifier.verify_server_cert(
                &CertificateDer::from(certificate),
                &[],
                &ServerName::try_from("backup.example").unwrap(),
                &[],
                UnixTime::now(),
            )
        };
        assert!(verify(&verifier, &[1, 2, 3]).is_err());
        verifier.fingerprint = Some(Sha256::digest([1, 2, 3]).into());
        assert!(verify(&verifier, &[1, 2, 4]).is_err());
        assert!(verify(&verifier, &[1, 2, 3]).is_ok());
        use rustls::internal::msgs::codec::{Codec, Reader};
        let signature =
            DigitallySignedStruct::read(&mut Reader::init(&[0x08, 0x04, 0x00, 0x01, 0x00]))
                .unwrap();
        crate::diagnostics::TURN.sync_scope(42, || {
            assert!(
                verifier
                    .verify_tls13_signature(
                        b"handshake",
                        &CertificateDer::from(&[1, 2, 3][..]),
                        &signature
                    )
                    .is_err()
            );
        });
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
