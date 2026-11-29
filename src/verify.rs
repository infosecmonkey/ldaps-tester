//! A certificate verifier that records what the server presented and why it was
//! (or was not) trusted, so the tool can explain TLS failures instead of just
//! reporting "handshake failed".

use std::sync::{Arc, Mutex};

use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error, RootCertStore, SignatureScheme};

#[derive(Debug, Clone)]
pub enum Outcome {
    /// Chain validated against the trust anchors and the name matched.
    Verified,
    /// Normal validation failed, but the server's certificate is byte-for-byte one
    /// of the loaded certificates, so it is trusted as a pin.
    Pinned { webpki_error: String },
    /// --insecure: accepted without trust; `would_fail` says what normal validation thought.
    Insecure { would_fail: Option<String> },
    /// Rejected.
    Failed { error: Error },
}

#[derive(Debug, Clone)]
pub struct Observed {
    pub chain: Vec<CertificateDer<'static>>,
    pub server_name: String,
    pub outcome: Outcome,
}

#[derive(Debug)]
pub struct RecordingVerifier {
    webpki: Option<Arc<WebPkiServerVerifier>>,
    webpki_build_error: Option<String>,
    pinned: Vec<CertificateDer<'static>>,
    insecure: bool,
    provider: Arc<CryptoProvider>,
    pub observed: Arc<Mutex<Option<Observed>>>,
}

impl RecordingVerifier {
    pub fn new(
        roots: RootCertStore,
        pinned: Vec<CertificateDer<'static>>,
        insecure: bool,
        provider: Arc<CryptoProvider>,
    ) -> Self {
        let (webpki, webpki_build_error) = if roots.is_empty() {
            (None, Some("no usable trust anchors were loaded".to_string()))
        } else {
            match WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
                .build()
            {
                Ok(v) => (Some(v), None),
                Err(e) => (None, Some(e.to_string())),
            }
        };
        Self {
            webpki,
            webpki_build_error,
            pinned,
            insecure,
            provider,
            observed: Arc::new(Mutex::new(None)),
        }
    }
}

impl ServerCertVerifier for RecordingVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let chain: Vec<CertificateDer<'static>> = std::iter::once(end_entity)
            .chain(intermediates.iter())
            .map(|c| c.clone().into_owned())
            .collect();

        let webpki_result: Result<(), Error> = match &self.webpki {
            Some(v) => v
                .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
                .map(|_| ()),
            None => Err(Error::General(
                self.webpki_build_error.clone().unwrap_or_default(),
            )),
        };
        let is_pinned = self.pinned.iter().any(|p| p.as_ref() == end_entity.as_ref());

        let (outcome, result) = match webpki_result {
            Ok(()) => (Outcome::Verified, Ok(ServerCertVerified::assertion())),
            Err(e) if is_pinned => (
                Outcome::Pinned { webpki_error: e.to_string() },
                Ok(ServerCertVerified::assertion()),
            ),
            Err(e) if self.insecure => (
                Outcome::Insecure { would_fail: Some(e.to_string()) },
                Ok(ServerCertVerified::assertion()),
            ),
            Err(e) => (Outcome::Failed { error: e.clone() }, Err(e)),
        };

        *self.observed.lock().unwrap() = Some(Observed {
            chain,
            server_name: server_name.to_str().into_owned(),
            outcome,
        });
        result
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}
