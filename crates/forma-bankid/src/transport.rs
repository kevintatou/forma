//! The only way this crate reaches BankID: the test environment, over mutual
//! TLS, trusting BankID's test CA and nothing else.

use crate::BankIdError;
use std::{sync::Arc, time::Duration};
use ureq::{
    Agent,
    tls::{Certificate, ClientCert, PemItem, PrivateKey, RootCerts, TlsConfig, parse_pem},
};

/// From developers.bankid.com, checked 2026-12-31. There is deliberately no
/// setting for any other address.
const TEST_URL: &str = "https://appapi2.test.bankid.com/rp/v6.0";
const TEST_CA: &[u8] = include_bytes!("test-ca.pem");

pub(crate) trait Transport: Send + Sync {
    /// POST a JSON body and return the status and response body.
    fn post(&self, path: &str, body: String) -> Result<(u16, String), BankIdError>;
}

pub(crate) struct TestEnvironment(Agent);

impl TestEnvironment {
    pub(crate) fn new(certificate_pem: &[u8], key_pem: &[u8]) -> Result<Self, BankIdError> {
        let chain: Vec<Certificate<'static>> = parse_pem(certificate_pem)
            .filter_map(|item| match item {
                Ok(PemItem::Certificate(certificate)) => Some(certificate),
                _ => None,
            })
            .collect();
        let key = PrivateKey::from_pem(key_pem).map_err(|_| BankIdError::Configuration)?;
        if chain.is_empty() {
            return Err(BankIdError::Configuration);
        }
        let ca = Certificate::from_pem(TEST_CA).map_err(|_| BankIdError::Configuration)?;
        let tls = TlsConfig::builder()
            .root_certs(RootCerts::new_with_certs(&[ca]))
            .client_cert(Some(ClientCert::new_with_certs(&chain, key)))
            .unversioned_rustls_crypto_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .build();
        Ok(Self(
            Agent::config_builder()
                .tls_config(tls)
                .https_only(true)
                .proxy(None)
                .max_redirects(0)
                .http_status_as_error(false)
                .timeout_global(Some(Duration::from_secs(10)))
                .build()
                .into(),
        ))
    }
}

impl Transport for TestEnvironment {
    fn post(&self, path: &str, body: String) -> Result<(u16, String), BankIdError> {
        let mut response = self
            .0
            .post(format!("{TEST_URL}{path}"))
            // BankID refuses a charset parameter.
            .header("Content-Type", "application/json")
            .send(body.as_bytes())
            .map_err(|_| BankIdError::Unavailable)?;
        let status = response.status().as_u16();
        let text = response
            .body_mut()
            .with_config()
            .limit(64 * 1024)
            .read_to_string()
            .map_err(|_| BankIdError::Unavailable)?;
        Ok((status, text))
    }
}
