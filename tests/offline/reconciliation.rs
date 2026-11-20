//! Task 8: errors of multi-step operations carry the stage and the known reference numbers.

use super::fake::{self, reference};
use super::server::{Request, Response};
use ksef_client::error::OperationStage;
use ksef_client::prelude::*;
use ksef_client::transport::TransportPolicy;
use serde_json::json;

/// Public-key certificate (RSA) for the fake `/v2/security/public-key-certificates`.
pub fn public_key_listing() -> serde_json::Value {
    use base64::Engine as _;
    use openssl::{asn1::Asn1Time, hash::MessageDigest, pkey::PKey, rsa::Rsa, x509::*};
    let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", "KSeF test").unwrap();
    let name = name.build();
    let mut b = X509Builder::new().unwrap();
    b.set_subject_name(&name).unwrap();
    b.set_issuer_name(&name).unwrap();
    b.set_pubkey(&key).unwrap();
    b.set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    b.set_not_after(&Asn1Time::days_from_now(30).unwrap())
        .unwrap();
    b.sign(&key, MessageDigest::sha256()).unwrap();
    let der = base64::engine::general_purpose::STANDARD.encode(b.build().to_der().unwrap());
    let now = chrono::Utc::now();
    json!([{
        "certificate": der,
        "validFrom": (now - chrono::Duration::hours(1)).to_rfc3339(),
        "validTo": (now + chrono::Duration::days(29)).to_rfc3339(),
        "usage": ["SymmetricKeyEncryption", "KsefTokenEncryption"]
    }])
}

#[tokio::test]
async fn invoice_sent_then_close_fails() {
    let keys = public_key_listing();
    let session = reference("SO", 1);
    let invoice = reference("EE", 1);
    let (s, i) = (session.clone(), invoice.clone());
    let server = fake::server_with(
        move |req: &Request| match (req.method.as_str(), req.path()) {
            ("GET", "/v2/security/public-key-certificates") => {
                Some(Response::json(200, keys.clone()))
            }
            ("POST", "/v2/sessions/online") => Some(Response::json(
                201,
                json!({"referenceNumber": s, "validUntil": "2030-01-01T00:00:00Z"}),
            )),
            ("POST", p) if p == format!("/v2/sessions/online/{s}/invoices") => {
                Some(Response::json(202, json!({"referenceNumber": i})))
            }
            ("POST", p) if p == format!("/v2/sessions/online/{s}/close") => {
                Some(Response::bytes(503, b"unavailable".to_vec()))
            }
            _ => None,
        },
    )
    .await;
    let mut client = fake::client_for(&server.url(), TransportPolicy::local_testing());
    fake::authenticate(&mut client).await;

    let err = client
        .submit_online(b"<Faktura/>", None, None, None)
        .await
        .expect_err("close fails");
    let (stage, refs) = err.reconciliation().expect("reconciliation");
    assert_eq!(stage, OperationStage::CloseOnlineSession);
    assert_eq!(
        refs.session_reference_number.as_deref(),
        Some(session.as_str())
    );
    assert_eq!(
        refs.invoice_reference_number.as_deref(),
        Some(invoice.as_str())
    );
    assert_eq!(err.status_code(), Some(503));
    let sends = server
        .requests()
        .iter()
        .filter(|r| r.path().ends_with("/invoices"))
        .count();
    assert_eq!(sends, 1, "the invoice is sent once");
}

#[tokio::test]
async fn send_failure_keeps_the_session_reference() {
    let keys = public_key_listing();
    let session = reference("SO", 2);
    let s = session.clone();
    let server = fake::server_with(
        move |req: &Request| match (req.method.as_str(), req.path()) {
            ("GET", "/v2/security/public-key-certificates") => {
                Some(Response::json(200, keys.clone()))
            }
            ("POST", "/v2/sessions/online") => Some(Response::json(
                201,
                json!({"referenceNumber": s, "validUntil": "2030-01-01T00:00:00Z"}),
            )),
            ("POST", p) if p.ends_with("/invoices") => Some(Response::bytes(500, Vec::new())),
            _ => None,
        },
    )
    .await;
    let mut client = fake::client_for(&server.url(), TransportPolicy::local_testing());
    fake::authenticate(&mut client).await;
    let err = client
        .submit_online(b"<Faktura/>", None, None, None)
        .await
        .unwrap_err();
    let (stage, refs) = err.reconciliation().unwrap();
    assert_eq!(stage, OperationStage::SendInvoice);
    assert_eq!(
        refs.session_reference_number.as_deref(),
        Some(session.as_str())
    );
    assert!(refs.invoice_reference_number.is_none());
}
