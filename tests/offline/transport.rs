//! Task 3: separate storage transport, URL policy, redirects, binding of credentials.

use super::fake::{self, reference};
use super::server::{Response, TestServer};
use ksef_client::KsefError;
use ksef_client::prelude::*;
use ksef_client::sessions::{EncryptedBatchPart, FileMetadata, OpenBatchSessionResponse};
use ksef_client::transport::TransportPolicy;
use serde_json::json;

fn manifest(url: &str) -> OpenBatchSessionResponse {
    serde_json::from_value(json!({
        "referenceNumber": reference("SB", 1),
        "partUploadRequests": [{
            "ordinalNumber": 1, "method": "PUT", "url": url,
            "headers": {"x-ms-blob-type": "BlockBlob"}
        }]
    }))
    .unwrap()
}

fn part() -> Vec<EncryptedBatchPart> {
    vec![EncryptedBatchPart {
        content: vec![1, 2, 3],
        metadata: FileMetadata {
            hash: vec![0; 32],
            size: 3,
        },
        ordinal_number: 1,
    }]
}

async fn api_and_storage() -> (TestServer, TestServer, KsefClient) {
    let api = fake::server_with(|_| None).await;
    let storage = TestServer::start(|_| Response::bytes(201, Vec::new())).await;
    let policy = TransportPolicy::local_testing().allow_storage_host("localhost");
    let mut client = fake::client_for(&api.url(), policy);
    fake::authenticate(&mut client).await;
    (api, storage, client)
}

#[tokio::test]
async fn storage_upload_carries_no_api_credentials() {
    let (_api, storage, client) = api_and_storage().await;
    let url = format!(
        "{}/upload/1?sig=synthetic-signature",
        storage.localhost_url()
    );
    client
        .upload_batch_parts(&manifest(&url), &part())
        .await
        .expect("upload");
    let reqs = storage.requests();
    assert_eq!(reqs.len(), 1);
    let r = &reqs[0];
    assert_eq!(r.method, "PUT");
    assert_eq!(r.target, "/upload/1?sig=synthetic-signature");
    assert_eq!(r.body, vec![1, 2, 3]);
    assert_eq!(r.header("x-ms-blob-type"), Some("BlockBlob"));
    for h in ["authorization", "cookie", "proxy-authorization"] {
        assert!(r.header(h).is_none(), "{h} must not be sent to storage");
    }
}

#[tokio::test]
async fn storage_url_outside_the_allowed_hosts_is_rejected_before_any_request() {
    let (_api, storage, client) = api_and_storage().await;
    // Same server, but via 127.0.0.1, which is not on the allowed list.
    let url = format!("{}/upload/1?sig=x", storage.url());
    let err = client
        .upload_batch_parts(&manifest(&url), &part())
        .await
        .unwrap_err();
    assert!(
        matches!(err.root(), KsefError::UrlRejected { .. }),
        "{err:?}"
    );
    assert!(!err.to_string().contains("sig=x"));
    assert_eq!(storage.count(), 0);
}

#[tokio::test]
async fn manifest_cannot_inject_credentials_headers() {
    let (_api, storage, client) = api_and_storage().await;
    let url = format!("{}/upload/1", storage.localhost_url());
    let mut m = serde_json::to_value(json!({
        "referenceNumber": reference("SB", 1),
        "partUploadRequests": [{"ordinalNumber": 1, "method": "PUT", "url": url,
                                "headers": {"Authorization": "Bearer stolen"}}]
    }))
    .unwrap();
    let m: OpenBatchSessionResponse = serde_json::from_value(m.take()).unwrap();
    assert!(client.upload_batch_parts(&m, &part()).await.is_err());
    assert_eq!(storage.count(), 0);
}

#[tokio::test]
async fn storage_redirect_to_a_disallowed_host_is_not_followed() {
    let target = TestServer::start(|_| Response::bytes(201, Vec::new())).await;
    let target_url = format!("{}/stolen", target.url());
    let storage = TestServer::start(move |_| Response::redirect(&target_url)).await;
    let api = fake::server_with(|_| None).await;
    let policy = TransportPolicy::local_testing().allow_storage_host("localhost");
    let mut client = fake::client_for(&api.url(), policy);
    fake::authenticate(&mut client).await;
    let url = format!("{}/upload/1", storage.localhost_url());
    assert!(
        client
            .upload_batch_parts(&manifest(&url), &part())
            .await
            .is_err()
    );
    assert_eq!(storage.count(), 1);
    assert_eq!(target.count(), 0, "redirect target must not be contacted");
}

#[tokio::test]
async fn private_network_block_applies_to_dns_results() {
    let storage = TestServer::start(|_| Response::bytes(201, Vec::new())).await;
    let api = fake::server_with(|_| None).await;
    let policy = TransportPolicy::local_testing()
        .allow_storage_host("localhost")
        .block_private_networks(true);
    let mut client = fake::client_for(&api.url(), policy);
    fake::authenticate(&mut client).await;
    // "localhost" passes the host list but resolves to a loopback address.
    let url = format!("{}/upload/1", storage.localhost_url());
    assert!(
        client
            .upload_batch_parts(&manifest(&url), &part())
            .await
            .is_err()
    );
    assert_eq!(storage.count(), 0);
}

#[tokio::test]
async fn api_redirects_are_not_followed_with_token_or_signed_xml() {
    let other = TestServer::start(|_| Response::json(200, json!({}))).await;
    let other_url = other.url();
    let api = fake::server_with(move |req| {
        (req.path().starts_with("/v2/invoices/exports/") || req.path() == "/v2/auth/ksef-token")
            .then(|| Response::redirect(&format!("{other_url}{}", req.target)))
    })
    .await;
    let mut client = fake::client_for(&api.url(), TransportPolicy::local_testing());
    fake::authenticate(&mut client).await;
    let err = client
        .get_export_status(ReferenceNumber::new(reference("EX", 1)).unwrap())
        .await
        .unwrap_err();
    assert_eq!(err.status_code(), Some(307));
    assert_eq!(other.count(), 0, "bearer token must not follow a redirect");

    // Signed XAdES document: the redirect is not followed either.
    let api2 = TestServer::start({
        let other_url = other.url();
        move |req| match req.path() {
            "/v2/auth/challenge" => Response::json(
                200,
                json!({"challenge": "20261120-CR-0000000001-0000000001-01",
                       "timestamp": "2026-11-20T10:00:00Z", "timestampMs": 1}),
            ),
            _ => Response::redirect(&format!("{other_url}/steal")),
        }
    })
    .await;
    let mut client2 = fake::client_for(&api2.url(), TransportPolicy::local_testing());
    let request = client2
        .get_auth_token_request(ksef_client::auth::SubjectIdentifierType::CertificateSubject)
        .await
        .unwrap();
    client2
        .xades
        .gen_selfsign_cert("Jan", "Testowy", "TINPL", fake::NIP, "Jan Testowy")
        .unwrap();
    let signed = client2.xades.sign(&request.to_xml()).unwrap();
    assert!(
        client2
            .authenticate_by_xades_signature(signed)
            .await
            .is_err()
    );
    assert_eq!(other.count(), 0, "signed XML must not follow a redirect");
}

#[tokio::test]
async fn credentials_stay_bound_to_the_context() {
    let api = fake::server_with(|req| {
        (req.path() == "/v2/tokens").then(|| Response::json(200, json!({"tokens": []})))
    })
    .await;
    let mut client = fake::client_for(&api.url(), TransportPolicy::local_testing());
    fake::authenticate(&mut client).await;
    assert_eq!(client.base_url(), format!("{}/", api.url()));

    // Re-authentication in the same context: the previous access token stays usable until the
    // new one is redeemed.
    let request = client
        .get_auth_token_request(ksef_client::auth::SubjectIdentifierType::CertificateSubject)
        .await
        .unwrap();
    let signed = client.xades.sign(&request.to_xml()).unwrap();
    client
        .authenticate_by_xades_signature(signed)
        .await
        .unwrap();
    client
        .get_ksef_tokens()
        .await
        .expect("old token still usable");
    let last = api.requests().pop().unwrap();
    assert_eq!(fake::bearer(&last), Some("access-1"));
    client.get_auth_status().await.unwrap();
    client.get_ksef_tokens().await.unwrap();
    assert_eq!(
        fake::bearer(&api.requests().pop().unwrap()),
        Some("access-2")
    );

    // Switching the context is an explicit transition that drops the credentials.
    client
        .switch_context(ContextIdentifier {
            id_type: ContextIdentifierType::Nip,
            value: "5261234567".into(),
        })
        .unwrap();
    let before = api.count();
    let err = client.get_ksef_tokens().await.unwrap_err();
    assert!(matches!(err, KsefError::InvalidState(_)), "{err:?}");
    assert_eq!(
        api.count(),
        before,
        "no request with credentials of the old context"
    );
}
