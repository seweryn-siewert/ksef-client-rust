//! Tasks 4 and 6: redacted diagnostics and bounded reads, checked on the formatted output.

use super::fake::{self, reference};
use super::server::Response;
use ksef_client::KsefError;
use ksef_client::prelude::*;
use ksef_client::sessions::OpenBatchSessionResponse;
use ksef_client::transport::{Limits, TransportPolicy};
use serde_json::json;

#[tokio::test]
async fn hostile_error_body_is_bounded_and_escaped() {
    let mut body = b"{\"x\":1}\r\nINFO forged log line\r\n\x1b[2J".to_vec();
    body.extend(std::iter::repeat_n(b'A', 5 * 1024 * 1024));
    let server = fake::server_with(move |req| {
        (req.path() == "/v2/tokens").then(|| Response::bytes(500, body.clone()).chunked())
    })
    .await;
    let mut client = fake::client_for(&server.url(), TransportPolicy::local_testing());
    fake::authenticate(&mut client).await;
    let err = client.get_ksef_tokens().await.unwrap_err();
    for shown in [err.to_string(), format!("{err:?}")] {
        assert!(!shown.contains("\r\nINFO"), "{shown}");
        assert!(!shown.contains('\u{1b}'));
        assert!(shown.len() < 2000, "{} bytes", shown.len());
    }
    match err {
        KsefError::ApiErrorRaw(500, b) => {
            assert!(b.is_truncated());
            assert_eq!(b.raw_bytes().len() as u64, Limits::default().error_body);
        }
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn oversized_json_without_content_length_is_rejected_while_reading() {
    let big = format!("{{\"tokens\": [\"{}\"]}}", "x".repeat(200_000));
    let server = fake::server_with(move |req| {
        (req.path() == "/v2/tokens")
            .then(|| Response::bytes(200, big.clone().into_bytes()).chunked())
    })
    .await;
    let limits = Limits {
        json_response: 64 * 1024,
        ..Limits::default()
    };
    let mut client = KsefClient::builder_with_base(&server.url(), fake::context())
        .transport_policy(TransportPolicy::local_testing())
        .poll_policy(fake::fast_poll())
        .limits(limits)
        .build()
        .unwrap();
    fake::authenticate(&mut client).await;
    let err = client.get_ksef_tokens().await.unwrap_err();
    assert!(matches!(err, KsefError::ResponseTooLarge { .. }), "{err:?}");
}

#[tokio::test]
async fn tokens_and_signed_urls_are_not_in_debug_output() {
    let server = fake::server_with(|_| None).await;
    let mut client = fake::client_for(&server.url(), TransportPolicy::local_testing());
    fake::authenticate(&mut client).await;
    let shown = format!("{:?} {:?}", client.access_token(), client.auth_token());
    assert!(
        !shown.contains("access-1") && !shown.contains("refresh-1") && !shown.contains("auth-1"),
        "{shown}"
    );

    let manifest: OpenBatchSessionResponse = serde_json::from_value(json!({
        "referenceNumber": reference("SB", 1),
        "partUploadRequests": [{"ordinalNumber": 1, "method": "PUT",
            "url": "https://storage.ksef.mf.gov.pl/p/1?sv=2025&sig=SECRET%2Fsig",
            "headers": {"x-ms-blob-type": "BlockBlob"}}]
    }))
    .unwrap();
    let shown = format!("{manifest:?}");
    assert!(
        !shown.contains("SECRET") && !shown.contains("BlockBlob"),
        "{shown}"
    );
    assert!(shown.contains("x-ms-blob-type"));
}

#[tokio::test]
async fn transport_errors_do_not_show_signed_urls() {
    let server = fake::server_with(|_| None).await;
    let policy = TransportPolicy::local_testing().allow_storage_host("localhost");
    let mut client = fake::client_for(&server.url(), policy);
    fake::authenticate(&mut client).await;
    // Port 9 (discard) is closed: connection error.
    let manifest: OpenBatchSessionResponse = serde_json::from_value(json!({
        "referenceNumber": reference("SB", 1),
        "partUploadRequests": [{"ordinalNumber": 1, "method": "PUT",
            "url": "http://localhost:9/p/1?sig=SECRET", "headers": {}}]
    }))
    .unwrap();
    let parts = vec![ksef_client::sessions::EncryptedBatchPart {
        content: vec![1],
        metadata: ksef_client::sessions::FileMetadata {
            hash: vec![],
            size: 1,
        },
        ordinal_number: 1,
    }];
    let err = client
        .upload_batch_parts(&manifest, &parts)
        .await
        .unwrap_err();
    let shown = format!("{err} {err:?}");
    assert!(!shown.contains("SECRET"), "{shown}");
}
