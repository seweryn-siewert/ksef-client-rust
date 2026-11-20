//! Task 2: identifiers are validated before any connection; URLs are built from segments and
//! keep a custom gateway prefix.

use super::fake::{self, reference};
use super::server::Response;
use ksef_client::KsefError;
use ksef_client::error::IdentifierProblem;
use ksef_client::permissions::*;
use ksef_client::prelude::*;
use ksef_client::transport::TransportPolicy;
use serde_json::json;

#[tokio::test]
async fn valid_identifier_reaches_the_expected_path_under_a_gateway_prefix() {
    let r = reference("EX", 7);
    let expected = format!("/gw/ksef/api/v2/invoices/exports/{r}");
    let server = fake::server_with(|req| {
        req.path()
            .starts_with("/gw/ksef/api/v2/invoices/exports/")
            .then(|| {
                Response::json(
                    200,
                    json!({"status": {"code": 100, "description": "w toku"}}),
                )
            })
    })
    .await;
    // The auth routes of the fake server strip "/api"; give them the prefixed paths too.
    let base = format!("{}/gw/ksef/api", server.url());
    let mut client = fake::client_for(&base, TransportPolicy::local_testing());
    // Authenticate through the prefixed base: the fake answers /gw/ksef/api/v2/auth/... too.
    authenticate_prefixed(&mut client).await;
    client
        .get_export_status(ReferenceNumber::new(r.clone()).unwrap())
        .await
        .expect("status");
    let last = server.requests().pop().unwrap();
    assert_eq!(last.method, "GET");
    assert_eq!(last.target, expected);
    assert_eq!(
        last.header("host"),
        Some(format!("127.0.0.1:{}", server.port).as_str())
    );
}

async fn authenticate_prefixed(client: &mut KsefClient) {
    fake::authenticate(client).await;
}

#[tokio::test]
async fn invalid_identifiers_fail_before_any_connection() {
    let server = fake::server_with(|_| None).await;
    let mut client = fake::client_for(&server.url(), TransportPolicy::local_testing());
    fake::authenticate(&mut client).await;
    let before = server.count();

    let bad = [
        "..",
        ".",
        "../../v2/auth/token/redeem",
        "a/b",
        "a\\b",
        "a?b",
        "a#b",
        "%2e%2e",
        "%2E%2e",
        "%2f",
        "%2F",
        "20261120-XX-0000000001-0000000001-0\u{105}",
        "",
    ];
    for value in bad {
        let errors: Vec<KsefError> = vec![
            client.get_ksef_token_status(value).await.unwrap_err(),
            client.revoke_ksef_token(value).await.unwrap_err(),
            client.revoke_common_permission(value).await.unwrap_err(),
            client
                .revoke_authorizations_permission(value)
                .await
                .unwrap_err(),
            client.get_enrollment_status(value).await.unwrap_err(),
            client
                .revoke_certificate(
                    value,
                    ksef_client::certificates::RevocationReason::Superseded,
                )
                .await
                .unwrap_err(),
        ];
        for e in errors {
            match e {
                KsefError::InvalidIdentifier(ref i) => {
                    assert!(!i.field().is_empty());
                    let shown = e.to_string();
                    assert!(!shown.contains('\r') && !shown.contains('\n'));
                }
                other => panic!("{value:?}: expected InvalidIdentifier, got {other:?}"),
            }
        }
    }
    assert_eq!(server.count(), before, "no request for invalid identifiers");
}

#[tokio::test]
async fn multibyte_internal_id_is_rejected_without_panic() {
    let server = fake::server_with(|_| None).await;
    let mut client = fake::client_for(&server.url(), TransportPolicy::local_testing());
    fake::authenticate(&mut client).await;
    let before = server.count();
    for value in ["123456789ąx", "123456789ą12345", "12-3456789-00001x"] {
        let request = GrantSubunitPermissionsRequest::builder()
            .with_subject_identifier(SubunitSubjectIdentifier {
                identifier_type: SubunitSubjectIdentifierType::Pesel,
                value: "90010112345".into(),
            })
            .with_context_identifier(SubunitContextIdentifier {
                identifier_type: SubunitContextIdentifierType::InternalId,
                value: value.into(),
            })
            .with_description("x")
            .with_subject_details(SubunitSubjectDetails {
                subject_details_type: SubunitSubjectDetailsType::PersonByIdentifier,
                person_by_id: None,
                person_by_fp_with_id: None,
                person_by_fp_no_id: None,
            })
            .build()
            .unwrap();
        match client.grant_subunit_permissions(request).await {
            Err(KsefError::InvalidIdentifier(i)) => {
                assert!(matches!(
                    i.problem(),
                    IdentifierProblem::NonAscii | IdentifierProblem::InvalidFormat
                ));
            }
            other => panic!("{value}: {other:?}"),
        }
    }
    assert_eq!(server.count(), before);
    // The client context is validated at construction too.
    assert!(
        KsefClient::new(
            Environment::Test,
            ContextIdentifier {
                id_type: ContextIdentifierType::InternalId,
                value: "123456789ąx".into(),
            }
        )
        .is_err()
    );
}
