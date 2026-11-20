//! Task 1: permission operations are never resubmitted with changed parameters, polling is
//! bounded, results carry the operation reference number.

use super::fake::{self, reference};
use super::server::Response;
use ksef_client::KsefError;
use ksef_client::error::OperationStage;
use ksef_client::permissions::*;
use ksef_client::transport::TransportPolicy;
use serde_json::json;

const INTERNAL_ID: &str = "6161425044-00001";

fn subunit_request() -> GrantSubunitPermissionsRequest {
    GrantSubunitPermissionsRequest::builder()
        .with_subject_identifier(SubunitSubjectIdentifier {
            identifier_type: SubunitSubjectIdentifierType::Pesel,
            value: "90010112345".to_string(),
        })
        .with_context_identifier(SubunitContextIdentifier {
            identifier_type: SubunitContextIdentifierType::InternalId,
            value: INTERNAL_ID.to_string(),
        })
        .with_description("test")
        .with_subject_details(SubunitSubjectDetails {
            subject_details_type: SubunitSubjectDetailsType::PersonByIdentifier,
            person_by_id: Some(SubunitPersonById {
                first_name: "Jan".into(),
                last_name: "Testowy".into(),
            }),
            person_by_fp_with_id: None,
            person_by_fp_no_id: None,
        })
        .build()
        .unwrap()
}

async fn run(
    status: serde_json::Value,
    status_code: u16,
) -> (
    Result<OperationStatusResponse, KsefError>,
    super::server::TestServer,
) {
    let op = reference("OP", 1);
    let op_path = format!("/v2/permissions/operations/{op}");
    let server = fake::server_with(move |req| match (req.method.as_str(), req.path()) {
        ("POST", "/v2/permissions/subunits/grants") => {
            Some(Response::json(202, json!({"referenceNumber": op})))
        }
        ("GET", p) if p == op_path => Some(Response::json(status_code, status.clone())),
        _ => None,
    })
    .await;
    let mut client = fake::client_for(&server.url(), TransportPolicy::local_testing());
    fake::authenticate(&mut client).await;
    let result = client.grant_subunit_permissions(subunit_request()).await;
    (result, server)
}

fn grant_posts(server: &super::server::TestServer) -> Vec<super::server::Request> {
    server
        .requests()
        .into_iter()
        .filter(|r| r.path() == "/v2/permissions/subunits/grants")
        .collect()
}

#[tokio::test]
async fn status_410_is_an_error_with_reference_and_one_unchanged_post() {
    let (result, server) = run(
        json!({"status": {"code": 410, "description": "Podane identyfikatory są niezgodne"}}),
        200,
    )
    .await;
    match result {
        Err(KsefError::PermissionOperationFailed {
            reference_number,
            code,
            ..
        }) => {
            assert_eq!(reference_number, reference("OP", 1));
            assert_eq!(code, 410);
        }
        other => panic!("expected PermissionOperationFailed, got {other:?}"),
    }
    let posts = grant_posts(&server);
    assert_eq!(posts.len(), 1, "exactly one POST, no retry with a NIP");
    let body = posts[0].json();
    assert_eq!(body["contextIdentifier"]["type"], "InternalId");
    assert_eq!(body["contextIdentifier"]["value"], INTERNAL_ID);
}

#[tokio::test]
async fn status_100_until_the_budget_is_exhausted() {
    let (result, server) = run(
        json!({"status": {"code": 100, "description": "w toku"}}),
        200,
    )
    .await;
    match result {
        Err(KsefError::PollingBudgetExhausted {
            reference_number,
            attempts,
            ..
        }) => {
            assert_eq!(reference_number, reference("OP", 1));
            assert_eq!(attempts, fake::fast_poll().max_attempts);
        }
        other => panic!("expected PollingBudgetExhausted, got {other:?}"),
    }
    assert_eq!(grant_posts(&server).len(), 1);
    let polls = server
        .requests()
        .iter()
        .filter(|r| r.path().starts_with("/v2/permissions/operations/"))
        .count();
    assert_eq!(polls, fake::fast_poll().max_attempts as usize);
}

#[tokio::test]
async fn plain_success() {
    let (result, server) = run(json!({"status": {"code": 200, "description": "ok"}}), 200).await;
    assert_eq!(result.expect("success").status_code(), Some(200));
    assert_eq!(grant_posts(&server).len(), 1);
}

#[tokio::test]
async fn interrupted_wait_keeps_the_operation_reference() {
    let (result, _server) = run(json!({"title": "boom"}), 500).await;
    let err = result.expect_err("error");
    let (stage, refs) = err.reconciliation().expect("reconciliation data");
    assert_eq!(stage, OperationStage::WaitForPermissionOperation);
    assert_eq!(
        refs.operation_reference_number.as_deref(),
        Some(reference("OP", 1).as_str())
    );
    assert_eq!(err.status_code(), Some(500));
}
