//! Fake KSeF endpoints for local tests: authentication (with XAdES verification of the
//! submitted document) and helpers. All tokens are synthetic.

use super::server::{Request, Response, TestServer};
use ksef_client::auth::SubjectIdentifierType;
use ksef_client::prelude::*;
use ksef_client::transport::{PollPolicy, TransportPolicy};
use serde_json::json;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

pub const NIP: &str = "6161425044";

/// `20261120-XX-000000000N-0000000001-01` (36 characters).
pub fn reference(kind: &str, n: u32) -> String {
    format!("20261120-{kind}-{n:010}-0000000001-01")
}

pub fn context() -> ContextIdentifier {
    ContextIdentifier {
        id_type: ContextIdentifierType::Nip,
        value: NIP.to_string(),
    }
}

pub fn fast_poll() -> PollPolicy {
    PollPolicy {
        max_attempts: 3,
        interval: Duration::from_millis(5),
        max_elapsed: Duration::from_secs(5),
    }
}

pub fn client_for(base: &str, policy: TransportPolicy) -> KsefClient {
    KsefClient::builder_with_base(base, context())
        .transport_policy(policy)
        .poll_policy(fast_poll())
        .build()
        .expect("client")
}

/// Answers the authentication endpoints; `None` for other paths. Every authentication gets a
/// new reference number and new synthetic tokens (`auth-N`, `access-N`, `refresh-N`).
pub fn auth_routes(counter: &AtomicU32, req: &Request) -> Option<Response> {
    // Any gateway prefix before /v2/ is ignored.
    let path = req.path();
    let path = path.find("/v2/").map_or(path, |i| &path[i..]);
    match (req.method.as_str(), path) {
        ("POST", "/v2/auth/challenge") => Some(Response::json(
            200,
            json!({"challenge": "20261120-CR-0000000001-0000000001-01",
                   "timestamp": "2026-11-20T10:00:00Z", "timestampMs": 1_795_000_000_000i64}),
        )),
        ("POST", "/v2/auth/xades-signature") => {
            let xml = String::from_utf8(req.body.clone()).unwrap();
            ksef_client::xades::verify_signature(&xml).expect("submitted XAdES verifies");
            let n = counter.fetch_add(1, Ordering::SeqCst) + 1;
            Some(Response::json(
                202,
                json!({"referenceNumber": reference("AU", n),
                       "authenticationToken": {"token": format!("auth-{n}"),
                                               "validUntil": "2030-01-01T00:00:00Z"}}),
            ))
        }
        ("GET", p) if p.starts_with("/v2/auth/20261120-AU-") => Some(Response::json(
            200,
            json!({"status": {"code": 200, "description": "ok"}}),
        )),
        ("POST", "/v2/auth/token/redeem") => {
            let n = req
                .header("authorization")
                .and_then(|h| h.strip_prefix("Bearer auth-"))
                .unwrap_or("0")
                .to_string();
            Some(Response::json(
                200,
                json!({"accessToken": {"token": format!("access-{n}"), "validUntil": "2030-01-01T00:00:00Z"},
                       "refreshToken": {"token": format!("refresh-{n}"), "validUntil": "2030-01-01T00:00:00Z"}}),
            ))
        }
        _ => None,
    }
}

pub fn counter() -> Arc<AtomicU32> {
    Arc::new(AtomicU32::new(0))
}

/// Full XAdES authentication against the fake server (self-signed test certificate).
pub async fn authenticate(client: &mut KsefClient) {
    let request = client
        .get_auth_token_request(SubjectIdentifierType::CertificateSubject)
        .await
        .expect("auth token request");
    client
        .xades
        .gen_selfsign_cert("Jan", "Testowy", "TINPL", NIP, "Jan Testowy")
        .expect("cert");
    let signed = client.xades.sign(&request.to_xml()).expect("sign");
    client
        .authenticate_by_xades_signature(signed)
        .await
        .expect("xades auth");
    client.get_auth_status().await.expect("auth status");
}

pub fn bearer(req: &Request) -> Option<&str> {
    req.header("authorization")
        .and_then(|h| h.strip_prefix("Bearer "))
}

pub fn not_found() -> Response {
    Response::json(404, json!({"title": "Not Found"}))
}

pub async fn server_with(
    handler: impl Fn(&Request) -> Option<Response> + Send + Sync + 'static,
) -> TestServer {
    let counter = counter();
    TestServer::start(move |req| {
        auth_routes(&counter, req)
            .or_else(|| handler(req))
            .unwrap_or_else(not_found)
    })
    .await
}
