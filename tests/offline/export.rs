//! Task 5: verified export download and incremental synchronization.

use super::fake;
use super::server::{Request, Response, TestServer};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use chrono::{DateTime, TimeZone, Utc};
use ksef_client::KsefError;
use ksef_client::error::IntegrityProblem;
use ksef_client::invoices::{IncrementalFetchState, SubjectType};
use ksef_client::prelude::*;
use ksef_client::transport::TransportPolicy;
use openssl::pkey::{PKey, Private};
use serde_json::json;
use std::io::Write;
use std::sync::{Arc, Mutex};

const K1: &str = "6161425044-20261028-720184000005-41";
const K2: &str = "6161425044-20261028-720184000006-42";
const K3: &str = "6161425044-20261028-720184000007-43";
const HWM: &str = "2026-11-19T12:00:00Z";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Fault {
    None,
    ReversedListing,
    BadCipherHash,
    BadPlainHash,
    WrongEncryptedSize,
    StorageForbidden,
    Gap,
    Duplicate,
    Empty,
    /// The export of Subject2 has a corrupted part; Subject1 is fine.
    Subject2Corrupt,
}

struct Shared {
    key: PKey<Private>,
    session: Option<(Vec<u8>, Vec<u8>)>,
    subject: String,
    parts: Vec<Vec<u8>>,
    fault: Fault,
}

fn meta(n: &str) -> serde_json::Value {
    json!({"ksefNumber": n, "invoiceNumber": "F/1", "issueDate": "2026-10-28",
           "invoicingDate": "2026-10-28T10:00:00Z", "seller": {"nip": "6161425044"},
           "buyer": {"identifier": {"type": "None"}}, "netAmount": 1.0, "grossAmount": 1.0,
           "vatAmount": 0.0, "currency": "PLN", "invoicingMode": "Online", "invoiceType": "Vat",
           "formCode": {"systemCode": "FA (3)", "schemaVersion": "1-0E", "value": "FA"},
           "isSelfInvoicing": false, "hasAttachment": false, "invoiceHash": "x"})
}

fn package_zip(numbers: &[&str]) -> Vec<u8> {
    let mut w = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let opts = zip::write::SimpleFileOptions::default();
    let metadata = json!({"invoices": numbers.iter().map(|n| meta(n)).collect::<Vec<_>>()});
    w.start_file("_metadata.json", opts).unwrap();
    w.write_all(metadata.to_string().as_bytes()).unwrap();
    for n in numbers {
        w.start_file(format!("{n}.xml"), opts).unwrap();
        w.write_all(format!("<Faktura>{n}</Faktura>").as_bytes())
            .unwrap();
    }
    w.finish().unwrap().into_inner()
}

fn sha(data: &[u8]) -> String {
    B64.encode(openssl::sha::sha256(data))
}

fn public_keys(key: &PKey<Private>) -> serde_json::Value {
    use openssl::{asn1::Asn1Time, hash::MessageDigest, x509::*};
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", "KSeF test").unwrap();
    let name = name.build();
    let mut b = X509Builder::new().unwrap();
    b.set_subject_name(&name).unwrap();
    b.set_issuer_name(&name).unwrap();
    b.set_pubkey(key).unwrap();
    b.set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    b.set_not_after(&Asn1Time::days_from_now(30).unwrap())
        .unwrap();
    b.sign(key, MessageDigest::sha256()).unwrap();
    let now = Utc::now();
    json!([{"certificate": B64.encode(b.build().to_der().unwrap()),
            "validFrom": (now - chrono::Duration::hours(1)).to_rfc3339(),
            "validTo": (now + chrono::Duration::days(29)).to_rfc3339(),
            "usage": ["SymmetricKeyEncryption"]}])
}

fn decrypt_session_key(key: &PKey<Private>, body: &serde_json::Value) -> (Vec<u8>, Vec<u8>) {
    let enc = B64
        .decode(
            body["encryption"]["encryptedSymmetricKey"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
    let iv = B64
        .decode(body["encryption"]["initializationVector"].as_str().unwrap())
        .unwrap();
    let mut ctx = openssl::pkey_ctx::PkeyCtx::new(key).unwrap();
    ctx.decrypt_init().unwrap();
    ctx.set_rsa_padding(openssl::rsa::Padding::PKCS1_OAEP)
        .unwrap();
    ctx.set_rsa_oaep_md(openssl::md::Md::sha256()).unwrap();
    ctx.set_rsa_mgf1_md(openssl::md::Md::sha256()).unwrap();
    let mut out = Vec::new();
    ctx.decrypt_to_vec(&enc, &mut out).unwrap();
    (out, iv)
}

fn status_body(shared: &mut Shared, storage: &str) -> serde_json::Value {
    let (key, iv) = shared.session.clone().unwrap();
    let corrupt = shared.fault == Fault::Subject2Corrupt && shared.subject == "Subject2";
    let numbers: Vec<&str> = match (shared.fault, shared.subject.as_str()) {
        (Fault::Empty, _) => vec![],
        (_, "Subject2") => vec![K2, K3],
        _ => vec![K1, K2],
    };
    let archive = if numbers.is_empty() {
        Vec::new()
    } else {
        package_zip(&numbers)
    };
    let half = archive.len() / 2;
    let plain: Vec<Vec<u8>> = if archive.is_empty() {
        vec![]
    } else {
        vec![archive[..half].to_vec(), archive[half..].to_vec()]
    };
    shared.parts.clear();
    let mut listing = Vec::new();
    for (i, p) in plain.iter().enumerate() {
        let cipher =
            openssl::symm::encrypt(openssl::symm::Cipher::aes_256_cbc(), &key, Some(&iv), p)
                .unwrap();
        let mut entry = json!({
            "ordinalNumber": i + 1, "partName": format!("part{}", i + 1), "method": "GET",
            "url": format!("{storage}/part/{}?sig=synthetic", i + 1),
            "partSize": p.len(), "partHash": sha(p),
            "encryptedPartSize": cipher.len(), "encryptedPartHash": sha(&cipher),
            "expirationDate": "2030-01-01T00:00:00Z"});
        match shared.fault {
            Fault::BadCipherHash if i == 1 => entry["encryptedPartHash"] = json!(sha(b"x")),
            Fault::BadPlainHash if i == 1 => entry["partHash"] = json!(sha(b"x")),
            Fault::WrongEncryptedSize if i == 1 => {
                entry["encryptedPartSize"] = json!(cipher.len() + 16)
            }
            _ if corrupt && i == 1 => entry["encryptedPartHash"] = json!(sha(b"x")),
            _ => {}
        }
        shared.parts.push(cipher);
        listing.push(entry);
    }
    match shared.fault {
        Fault::ReversedListing => listing.reverse(),
        Fault::Gap if listing.len() == 2 => listing[1]["ordinalNumber"] = json!(3),
        Fault::Duplicate if listing.len() == 2 => listing[1]["ordinalNumber"] = json!(1),
        _ => {}
    }
    json!({"status": {"code": 200, "description": "ok"},
           "completedDate": "2026-11-20T10:00:00Z",
           "packageExpirationDate": "2026-11-27T10:00:00Z",
           "package": {"invoiceCount": numbers.len(), "size": archive.len(), "parts": listing,
                       "isTruncated": false, "permanentStorageHwmDate": HWM,
                       "compressionType": "Zip"}})
}

struct Fake {
    api: TestServer,
    storage: TestServer,
    shared: Arc<Mutex<Shared>>,
    client: KsefClient,
}

async fn fake_export(fault: Fault) -> Fake {
    let key = PKey::from_rsa(openssl::rsa::Rsa::generate(2048).unwrap()).unwrap();
    let keys = public_keys(&key);
    let shared = Arc::new(Mutex::new(Shared {
        key,
        session: None,
        subject: String::new(),
        parts: Vec::new(),
        fault,
    }));
    let s = Arc::clone(&shared);
    let storage = TestServer::start(move |req: &Request| {
        let sh = s.lock().unwrap();
        if sh.fault == Fault::StorageForbidden {
            return Response::bytes(403, b"<Error>AuthenticationFailed</Error>".to_vec());
        }
        let n: usize = req.path().trim_start_matches("/part/").parse().unwrap_or(0);
        match sh.parts.get(n.wrapping_sub(1)) {
            Some(p) => Response::bytes(200, p.clone()),
            None => Response::bytes(404, Vec::new()),
        }
    })
    .await;
    let storage_url = storage.localhost_url();
    let s = Arc::clone(&shared);
    let api = fake::server_with(
        move |req: &Request| match (req.method.as_str(), req.path()) {
            ("GET", "/v2/security/public-key-certificates") => {
                Some(Response::json(200, keys.clone()))
            }
            ("POST", "/v2/invoices/exports") => {
                let body = req.json();
                let mut sh = s.lock().unwrap();
                sh.session = Some(decrypt_session_key(&sh.key, &body));
                sh.subject = body["filters"]["subjectType"]
                    .as_str()
                    .unwrap_or("")
                    .to_string();
                Some(Response::json(
                    201,
                    json!({"referenceNumber": fake::reference("EX", 1)}),
                ))
            }
            ("GET", p) if p.starts_with("/v2/invoices/exports/") => {
                let mut sh = s.lock().unwrap();
                Some(Response::json(200, status_body(&mut sh, &storage_url)))
            }
            _ => None,
        },
    )
    .await;
    let policy = TransportPolicy::local_testing().allow_storage_host("localhost");
    let mut client = fake::client_for(&api.url(), policy);
    fake::authenticate(&mut client).await;
    Fake {
        api,
        storage,
        shared,
        client,
    }
}

fn start() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 11, 1, 0, 0, 0).unwrap()
}

async fn sync(
    f: &Fake,
    state: &mut IncrementalFetchState,
    roles: Vec<SubjectType>,
) -> Result<Vec<ksef_client::invoices::FetchedInvoice>, KsefError> {
    f.client
        .export_invoices_incrementally(state, roles, None, start())
        .await
}

fn problem(e: &KsefError) -> Option<IntegrityProblem> {
    match e.root() {
        KsefError::Integrity { problem, .. } => Some(problem.clone()),
        _ => None,
    }
}

#[tokio::test]
async fn one_zip_in_two_parts_and_reversed_listing() {
    for fault in [Fault::None, Fault::ReversedListing] {
        let f = fake_export(fault).await;
        let mut state = IncrementalFetchState::new();
        let invoices = sync(&f, &mut state, vec![SubjectType::Subject1])
            .await
            .expect("sync");
        let numbers: Vec<&str> = invoices
            .iter()
            .map(|i| i.metadata.ksef_number.as_str())
            .collect();
        assert_eq!(numbers, vec![K1, K2], "{fault:?}");
        assert_eq!(invoices[0].content, format!("<Faktura>{K1}</Faktura>"));
        assert_eq!(
            state.get_start_date(&SubjectType::Subject1, start()),
            DateTime::parse_from_rfc3339(HWM).unwrap()
        );
        // Storage requests never carry the API token.
        for r in f.storage.requests() {
            assert!(r.header("authorization").is_none());
        }
        assert_eq!(f.storage.count(), 2);
    }
}

#[tokio::test]
async fn corrupted_parts_are_rejected_and_state_is_unchanged() {
    let cases = [
        (Fault::BadCipherHash, IntegrityProblem::HashMismatch),
        (Fault::BadPlainHash, IntegrityProblem::HashMismatch),
        (
            Fault::Gap,
            IntegrityProblem::MissingPart { ordinal_number: 2 },
        ),
        (
            Fault::Duplicate,
            IntegrityProblem::DuplicatePart { ordinal_number: 1 },
        ),
        (
            Fault::StorageForbidden,
            IntegrityProblem::UnexpectedStatus { status: 403 },
        ),
    ];
    for (fault, expected) in cases {
        let f = fake_export(fault).await;
        let mut state = IncrementalFetchState::new();
        let err = sync(&f, &mut state, vec![SubjectType::Subject1])
            .await
            .unwrap_err();
        assert_eq!(problem(&err), Some(expected.clone()), "{fault:?}: {err:?}");
        assert!(state.continuation_points.is_empty(), "{fault:?}");
        assert!(state.binding.is_none());
        assert!(!format!("{err} {err:?}").contains("sig=synthetic"));
    }
    let f = fake_export(Fault::WrongEncryptedSize).await;
    let err = sync(
        &f,
        &mut IncrementalFetchState::new(),
        vec![SubjectType::Subject1],
    )
    .await
    .unwrap_err();
    assert!(
        matches!(problem(&err), Some(IntegrityProblem::SizeMismatch { .. })),
        "{err:?}"
    );
}

#[tokio::test]
async fn valid_empty_export() {
    let f = fake_export(Fault::Empty).await;
    let mut state = IncrementalFetchState::new();
    let invoices = sync(&f, &mut state, vec![SubjectType::Subject1])
        .await
        .expect("empty");
    assert!(invoices.is_empty());
    assert_eq!(f.storage.count(), 0);
    assert!(state.continuation_points.contains_key("Subject1"));
}

#[tokio::test]
async fn second_role_fails_then_retry_commits_both() {
    let f = fake_export(Fault::Subject2Corrupt).await;
    let mut state = IncrementalFetchState::new();
    let roles = || vec![SubjectType::Subject1, SubjectType::Subject2];
    let err = sync(&f, &mut state, roles()).await.unwrap_err();
    assert_eq!(problem(&err), Some(IntegrityProblem::HashMismatch));
    assert!(
        state.continuation_points.is_empty(),
        "nothing committed after a failure"
    );

    f.shared.lock().unwrap().fault = Fault::None;
    let invoices = sync(&f, &mut state, roles()).await.expect("retry");
    let mut numbers: Vec<&str> = invoices
        .iter()
        .map(|i| i.metadata.ksef_number.as_str())
        .collect();
    numbers.sort();
    assert_eq!(
        numbers,
        vec![K1, K2, K3],
        "K2 from both roles returned once"
    );
    assert_eq!(state.continuation_points.len(), 2);
}

#[tokio::test]
async fn state_is_not_reused_for_another_context_or_address() {
    let f = fake_export(Fault::None).await;
    let mut state = IncrementalFetchState::new();
    sync(&f, &mut state, vec![SubjectType::Subject1])
        .await
        .unwrap();
    assert!(state.binding.is_some());

    let other = fake::server_with(|_| None).await;
    let mut client2 = fake::client_for(&other.url(), TransportPolicy::local_testing());
    fake::authenticate(&mut client2).await;
    let before = other.count();
    let err = client2
        .export_invoices_incrementally(&mut state, vec![SubjectType::Subject1], None, start())
        .await
        .unwrap_err();
    assert!(matches!(err, KsefError::InvalidState(_)), "{err:?}");
    assert_eq!(other.count(), before);

    // Persisted state keeps its binding.
    let restored: IncrementalFetchState =
        serde_json::from_str(&serde_json::to_string(&state).unwrap()).unwrap();
    assert_eq!(restored.binding, state.binding);
    let _ = &f.api;
}
