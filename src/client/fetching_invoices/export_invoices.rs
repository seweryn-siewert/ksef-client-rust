use crate::client::KsefClient;
use crate::client::batch_session::open_batch_session::redact_url;
use crate::client::error::{IntegrityProblem, KnownReferences, KsefError, OperationStage};
use crate::client::fetching_invoices::fetch_invoice_metadata::{InvoiceMetadata, QueryCriteria};
use crate::client::http::{integrity, read_limited};
use crate::client::ident::IdentifierKind;
use crate::client::online_session::encryption::EncryptionData;
use crate::client::traits::*;
use crate::client::types::ReferenceNumber;
use crate::client::{param, routes};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use openssl::symm::{Cipher, decrypt};
use serde::{Deserialize, Serialize};
use std::fmt;
use tokio::time::sleep;
use zeroize::Zeroizing;

#[derive(Debug, Serialize)]
pub struct ExportInvoicesRequest {
    #[serde(rename = "encryption")]
    pub encryption: EncryptionInfo,
    #[serde(rename = "filters")]
    pub filters: QueryCriteria,
}

#[derive(Debug, Serialize)]
pub struct EncryptionInfo {
    #[serde(rename = "encryptedSymmetricKey")]
    pub encrypted_symmetric_key: String,
    #[serde(rename = "initializationVector")]
    pub initialization_vector: String,
}

#[derive(Debug, Deserialize)]
pub struct ExportInvoicesResponse {
    #[serde(rename = "referenceNumber")]
    pub reference_number: ReferenceNumber,
}

/// `InvoiceExportStatusResponse`: `completedDate` and `packageExpirationDate` are fields of the
/// response, not of `status`.
#[derive(Debug, Deserialize, Clone)]
pub struct ExportInvoicesStatusResponse {
    #[serde(rename = "status")]
    pub status: ExportStatus,
    #[serde(rename = "completedDate")]
    pub completed_date: Option<String>,
    #[serde(rename = "packageExpirationDate")]
    pub package_expiration_date: Option<String>,
    #[serde(rename = "package")]
    pub package: Option<ExportPackage>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct ExportStatus {
    #[serde(rename = "code")]
    pub code: i32,
    #[serde(rename = "description")]
    pub description: String,
    #[serde(rename = "details")]
    pub details: Option<Vec<String>>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct ExportPackage {
    #[serde(rename = "invoiceCount")]
    pub invoice_count: i64,
    #[serde(rename = "size")]
    pub size: i64,
    #[serde(rename = "parts")]
    pub parts: Vec<ExportPackagePart>,
    #[serde(rename = "isTruncated")]
    pub is_truncated: bool,
    #[serde(rename = "lastIssueDate")]
    pub last_issue_date: Option<String>,
    #[serde(rename = "lastInvoicingDate")]
    pub last_invoicing_date: Option<String>,
    #[serde(rename = "lastPermanentStorageDate")]
    pub last_permanent_storage_date: Option<String>,
    #[serde(rename = "permanentStorageHwmDate")]
    pub permanent_storage_hwm_date: Option<String>,
}

/// One part of an export package. The download URL is pre-signed; `Debug` hides its query.
#[derive(Deserialize, Clone)]
pub struct ExportPackagePart {
    #[serde(rename = "ordinalNumber")]
    pub ordinal_number: i32,
    #[serde(rename = "partName")]
    pub part_name: String,
    #[serde(rename = "method")]
    pub method: String,
    #[serde(rename = "url")]
    pub url: String,
    #[serde(rename = "partSize")]
    pub part_size: i64,
    #[serde(rename = "partHash")]
    pub part_hash: String,
    #[serde(rename = "encryptedPartSize")]
    pub encrypted_part_size: i64,
    #[serde(rename = "encryptedPartHash")]
    pub encrypted_part_hash: String,
    #[serde(rename = "expirationDate")]
    pub expiration_date: String,
}

impl fmt::Debug for ExportPackagePart {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExportPackagePart")
            .field("ordinal_number", &self.ordinal_number)
            .field("part_name", &self.part_name)
            .field("method", &self.method)
            .field("url", &redact_url(&self.url))
            .field("part_size", &self.part_size)
            .field("encrypted_part_size", &self.encrypted_part_size)
            .field("expiration_date", &self.expiration_date)
            .finish_non_exhaustive()
    }
}

/// A downloaded, verified and decrypted part (a piece of the ZIP archive).
pub struct ExportedPart {
    pub metadata: ExportPackagePart,
    pub content: Vec<u8>,
}

impl fmt::Debug for ExportedPart {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExportedPart")
            .field("metadata", &self.metadata)
            .field("content_len", &self.content.len())
            .finish()
    }
}

/// Result of an export: the final status and the parts in `ordinalNumber` order, each verified
/// (HTTP status, sizes, SHA-256 of ciphertext and plaintext).
#[derive(Debug)]
pub struct ExportResult {
    pub status: ExportInvoicesStatusResponse,
    pub parts: Vec<ExportedPart>,
}

impl ExportResult {
    /// The whole ZIP archive: decrypted parts joined in `ordinalNumber` order.
    pub fn archive(&self) -> Vec<u8> {
        self.parts
            .iter()
            .flat_map(|p| p.content.iter().copied())
            .collect()
    }
}

#[derive(Debug, Deserialize)]
pub struct InvoicePackageMetadata {
    #[serde(rename = "invoices")]
    pub invoices: Vec<InvoiceMetadata>,
}

pub async fn start_export_invoices(
    client: &KsefClient,
    request: ExportInvoicesRequest,
) -> Result<ExportInvoicesResponse, KsefError> {
    let url = client.api_url(routes::INVOICES_EXPORTS_PATH, &[])?;
    let token = client.bearer()?;
    client
        .send_json(
            client
                .api()
                .post(url)
                .header("Accept", "application/json")
                .bearer_auth(token)
                .json(&request),
        )
        .await
}

pub async fn get_export_status(
    client: &KsefClient,
    reference_number: &ReferenceNumber,
) -> Result<ExportInvoicesStatusResponse, KsefError> {
    let url = client.api_url(
        routes::INVOICES_EXPORT,
        &[param(
            "export reference_number",
            IdentifierKind::ReferenceNumber,
            reference_number,
        )],
    )?;
    let token = client.bearer()?;
    client
        .send_json(
            client
                .api()
                .get(url)
                .header("Accept", "application/json")
                .bearer_auth(token),
        )
        .await
}

fn decode_hash(what: &str, b64: &str) -> Result<[u8; 32], KsefError> {
    BASE64
        .decode(b64.trim())
        .ok()
        .and_then(|v| <[u8; 32]>::try_from(v).ok())
        .ok_or_else(|| integrity(what, IntegrityProblem::InvalidMetadata))
}

fn as_size(what: &str, v: i64) -> Result<u64, KsefError> {
    u64::try_from(v).map_err(|_| integrity(what, IntegrityProblem::InvalidMetadata))
}

/// Checks the part list of a package: numbering 1..=n without gaps or duplicates, positive
/// sizes within the limit, total size equal to the package size. Returns the parts sorted by
/// `ordinalNumber`.
pub(crate) fn check_parts(
    package: &ExportPackage,
    part_limit: u64,
) -> Result<Vec<ExportPackagePart>, KsefError> {
    let mut parts = package.parts.clone();
    parts.sort_by_key(|p| p.ordinal_number);
    let mut total: u64 = 0;
    for (i, part) in parts.iter().enumerate() {
        let what = format!("export part {}", part.ordinal_number);
        let expected = i32::try_from(i + 1)
            .map_err(|_| integrity(&what, IntegrityProblem::InvalidPartNumber))?;
        if part.ordinal_number < 1 {
            return Err(integrity(&what, IntegrityProblem::InvalidPartNumber));
        }
        if part.ordinal_number < expected {
            return Err(integrity(
                &what,
                IntegrityProblem::DuplicatePart {
                    ordinal_number: part.ordinal_number as u32,
                },
            ));
        }
        if part.ordinal_number > expected {
            return Err(integrity(
                &what,
                IntegrityProblem::MissingPart {
                    ordinal_number: expected as u32,
                },
            ));
        }
        let size = as_size(&what, part.part_size)?;
        let encrypted = as_size(&what, part.encrypted_part_size)?;
        if size == 0 || encrypted == 0 || size > encrypted {
            return Err(integrity(&what, IntegrityProblem::InvalidMetadata));
        }
        if encrypted > part_limit {
            return Err(KsefError::ResponseTooLarge {
                what: "export part",
                limit: part_limit,
            });
        }
        decode_hash(&what, &part.part_hash)?;
        decode_hash(&what, &part.encrypted_part_hash)?;
        total = total
            .checked_add(size)
            .ok_or_else(|| integrity(&what, IntegrityProblem::InvalidMetadata))?;
    }
    let package_size = as_size("export package", package.size)?;
    if total != package_size {
        return Err(integrity(
            "export package",
            IntegrityProblem::SizeMismatch {
                expected: package_size,
                actual: total,
            },
        ));
    }
    if package.invoice_count < 0 {
        return Err(integrity(
            "export package",
            IntegrityProblem::InvalidMetadata,
        ));
    }
    Ok(parts)
}

/// Downloads one part with the storage client (no credentials, URL policy enforced) and
/// verifies status, size and SHA-256 of the ciphertext, then decrypts it and verifies size and
/// SHA-256 of the plaintext.
async fn download_part(
    client: &KsefClient,
    part: ExportPackagePart,
    key: &Zeroizing<Vec<u8>>,
    iv: &[u8],
) -> Result<ExportedPart, KsefError> {
    let what = format!("export part {}", part.ordinal_number);
    if !part.method.eq_ignore_ascii_case("GET") {
        return Err(KsefError::InvalidResponse(
            "unsupported download method".to_string(),
        ));
    }
    let url = client.storage_url(&part.url)?;
    let encrypted_size = as_size(&what, part.encrypted_part_size)?;
    let resp = client.storage().get(url).send().await?;
    let status = resp.status();
    if !status.is_success() {
        return Err(integrity(
            &what,
            IntegrityProblem::UnexpectedStatus {
                status: status.as_u16(),
            },
        ));
    }
    let header_hash = resp
        .headers()
        .get("x-ms-meta-hash")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let limit = encrypted_size.min(client.limits().export_part);
    let ciphertext = read_limited(resp, limit, "export part")
        .await
        .map_err(|e| match e {
            KsefError::ResponseTooLarge { .. } => integrity(
                &what,
                IntegrityProblem::SizeMismatch {
                    expected: encrypted_size,
                    actual: limit + 1,
                },
            ),
            e => e,
        })?;
    if ciphertext.len() as u64 != encrypted_size {
        return Err(integrity(
            &what,
            IntegrityProblem::SizeMismatch {
                expected: encrypted_size,
                actual: ciphertext.len() as u64,
            },
        ));
    }
    let expected_cipher_hash = decode_hash(&what, &part.encrypted_part_hash)?;
    let expected_plain_hash = decode_hash(&what, &part.part_hash)?;
    let plain_size = as_size(&what, part.part_size)?;
    let key = key.clone();
    let iv = iv.to_vec();
    let check_what = what.clone();
    // Hashing and decryption of up to 50 MB run off the async executor.
    let content = tokio::task::spawn_blocking(move || -> Result<Vec<u8>, KsefError> {
        let what = check_what;
        if openssl::sha::sha256(&ciphertext) != expected_cipher_hash {
            return Err(integrity(&what, IntegrityProblem::HashMismatch));
        }
        if let Some(h) = header_hash
            && decode_hash(&what, &h)? != expected_cipher_hash
        {
            return Err(integrity(&what, IntegrityProblem::HashMismatch));
        }
        let plaintext = decrypt(Cipher::aes_256_cbc(), &key, Some(&iv), &ciphertext)
            .map_err(|_| integrity(&what, IntegrityProblem::Decryption))?;
        if plaintext.len() as u64 != plain_size {
            return Err(integrity(
                &what,
                IntegrityProblem::SizeMismatch {
                    expected: plain_size,
                    actual: plaintext.len() as u64,
                },
            ));
        }
        if openssl::sha::sha256(&plaintext) != expected_plain_hash {
            return Err(integrity(&what, IntegrityProblem::HashMismatch));
        }
        Ok(plaintext)
    })
    .await
    .map_err(|e| KsefError::RuntimeError(format!("verification task: {e}")))??;
    Ok(ExportedPart {
        metadata: part,
        content,
    })
}

/// Downloads and verifies all parts of a finished export. Nothing is returned unless every
/// part passed verification.
pub(crate) async fn download_export_parts(
    client: &KsefClient,
    package: &ExportPackage,
    encryption: &EncryptionData,
) -> Result<Vec<ExportedPart>, KsefError> {
    let parts = check_parts(package, client.limits().export_part)?;
    let mut downloaded = Vec::with_capacity(parts.len());
    for part in parts {
        downloaded.push(
            download_part(
                client,
                part,
                &encryption.symmetric_key,
                &encryption.initialization_vector,
            )
            .await?,
        );
    }
    Ok(downloaded)
}

/// Starts an export, waits for it (client's [`PollPolicy`](crate::client::http::PollPolicy))
/// and downloads the verified parts. Errors carry the stage and the export reference number.
pub async fn export_invoices(
    client: &KsefClient,
    query: QueryCriteria,
) -> Result<ExportResult, KsefError> {
    let _slot = client
        .import_slots()
        .clone()
        .acquire_owned()
        .await
        .map_err(|_| KsefError::RuntimeError("import limiter closed".to_string()))?;

    let encryption_data = client
        .generate_encryption_data()
        .await
        .map_err(|e| e.at(OperationStage::StartExport, KnownReferences::default()))?;

    let request = ExportInvoicesRequest {
        encryption: EncryptionInfo {
            encrypted_symmetric_key: BASE64.encode(&encryption_data.encrypted_symmetric_key),
            initialization_vector: BASE64.encode(&encryption_data.initialization_vector),
        },
        filters: query,
    };

    let reference_number = start_export_invoices(client, request)
        .await
        .map_err(|e| e.at(OperationStage::StartExport, KnownReferences::default()))?
        .reference_number;
    let references = KnownReferences {
        operation_reference_number: Some(reference_number.to_string()),
        ..Default::default()
    };

    let poll = client.poll_policy();
    let start = std::time::Instant::now();
    let mut attempts = 0;
    let status_response = loop {
        attempts += 1;
        let status_response = get_export_status(client, &reference_number)
            .await
            .map_err(|e| e.at(OperationStage::WaitForExport, references.clone()))?;
        match status_response.status.code {
            200 => break status_response,
            100 => {
                if attempts >= poll.max_attempts
                    || start.elapsed() + poll.interval > poll.max_elapsed
                {
                    return Err(KsefError::PollingBudgetExhausted {
                        operation: "export",
                        reference_number: reference_number.to_string(),
                        attempts,
                        elapsed: start.elapsed(),
                    });
                }
                sleep(poll.interval).await;
            }
            code => {
                return Err(KsefError::ApplicationError(
                    code,
                    crate::client::error::sanitize_for_log(
                        &status_response.status.description,
                        512,
                    ),
                )
                .at(OperationStage::WaitForExport, references));
            }
        }
    };

    let package = status_response.package.clone().ok_or_else(|| {
        integrity("export status", IntegrityProblem::InvalidMetadata)
            .at(OperationStage::WaitForExport, references.clone())
    })?;
    let parts = download_export_parts(client, &package, &encryption_data)
        .await
        .map_err(|e| e.at(OperationStage::DownloadExportPart, references))?;
    Ok(ExportResult {
        status: status_response,
        parts,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) fn part(n: i32, size: i64) -> ExportPackagePart {
        ExportPackagePart {
            ordinal_number: n,
            part_name: format!("p{n}"),
            method: "GET".into(),
            url: format!("https://storage.ksef.mf.gov.pl/{n}?sig=secret"),
            part_size: size,
            part_hash: BASE64.encode([0u8; 32]),
            encrypted_part_size: size + 16 - size % 16,
            encrypted_part_hash: BASE64.encode([0u8; 32]),
            expiration_date: "2026-11-20T00:00:00Z".into(),
        }
    }

    fn package(parts: Vec<ExportPackagePart>, size: i64) -> ExportPackage {
        ExportPackage {
            invoice_count: 1,
            size,
            parts,
            is_truncated: false,
            last_issue_date: None,
            last_invoicing_date: None,
            last_permanent_storage_date: None,
            permanent_storage_hwm_date: None,
        }
    }

    #[test]
    fn parts_are_ordered_and_checked() {
        let ok = check_parts(&package(vec![part(2, 10), part(1, 20)], 30), 1 << 20).unwrap();
        assert_eq!(
            ok.iter().map(|p| p.ordinal_number).collect::<Vec<_>>(),
            vec![1, 2]
        );
        let gap = check_parts(&package(vec![part(1, 10), part(3, 10)], 20), 1 << 20);
        assert!(matches!(
            gap,
            Err(KsefError::Integrity {
                problem: IntegrityProblem::MissingPart { ordinal_number: 2 },
                ..
            })
        ));
        let dup = check_parts(&package(vec![part(1, 10), part(1, 10)], 20), 1 << 20);
        assert!(matches!(
            dup,
            Err(KsefError::Integrity {
                problem: IntegrityProblem::DuplicatePart { ordinal_number: 1 },
                ..
            })
        ));
        let size = check_parts(&package(vec![part(1, 10)], 11), 1 << 20);
        assert!(matches!(
            size,
            Err(KsefError::Integrity {
                problem: IntegrityProblem::SizeMismatch { .. },
                ..
            })
        ));
        let too_big = check_parts(&package(vec![part(1, 1000)], 1000), 100);
        assert!(matches!(too_big, Err(KsefError::ResponseTooLarge { .. })));
        let mut zero = part(1, 10);
        zero.part_size = 0;
        assert!(check_parts(&package(vec![zero], 0), 1 << 20).is_err());
        // A valid empty export has no parts.
        assert!(
            check_parts(&package(vec![], 0), 1 << 20)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn signed_urls_are_redacted_in_debug() {
        let shown = format!("{:?}", part(1, 10));
        assert!(!shown.contains("sig=secret"), "{shown}");
        assert!(
            shown.contains("storage.ksef.mf.gov.pl/1?[redacted]"),
            "{shown}"
        );
    }
}
