use crate::client::ident::InvalidIdentifier;
use serde::Deserialize;
use std::fmt;
use std::time::Duration;
use thiserror::Error;

/// Longest excerpt of a response body shown by `Display`/`Debug` of an error.
pub const ERROR_EXCERPT_CHARS: usize = 512;

#[derive(Debug, Clone, Deserialize)]
pub struct KsefApiException {
    pub exception: KsefException,
}

#[derive(Debug, Clone, Deserialize)]
pub struct KsefException {
    #[serde(rename = "serviceCtx")]
    pub service_ctx: String,
    #[serde(rename = "serviceCode")]
    pub service_code: String,
    #[serde(rename = "serviceName")]
    pub service_name: String,
    pub timestamp: String,
    #[serde(rename = "referenceNumber")]
    pub reference_number: Option<String>,
    #[serde(rename = "exceptionDetailList")]
    pub exception_detail_list: Vec<KsefExceptionDetail>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct KsefExceptionDetail {
    #[serde(rename = "exceptionCode")]
    pub exception_code: i32,
    #[serde(rename = "exceptionDescription")]
    pub exception_description: String,
}

/// Body of an error response, read with a size limit.
///
/// `Display` and `Debug` show only a sanitized excerpt: control characters (including CR and LF)
/// are escaped and the text is cut to [`ERROR_EXCERPT_CHARS`] characters, so a server cannot
/// inject log lines or flood logs. The bytes as received (up to the read limit) are available
/// only through the explicit [`ErrorBody::raw_bytes`] accessor.
#[derive(Clone)]
pub struct ErrorBody {
    raw: Vec<u8>,
    truncated: bool,
}

impl ErrorBody {
    pub(crate) fn new(raw: Vec<u8>, truncated: bool) -> Self {
        Self { raw, truncated }
    }

    /// Body bytes as received, at most the configured error-body limit. For diagnostics only:
    /// the content comes from the server and is not sanitized.
    pub fn raw_bytes(&self) -> &[u8] {
        &self.raw
    }

    /// Whether the body was longer than the read limit.
    pub fn is_truncated(&self) -> bool {
        self.truncated
    }

    /// Sanitized excerpt (escaped control characters, at most [`ERROR_EXCERPT_CHARS`] chars).
    pub fn excerpt(&self) -> String {
        sanitize_for_log(&String::from_utf8_lossy(&self.raw), ERROR_EXCERPT_CHARS)
    }
}

impl fmt::Display for ErrorBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.excerpt())?;
        if self.truncated {
            f.write_str(" [body truncated]")?;
        }
        Ok(())
    }
}

impl fmt::Debug for ErrorBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ErrorBody")
            .field("excerpt", &self.excerpt())
            .field("len", &self.raw.len())
            .field("truncated", &self.truncated)
            .finish()
    }
}

/// Escapes control characters (CR, LF, ESC, ...) and cuts the text to `max_chars` characters.
pub(crate) fn sanitize_for_log(text: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for (count, c) in text.chars().enumerate() {
        if count == max_chars {
            out.push_str("...");
            break;
        }
        if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}' | '\u{200e}' | '\u{200f}') {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    out
}

/// Step of a multi-request operation at which an error occurred.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum OperationStage {
    OpenOnlineSession,
    SendInvoice,
    CloseOnlineSession,
    OpenBatchSession,
    UploadBatchPart,
    CloseBatchSession,
    SubmitPermissionOperation,
    WaitForPermissionOperation,
    StartExport,
    WaitForExport,
    DownloadExportPart,
}

impl fmt::Display for OperationStage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::OpenOnlineSession => "opening the online session",
            Self::SendInvoice => "sending the invoice",
            Self::CloseOnlineSession => "closing the online session",
            Self::OpenBatchSession => "opening the batch session",
            Self::UploadBatchPart => "uploading a batch part",
            Self::CloseBatchSession => "closing the batch session",
            Self::SubmitPermissionOperation => "submitting the permission operation",
            Self::WaitForPermissionOperation => "waiting for the permission operation",
            Self::StartExport => "starting the export",
            Self::WaitForExport => "waiting for the export",
            Self::DownloadExportPart => "downloading an export part",
        };
        f.write_str(s)
    }
}

/// Reference numbers known when an operation failed, for reconciliation: with them the caller
/// can check the state in KSeF and continue from the failed stage instead of starting over (and
/// e.g. sending the same invoice twice).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KnownReferences {
    pub session_reference_number: Option<String>,
    pub invoice_reference_number: Option<String>,
    pub operation_reference_number: Option<String>,
    /// Batch parts uploaded successfully before the error (ordinal numbers).
    pub uploaded_parts: Vec<u32>,
}

impl fmt::Display for KnownReferences {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let items: Vec<String> = [
            ("session", &self.session_reference_number),
            ("invoice", &self.invoice_reference_number),
            ("operation", &self.operation_reference_number),
        ]
        .into_iter()
        .filter_map(|(name, v)| v.as_ref().map(|v| format!("{name} {v}")))
        .collect();
        if items.is_empty() {
            f.write_str("none")
        } else {
            f.write_str(&items.join(", "))
        }
    }
}

/// Problem found while verifying downloaded data.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum IntegrityProblem {
    HashMismatch,
    SizeMismatch { expected: u64, actual: u64 },
    MissingPart { ordinal_number: u32 },
    DuplicatePart { ordinal_number: u32 },
    InvalidPartNumber,
    UnexpectedStatus { status: u16 },
    MissingMetadata,
    DuplicateEntry,
    MissingInvoice,
    UnexpectedEntry,
    InvoiceCountMismatch { expected: u64, actual: u64 },
    InvalidMetadata,
    InvalidDate,
    NoProgress,
    InvalidArchive,
    Decryption,
}

impl fmt::Display for IntegrityProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HashMismatch => f.write_str("SHA-256 mismatch"),
            Self::SizeMismatch { expected, actual } => {
                write!(f, "size {actual} instead of {expected} bytes")
            }
            Self::MissingPart { ordinal_number } => write!(f, "missing part {ordinal_number}"),
            Self::DuplicatePart { ordinal_number } => write!(f, "duplicate part {ordinal_number}"),
            Self::InvalidPartNumber => f.write_str("invalid part number"),
            Self::UnexpectedStatus { status } => write!(f, "HTTP status {status}"),
            Self::MissingMetadata => f.write_str("missing _metadata.json"),
            Self::DuplicateEntry => f.write_str("duplicate archive entry"),
            Self::MissingInvoice => f.write_str("invoice listed in metadata is missing"),
            Self::UnexpectedEntry => f.write_str("unexpected archive entry"),
            Self::InvoiceCountMismatch { expected, actual } => {
                write!(f, "{actual} invoices instead of {expected}")
            }
            Self::InvalidMetadata => f.write_str("invalid metadata"),
            Self::InvalidDate => f.write_str("invalid date"),
            Self::NoProgress => f.write_str("continuation point did not advance"),
            Self::InvalidArchive => f.write_str("invalid archive"),
            Self::Decryption => f.write_str("decryption failed"),
        }
    }
}

#[derive(Error, Debug)]
#[non_exhaustive]
pub enum KsefError {
    /// Transport error. The URL is removed (signed storage URLs carry credentials).
    #[error("HTTP request error: {0}")]
    RequestError(reqwest::Error),

    #[error("API error: HTTP {0} - {1:?}")]
    ApiError(u16, Box<KsefApiException>),

    /// Error response that is not a KSeF exception document. `Display` shows a sanitized
    /// excerpt only.
    #[error("API error (raw): HTTP {0} - {1}")]
    ApiErrorRaw(u16, ErrorBody),

    #[error("JSON processing error: {0}")]
    JsonError(#[from] serde_json::Error),

    #[error("OpenSSL error: {0}")]
    OpenSslError(#[from] openssl::error::ErrorStack),

    #[error("IO error: {0}")]
    IoError(#[from] std::io::Error),

    #[error("Request timed out")]
    TimeoutError,

    #[error("Runtime initialization error: {0}")]
    RuntimeError(String),

    #[error("Invalid response: {0}")]
    InvalidResponse(String),

    #[error("Application error: Code {0} - {1}")]
    ApplicationError(i32, String),

    #[error("Unexpected error: {0}")]
    Unexpected(String),

    /// An identifier was rejected before any request was made.
    #[error("{0}")]
    InvalidIdentifier(#[from] InvalidIdentifier),

    /// A URL (base URL, storage URL or redirect target) was rejected by the transport policy.
    #[error("URL rejected ({context}): {reason}")]
    UrlRejected {
        context: &'static str,
        reason: String,
    },

    /// A response was larger than the configured limit.
    #[error("{what} exceeds the limit of {limit} bytes")]
    ResponseTooLarge { what: &'static str, limit: u64 },

    /// Downloaded data failed verification.
    #[error("integrity check failed for {what}: {problem}")]
    Integrity {
        what: String,
        problem: IntegrityProblem,
    },

    /// A permission operation finished with a status other than success. The parameters are not
    /// changed and the operation is not resubmitted automatically.
    #[error("permission operation {reference_number} failed: status {code} - {description}")]
    PermissionOperationFailed {
        reference_number: String,
        code: i32,
        description: String,
    },

    /// Polling ran out of attempts or time. The operation may still finish in KSeF.
    #[error("{operation} {reference_number} not finished after {attempts} attempts in {elapsed:?}")]
    PollingBudgetExhausted {
        operation: &'static str,
        reference_number: String,
        attempts: u32,
        elapsed: Duration,
    },

    /// Error in a multi-step operation, with the stage and the reference numbers known so far.
    #[error("error while {stage} (known references: {references}): {source}")]
    Operation {
        stage: OperationStage,
        references: KnownReferences,
        #[source]
        source: Box<KsefError>,
    },

    /// Client state does not allow the call (e.g. incremental-fetch state of another context).
    #[error("invalid state: {0}")]
    InvalidState(String),
}

impl From<reqwest::Error> for KsefError {
    fn from(e: reqwest::Error) -> Self {
        KsefError::RequestError(e.without_url())
    }
}

impl KsefError {
    /// Builds an API error from a status and a body (already read with a limit).
    pub fn from_api_response(code: u16, body: impl Into<Vec<u8>>) -> Self {
        Self::from_api_body(code, ErrorBody::new(body.into(), false))
    }

    pub(crate) fn from_api_body(code: u16, body: ErrorBody) -> Self {
        match serde_json::from_slice::<KsefApiException>(body.raw_bytes()) {
            Ok(api_exception) if !body.is_truncated() => {
                KsefError::ApiError(code, Box::new(sanitize_exception(api_exception)))
            }
            _ => KsefError::ApiErrorRaw(code, body),
        }
    }

    pub(crate) fn at(self, stage: OperationStage, references: KnownReferences) -> Self {
        KsefError::Operation {
            stage,
            references,
            source: Box::new(self),
        }
    }

    pub fn is_api_error(&self) -> bool {
        matches!(
            self.root(),
            KsefError::ApiError(_, _) | KsefError::ApiErrorRaw(_, _)
        )
    }

    /// The underlying error of an [`KsefError::Operation`] (or `self`).
    pub fn root(&self) -> &KsefError {
        match self {
            KsefError::Operation { source, .. } => source.root(),
            other => other,
        }
    }

    /// Stage and known references, when the error comes from a multi-step operation.
    pub fn reconciliation(&self) -> Option<(OperationStage, &KnownReferences)> {
        match self {
            KsefError::Operation {
                stage, references, ..
            } => Some((*stage, references)),
            _ => None,
        }
    }

    pub fn status_code(&self) -> Option<u16> {
        match self.root() {
            KsefError::ApiError(code, _) => Some(*code),
            KsefError::ApiErrorRaw(code, _) => Some(*code),
            _ => None,
        }
    }

    pub fn api_exception(&self) -> Option<&KsefApiException> {
        match self.root() {
            KsefError::ApiError(_, ex) => Some(ex.as_ref()),
            _ => None,
        }
    }

    pub fn has_exception_code(&self, code: i32) -> bool {
        if let KsefError::ApiError(_, api_ex) = self.root() {
            api_ex
                .exception
                .exception_detail_list
                .iter()
                .any(|detail| detail.exception_code == code)
        } else {
            false
        }
    }
}

fn sanitize_exception(mut ex: KsefApiException) -> KsefApiException {
    let s = |v: &mut String| *v = sanitize_for_log(v, ERROR_EXCERPT_CHARS);
    s(&mut ex.exception.service_ctx);
    s(&mut ex.exception.service_code);
    s(&mut ex.exception.service_name);
    s(&mut ex.exception.timestamp);
    if let Some(r) = ex.exception.reference_number.as_mut() {
        s(r);
    }
    ex.exception.exception_detail_list.truncate(32);
    for d in &mut ex.exception.exception_detail_list {
        s(&mut d.exception_description);
    }
    ex
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_body_is_sanitized_and_bounded_in_display_and_debug() {
        let body = format!("line1\r\nFAKE LOG LINE\u{1b}[31m{}", "x".repeat(5000));
        let err = KsefError::from_api_response(500, body.clone());
        for shown in [err.to_string(), format!("{err:?}")] {
            assert!(!shown.contains('\r'), "{shown}");
            assert!(!shown.contains('\n'), "{shown}");
            assert!(!shown.contains('\u{1b}'), "{shown}");
            assert!(shown.len() < 1200, "{} chars", shown.len());
        }
        match err {
            KsefError::ApiErrorRaw(_, b) => assert_eq!(b.raw_bytes(), body.as_bytes()),
            _ => panic!("raw"),
        }
    }

    #[test]
    fn exception_document_fields_are_sanitized() {
        let body = r#"{"exception":{"serviceCtx":"a\r\nb","serviceCode":"c","serviceName":"n",
            "timestamp":"t","referenceNumber":null,
            "exceptionDetailList":[{"exceptionCode":21405,"exceptionDescription":"x\ny"}]}}"#;
        let err = KsefError::from_api_response(400, body);
        assert!(err.has_exception_code(21405));
        let shown = err.to_string();
        assert!(
            !shown.contains("a\r\nb") && !shown.contains("x\ny"),
            "{shown}"
        );
    }

    #[test]
    fn operation_errors_expose_stage_and_references() {
        let refs = KnownReferences {
            session_reference_number: Some("S".into()),
            invoice_reference_number: Some("I".into()),
            ..Default::default()
        };
        let err = KsefError::from_api_response(500, "boom")
            .at(OperationStage::CloseOnlineSession, refs.clone());
        let (stage, known) = err.reconciliation().unwrap();
        assert_eq!(stage, OperationStage::CloseOnlineSession);
        assert_eq!(known, &refs);
        assert_eq!(err.status_code(), Some(500));
        assert!(err.to_string().contains("session S, invoice I"));
    }
}
