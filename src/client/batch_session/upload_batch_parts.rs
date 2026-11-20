use crate::client::KsefClient;
use crate::client::batch_session::open_batch_session::OpenBatchSessionResponse;
use crate::client::batch_session::zip::EncryptedBatchPart;
use crate::client::error::{KnownReferences, KsefError, OperationStage};
use reqwest::Method;
use reqwest::header::{HeaderName, HeaderValue};

/// Headers a storage manifest may not set: they would carry credentials or change routing.
const FORBIDDEN_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
];

/// Uploads the encrypted parts to the pre-signed URLs of the batch session.
///
/// The uploads use the separate storage client: no API token, cookies or default headers are
/// sent, and every URL (and redirect target) must pass the transport policy. Only `PUT` (or the
/// method KSeF names, if it is `PUT`/`POST`) is used. On error the result carries the session
/// reference number and the parts uploaded so far.
pub async fn upload_batch_parts(
    client: &KsefClient,
    session_response: &OpenBatchSessionResponse,
    parts: &[EncryptedBatchPart],
) -> Result<(), KsefError> {
    let mut references = KnownReferences {
        session_reference_number: Some(session_response.reference_number.clone()),
        ..Default::default()
    };
    // Validate the whole manifest before the first upload.
    let mut prepared = Vec::with_capacity(session_response.part_upload_requests.len());
    for request in &session_response.part_upload_requests {
        let fail = |e: KsefError| e.at(OperationStage::UploadBatchPart, references.clone());
        let part = parts
            .iter()
            .find(|p| p.ordinal_number == request.ordinal_number)
            .ok_or_else(|| {
                fail(KsefError::InvalidResponse(format!(
                    "no encrypted part for ordinal number {}",
                    request.ordinal_number
                )))
            })?;
        let method = match request.method.to_ascii_uppercase().as_str() {
            "PUT" => Method::PUT,
            "POST" => Method::POST,
            _ => {
                return Err(fail(KsefError::InvalidResponse(
                    "unsupported upload method".to_string(),
                )));
            }
        };
        let url = client.storage_url(&request.url).map_err(fail)?;
        let mut headers = Vec::with_capacity(request.headers.len());
        for (key, value) in &request.headers {
            let name = HeaderName::from_bytes(key.as_bytes()).map_err(|_| {
                fail(KsefError::InvalidResponse(
                    "invalid header name".to_string(),
                ))
            })?;
            if FORBIDDEN_HEADERS.contains(&name.as_str()) || name.as_str().starts_with("proxy-") {
                return Err(fail(KsefError::InvalidResponse(format!(
                    "header {} not allowed in an upload manifest",
                    name.as_str()
                ))));
            }
            let value = HeaderValue::from_str(value).map_err(|_| {
                fail(KsefError::InvalidResponse(
                    "invalid header value".to_string(),
                ))
            })?;
            headers.push((name, value));
        }
        prepared.push((request.ordinal_number, method, url, headers, part));
    }

    for (ordinal, method, url, headers, part) in prepared {
        let mut builder = client
            .storage()
            .request(method, url)
            .body(part.content.clone());
        for (name, value) in headers {
            builder = builder.header(name, value);
        }
        let result: Result<(), KsefError> = async {
            let resp = builder.send().await?;
            let status = resp.status();
            if !status.is_success() {
                let body =
                    crate::client::http::read_error_body(resp, client.limits().error_body).await;
                return Err(KsefError::from_api_body(status.as_u16(), body));
            }
            Ok(())
        }
        .await;
        result.map_err(|e| e.at(OperationStage::UploadBatchPart, references.clone()))?;
        references
            .uploaded_parts
            .push(u32::try_from(ordinal).unwrap_or(u32::MAX));
    }

    Ok(())
}
