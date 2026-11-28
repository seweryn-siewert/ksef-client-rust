use crate::client::KsefClient;
use crate::client::error::{KnownReferences, KsefError, OperationStage, sanitize_for_log};
use crate::client::http::{Poll, poll};
use crate::client::ident::IdentifierKind;
use crate::client::{param, routes};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Status of a permission operation (`PermissionsOperationStatusResponse`:
/// `{"status": {"code", "description", "details"}}`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OperationStatusResponse {
    pub raw: Value,
    #[serde(skip)]
    pub code: Option<i32>,
    #[serde(skip)]
    pub message: Option<String>,
    #[serde(skip)]
    pub details: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct StatusEnvelope {
    status: StatusInfo,
}

#[derive(Deserialize)]
struct StatusInfo {
    code: i32,
    description: Option<String>,
    details: Option<Vec<String>>,
}

impl OperationStatusResponse {
    pub fn status_code(&self) -> Option<i32> {
        self.code
    }

    pub fn status_message(&self) -> Option<String> {
        self.message.clone()
    }

    pub fn status_details(&self) -> Option<Vec<String>> {
        self.details.clone()
    }

    pub fn from_value(raw: Value) -> Self {
        let status = serde_json::from_value::<StatusEnvelope>(raw.clone())
            .ok()
            .map(|e| e.status);
        OperationStatusResponse {
            code: status.as_ref().map(|s| s.code),
            message: status.as_ref().and_then(|s| s.description.clone()),
            details: status.and_then(|s| s.details),
            raw,
        }
    }
}

pub async fn get_operation_status(
    client: &KsefClient,
    reference_number: &str,
) -> Result<OperationStatusResponse, KsefError> {
    let url = client.api_url(
        routes::PERMISSIONS_OPERATION,
        &[param(
            "operation reference_number",
            IdentifierKind::ReferenceNumber,
            reference_number,
        )],
    )?;
    let token = client.bearer()?;
    let parsed_value: Value = client
        .send_json(
            client
                .api()
                .get(url)
                .header("Accept", "application/json")
                .bearer_auth(token),
        )
        .await?;
    Ok(OperationStatusResponse::from_value(parsed_value))
}

fn describe(status: &OperationStatusResponse) -> String {
    sanitize_for_log(
        &status
            .status_message()
            .unwrap_or_else(|| "no description".to_string()),
        512,
    )
}

/// Waits for a permission operation within the client's
/// [`PollPolicy`](crate::client::http::PollPolicy).
///
/// * status 200 → `Ok`;
/// * any other final status (e.g. 410 "identifiers incompatible") →
///   [`KsefError::PermissionOperationFailed`] with the reference number. The request is never
///   changed or resubmitted automatically — retrying with other parameters would grant a
///   different (possibly broader) permission than the caller asked for;
/// * budget exhausted while still 100 → [`KsefError::PollingBudgetExhausted`];
/// * a transport/API error while waiting → [`KsefError::Operation`] at stage
///   `WaitForPermissionOperation` with the operation reference number, so the caller can check
///   the status later.
pub async fn wait_for_operation(
    client: &KsefClient,
    reference_number: &str,
) -> Result<OperationStatusResponse, KsefError> {
    let references = KnownReferences {
        operation_reference_number: Some(reference_number.to_string()),
        ..Default::default()
    };
    let wait = |e: KsefError| match e {
        e @ KsefError::InvalidIdentifier(_) => e,
        e => e.at(
            OperationStage::WaitForPermissionOperation,
            references.clone(),
        ),
    };
    poll(
        client.poll_policy(),
        "permission operation",
        reference_number,
        || async {
            let status = get_operation_status(client, reference_number)
                .await
                .map_err(wait)?;
            match status.status_code() {
                Some(200) => Ok(Poll::Done(status)),
                Some(100) => Ok(Poll::Pending),
                Some(code) => Err(KsefError::PermissionOperationFailed {
                    reference_number: reference_number.to_string(),
                    code,
                    description: describe(&status),
                }),
                None => Err(wait(KsefError::InvalidResponse(
                    "operation status without a status code".to_string(),
                ))),
            }
        },
    )
    .await
}

/// Handles the response of a permission grant/revoke request (`{"referenceNumber"}`) by waiting
/// for the operation.
pub async fn process_status_response(
    client: &KsefClient,
    response_body: Value,
) -> Result<OperationStatusResponse, KsefError> {
    let reference_number = response_body
        .get("referenceNumber")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            KsefError::InvalidResponse("operation response without a reference number".to_string())
        })?;
    wait_for_operation(client, reference_number).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_follows_the_contract() {
        let s = OperationStatusResponse::from_value(serde_json::json!({
            "status": {"code": 410, "description": "niezgodne", "details": ["a"]}
        }));
        assert_eq!(s.status_code(), Some(410));
        assert_eq!(s.status_message().as_deref(), Some("niezgodne"));
        assert_eq!(s.status_details(), Some(vec!["a".to_string()]));
        // Other shapes are not guessed at.
        let s = OperationStatusResponse::from_value(serde_json::json!({"code": 200}));
        assert_eq!(s.status_code(), None);
    }
}
