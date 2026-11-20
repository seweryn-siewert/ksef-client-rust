use crate::client::KsefClient;
use crate::client::error::KsefError;
use crate::client::error::{KnownReferences, OperationStage, sanitize_for_log};
use crate::client::ident::IdentifierKind;
use crate::client::param;
use crate::client::routes;
use serde::{Deserialize, Serialize};
use serde_json::Value;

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
        let (code, message, details) = parse_operation_fields(&raw);
        OperationStatusResponse {
            raw,
            code,
            message,
            details,
        }
    }
}

fn parse_operation_fields(v: &Value) -> (Option<i32>, Option<String>, Option<Vec<String>>) {
    fn value_to_i32(v: &Value) -> Option<i32> {
        if let Some(n) = v.as_i64() {
            return Some(n as i32);
        }
        if let Some(s) = v.as_str()
            && let Ok(n) = s.parse::<i32>()
        {
            return Some(n);
        }
        None
    }

    let mut code: Option<i32> = None;
    let mut message: Option<String> = None;
    let mut details: Option<Vec<String>> = None;

    match v {
        Value::Number(_) | Value::String(_) => {
            code = value_to_i32(v);
        }
        Value::Object(map) => {
            if let Some(val) = map.get("code").or_else(|| map.get("status")) {
                if let Some(n) = value_to_i32(val) {
                    code = Some(n);
                } else if let Value::Object(nested) = val
                    && let Some(v2) = nested.get("code").or_else(|| nested.get("status"))
                    && let Some(n) = value_to_i32(v2)
                {
                    code = Some(n);
                }
            }
            if code.is_none()
                && let Some(Value::Object(status_obj)) = map.get("status")
                && let Some(v2) = status_obj.get("code").or_else(|| status_obj.get("status"))
                && let Some(n) = value_to_i32(v2)
            {
                code = Some(n);
            }

            if let Some(Value::String(s)) = map.get("description").or_else(|| map.get("message")) {
                message = Some(s.clone());
            } else if let Some(Value::Array(arr)) = map.get("details") {
                let mut collected = Vec::new();
                for item in arr.iter() {
                    if let Some(s) = item.as_str() {
                        collected.push(s.to_string());
                    } else if let Some(obj) = item.as_object()
                        && let Some(Value::String(s)) =
                            obj.get("description").or_else(|| obj.get("message"))
                    {
                        collected.push(s.clone());
                    }
                }
                if !collected.is_empty() {
                    message = message.or_else(|| collected.first().cloned());
                    details = Some(collected);
                }
            } else if let Some(Value::String(s)) = map.get("message") {
                message = Some(s.clone());
            }
        }
        _ => {}
    }

    (code, message, details)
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

/// Waits for a permission operation with at most `max_attempts` status queries and the
/// client's time budget ([`PollPolicy::max_elapsed`](crate::client::http::PollPolicy)).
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
pub async fn poll_operation_status(
    client: &KsefClient,
    reference_number: &str,
    max_attempts: usize,
    delay_ms: u64,
) -> Result<OperationStatusResponse, KsefError> {
    let poll = client.poll_policy();
    let max_attempts = u32::try_from(max_attempts.max(1)).unwrap_or(u32::MAX);
    let delay = std::time::Duration::from_millis(delay_ms);
    let start = std::time::Instant::now();
    let references = KnownReferences {
        operation_reference_number: Some(reference_number.to_string()),
        ..Default::default()
    };
    let mut attempts = 0;
    loop {
        attempts += 1;
        let status = get_operation_status(client, reference_number)
            .await
            .map_err(|e| match e {
                e @ KsefError::InvalidIdentifier(_) => e,
                e => e.at(
                    OperationStage::WaitForPermissionOperation,
                    references.clone(),
                ),
            })?;
        match status.status_code() {
            Some(200) => return Ok(status),
            Some(100) => {}
            Some(code) => {
                return Err(KsefError::PermissionOperationFailed {
                    reference_number: reference_number.to_string(),
                    code,
                    description: describe(&status),
                });
            }
            None => {
                return Err(KsefError::InvalidResponse(
                    "operation status without a status code".to_string(),
                )
                .at(OperationStage::WaitForPermissionOperation, references));
            }
        }
        if attempts >= max_attempts || start.elapsed() + delay > poll.max_elapsed {
            return Err(KsefError::PollingBudgetExhausted {
                operation: "permission operation",
                reference_number: reference_number.to_string(),
                attempts,
                elapsed: start.elapsed(),
            });
        }
        tokio::time::sleep(delay).await;
    }
}

/// Waits for a permission operation using the client's [`PollPolicy`](crate::client::http::PollPolicy).
pub async fn wait_for_operation(
    client: &KsefClient,
    reference_number: &str,
) -> Result<OperationStatusResponse, KsefError> {
    let poll = client.poll_policy();
    poll_operation_status(
        client,
        reference_number,
        poll.max_attempts as usize,
        poll.interval.as_millis() as u64,
    )
    .await
}

/// Handles the response of a permission grant/revoke request: waits for the operation when the
/// response carries a reference number.
pub async fn process_status_response(
    client: &KsefClient,
    response_body: Value,
) -> Result<OperationStatusResponse, KsefError> {
    let reference = response_body
        .get("referenceNumber")
        .and_then(|v| v.as_str().map(|s| s.to_string()));

    if let Some(reference_number) = reference {
        wait_for_operation(client, &reference_number).await
    } else {
        let op = OperationStatusResponse::from_value(response_body);
        match op.status_code() {
            Some(200) => Ok(op),
            Some(code) => Err(KsefError::ApplicationError(code, describe(&op))),
            None => Err(KsefError::InvalidResponse(
                "operation response without a reference number or status".to_string(),
            )),
        }
    }
}
