use crate::client::KsefClient;
use crate::client::error::KsefError;
use crate::client::ident::IdentifierKind;
use crate::client::param;
use crate::client::routes;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tokio::time::sleep;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnrollmentStatusResponse {
    pub request_date: DateTime<Utc>,
    pub status: EnrollmentStatus,
    pub certificate_serial_number: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnrollmentStatus {
    pub code: i32,
    pub description: String,
    pub details: Option<Vec<String>>,
}

pub async fn get_enrollment_status(
    client: &KsefClient,
    reference_number: &str,
) -> Result<EnrollmentStatusResponse, KsefError> {
    let url = client.api_url(
        routes::CERTIFICATE_ENROLLMENT,
        &[param(
            "reference_number",
            IdentifierKind::ReferenceNumber,
            reference_number,
        )],
    )?;

    let access_token = client.bearer()?;
    let poll = client.poll_policy();
    let start = std::time::Instant::now();
    let mut attempts = 0u32;

    loop {
        attempts += 1;

        let resp = client
            .send(
                client
                    .api()
                    .get(url.clone())
                    .header("Accept", "application/json")
                    .bearer_auth(access_token),
            )
            .await?;

        let parsed: EnrollmentStatusResponse = client.read_json(resp).await?;

        if parsed.status.code == 100 {
            if attempts >= poll.max_attempts || start.elapsed() + poll.interval > poll.max_elapsed {
                return Err(KsefError::PollingBudgetExhausted {
                    operation: "certificate enrollment",
                    reference_number: reference_number.to_string(),
                    attempts,
                    elapsed: start.elapsed(),
                });
            }
            sleep(poll.interval).await;
            continue;
        }

        return Ok(parsed);
    }
}
