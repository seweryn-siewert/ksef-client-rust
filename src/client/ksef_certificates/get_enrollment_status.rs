use crate::client::KsefClient;
use crate::client::error::KsefError;
use crate::client::http::{Poll, poll};
use crate::client::ident::IdentifierKind;
use crate::client::param;
use crate::client::routes;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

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
    poll(
        client.poll_policy(),
        "certificate enrollment",
        reference_number,
        || async {
            let parsed: EnrollmentStatusResponse = client
                .send_json(
                    client
                        .api()
                        .get(url.clone())
                        .header("Accept", "application/json")
                        .bearer_auth(access_token),
                )
                .await?;
            Ok(match parsed.status.code {
                100 => Poll::Pending,
                _ => Poll::Done(parsed),
            })
        },
    )
    .await
}
