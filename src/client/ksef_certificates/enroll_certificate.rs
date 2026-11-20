use crate::client::KsefClient;
use crate::client::error::KsefError;
use crate::client::routes;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnrollCertificateRequest {
    pub certificate_name: String,
    pub certificate_type: CertificateType,
    pub csr: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub valid_from: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum CertificateType {
    Authentication,
    Offline,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnrollCertificateResponse {
    pub reference_number: String,
    pub timestamp: DateTime<Utc>,
}

pub async fn enroll_certificate(
    client: &KsefClient,
    request: EnrollCertificateRequest,
) -> Result<EnrollCertificateResponse, KsefError> {
    let url = client.api_url(routes::CERTIFICATES_ENROLLMENT_PATH, &[])?;

    let access_token = client.bearer()?;

    let resp = client
        .send(
            client
                .api()
                .post(url)
                .header("Accept", "application/json")
                .header("Content-Type", "application/json")
                .bearer_auth(access_token)
                .json(&request),
        )
        .await?;

    let parsed: EnrollCertificateResponse = client.read_json(resp).await?;
    Ok(parsed)
}
