use crate::client::KsefClient;
use crate::client::error::KsefError;
use crate::client::routes;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CertificateLimits {
    pub can_request: bool,
    pub enrollment: LimitDetails,
    pub certificate: LimitDetails,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LimitDetails {
    pub remaining: i32,
    pub limit: i32,
}

pub async fn get_certificates_limits(client: &KsefClient) -> Result<CertificateLimits, KsefError> {
    let url = client.api_url(routes::CERTIFICATES_LIMITS_PATH, &[])?;

    let access_token = client.bearer()?;

    let resp = client
        .send(
            client
                .api()
                .get(url)
                .header("Accept", "application/json")
                .bearer_auth(access_token),
        )
        .await?;

    let parsed: CertificateLimits = client.read_json(resp).await?;
    Ok(parsed)
}
