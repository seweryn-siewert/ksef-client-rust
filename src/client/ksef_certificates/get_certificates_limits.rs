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

    client
        .send_json(client.request(reqwest::Method::GET, url)?)
        .await
}
