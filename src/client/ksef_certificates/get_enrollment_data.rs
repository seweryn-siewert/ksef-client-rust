use crate::client::KsefClient;
use crate::client::error::KsefError;
use crate::client::routes;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnrollmentData {
    pub common_name: String,
    pub country_name: String,
    pub given_name: Option<String>,
    pub surname: Option<String>,
    pub serial_number: Option<String>,
    pub unique_identifier: Option<String>,
    pub organization_name: Option<String>,
    pub organization_identifier: Option<String>,
}

pub async fn get_enrollment_data(client: &KsefClient) -> Result<EnrollmentData, KsefError> {
    let url = client.api_url(routes::CERTIFICATES_ENROLLMENT_DATA_PATH, &[])?;

    client
        .send_json(client.request(reqwest::Method::GET, url)?)
        .await
}
