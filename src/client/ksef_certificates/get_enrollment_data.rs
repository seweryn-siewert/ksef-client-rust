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

    let parsed: EnrollmentData = client.read_json(resp).await?;
    Ok(parsed)
}
