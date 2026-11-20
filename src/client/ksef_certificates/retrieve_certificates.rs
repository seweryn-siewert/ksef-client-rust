use crate::client::KsefClient;
use crate::client::error::KsefError;
use crate::client::ksef_certificates::enroll_certificate::CertificateType;
use crate::client::routes;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RetrieveCertificatesRequest {
    pub certificate_serial_numbers: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RetrieveCertificatesResponse {
    pub certificates: Vec<RetrieveCertificatesListItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RetrieveCertificatesListItem {
    pub certificate: String,
    pub certificate_name: String,
    pub certificate_serial_number: String,
    pub certificate_type: CertificateType,
}

pub async fn retrieve_certificates(
    client: &KsefClient,
    serial_numbers: Vec<String>,
) -> Result<Vec<RetrieveCertificatesListItem>, KsefError> {
    let url = client.api_url(routes::CERTIFICATES_RETRIEVE_PATH, &[])?;
    let request = RetrieveCertificatesRequest {
        certificate_serial_numbers: serial_numbers,
    };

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

    let parsed: RetrieveCertificatesResponse = client.read_json(resp).await?;
    Ok(parsed.certificates)
}
