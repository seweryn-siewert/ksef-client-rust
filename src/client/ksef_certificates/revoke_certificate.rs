use crate::client::KsefClient;
use crate::client::error::KsefError;
use crate::client::ident::IdentifierKind;
use crate::client::param;
use crate::client::routes;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RevokeCertificateRequest {
    pub revocation_reason: RevocationReason,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum RevocationReason {
    Unspecified,
    Superseded,
    KeyCompromise,
}

pub async fn revoke_certificate(
    client: &KsefClient,
    serial_number: &str,
    reason: RevocationReason,
) -> Result<(), KsefError> {
    let url = client.api_url(
        routes::CERTIFICATE_REVOKE,
        &[param(
            "certificate_serial_number",
            IdentifierKind::CertificateSerialNumber,
            serial_number,
        )],
    )?;

    let request = RevokeCertificateRequest {
        revocation_reason: reason,
    };

    client
        .send_empty(
            client
                .request(reqwest::Method::POST, url)?
                .header("Content-Type", "application/json")
                .json(&request),
        )
        .await
}
