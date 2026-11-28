use crate::client::KsefClient;
use crate::client::error::KsefError;
use crate::client::ident::IdentifierKind;
use crate::client::param;
use crate::client::routes;

pub async fn revoke_session(client: &KsefClient, reference_number: &str) -> Result<(), KsefError> {
    let url = client.api_url(
        routes::AUTH_SESSION,
        &[param(
            "reference_number",
            IdentifierKind::ReferenceNumber,
            reference_number,
        )],
    )?;

    client
        .send_empty(client.request(reqwest::Method::DELETE, url)?)
        .await
}
