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

    let access_token = client.bearer()?;

    client
        .send_empty(
            client
                .api()
                .delete(url)
                .header("Accept", "application/json")
                .bearer_auth(access_token),
        )
        .await
}
