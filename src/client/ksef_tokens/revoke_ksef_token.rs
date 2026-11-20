use crate::client::KsefClient;
use crate::client::error::KsefError;
use crate::client::ident::IdentifierKind;
use crate::client::param;
use crate::client::routes;

pub async fn revoke_ksef_token(
    client: &KsefClient,
    token_reference_number: &str,
) -> Result<(), KsefError> {
    let url = client.api_url(
        routes::TOKEN,
        &[param(
            "token_reference_number",
            IdentifierKind::ReferenceNumber,
            token_reference_number,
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
