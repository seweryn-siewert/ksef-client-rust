use crate::client::KsefClient;
use crate::client::error::KsefError;
use crate::client::ident::IdentifierKind;
use crate::client::ksef_tokens::models::DetailedKsefToken;
use crate::client::param;
use crate::client::routes;

pub async fn get_ksef_token_status(
    client: &KsefClient,
    token_reference_number: &str,
) -> Result<DetailedKsefToken, KsefError> {
    let url = client.api_url(
        routes::TOKEN,
        &[param(
            "token_reference_number",
            IdentifierKind::ReferenceNumber,
            token_reference_number,
        )],
    )?;

    client
        .send_json(client.request(reqwest::Method::GET, url)?)
        .await
}
