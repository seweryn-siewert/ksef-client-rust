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

    let parsed: DetailedKsefToken = client.read_json(resp).await?;
    Ok(parsed)
}
