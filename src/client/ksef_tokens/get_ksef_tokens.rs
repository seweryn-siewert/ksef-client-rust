use crate::client::KsefClient;
use crate::client::error::KsefError;
use crate::client::ksef_tokens::models::{DetailedKsefToken, QueryTokensResponse};
use crate::client::routes;

pub async fn get_ksef_tokens(client: &KsefClient) -> Result<Vec<DetailedKsefToken>, KsefError> {
    let url = client.api_url(routes::TOKENS_PATH, &[])?;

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

    let parsed: QueryTokensResponse = client.read_json(resp).await?;
    Ok(parsed.tokens)
}
