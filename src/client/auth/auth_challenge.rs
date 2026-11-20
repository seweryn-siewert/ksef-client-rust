use crate::client::KsefClient;
use crate::client::error::KsefError;
use crate::client::routes;
use serde::Deserialize;

#[derive(Debug, Clone)]
pub struct AuthChallenge {
    pub challenge: String,
    pub timestamp: String,
    pub timestamp_ms: i64,
}

#[derive(Deserialize)]
struct AuthChallengeResponse {
    pub challenge: String,
    pub timestamp: String,
    #[serde(rename = "timestampMs")]
    pub timestamp_ms: i64,
}

pub async fn get_auth_challenge(client: &KsefClient) -> Result<AuthChallenge, KsefError> {
    let url = client.api_url(routes::AUTH_CHALLENGE_PATH, &[])?;
    let parsed: AuthChallengeResponse = client
        .send_json(client.api().post(url).header("Accept", "application/json"))
        .await?;

    Ok(AuthChallenge {
        challenge: parsed.challenge,
        timestamp: parsed.timestamp,
        timestamp_ms: parsed.timestamp_ms,
    })
}
