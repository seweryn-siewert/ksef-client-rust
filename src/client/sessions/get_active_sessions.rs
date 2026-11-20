use crate::client::KsefClient;
use crate::client::KsefError;
use crate::client::routes;
use chrono::{DateTime, Utc};
use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Session {
    pub start_date: DateTime<Utc>,
    pub authentication_method: AuthenticationMethod,
    pub status: SessionStatus,
    pub is_token_redeemed: Option<bool>,
    pub last_token_refresh_date: Option<DateTime<Utc>>,
    pub refresh_token_valid_until: Option<DateTime<Utc>>,
    pub reference_number: String,
    pub is_current: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionStatus {
    pub code: i32,
    pub description: String,
    pub details: Option<Vec<String>>,
}

#[derive(Debug, Clone, Deserialize)]
pub enum AuthenticationMethod {
    Token,
    TrustedProfile,
    InternalCertificate,
    QualifiedSignature,
    QualifiedSeal,
    PersonalSignature,
    PeppolSignature,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QuerySessionsResponse {
    pub continuation_token: Option<String>,
    pub items: Vec<Session>,
}

pub async fn get_active_sessions(
    client: &KsefClient,
    continuation_token: Option<&str>,
) -> Result<QuerySessionsResponse, KsefError> {
    let url = client.api_url(routes::AUTH_SESSIONS_PATH, &[])?;

    let access_token = client.bearer()?;

    let mut req = client
        .api()
        .get(url)
        .header("Accept", "application/json")
        .bearer_auth(access_token);

    if let Some(token) = continuation_token {
        req = req.header("x-continuation-token", token);
    }

    let resp = client.send(req).await?;

    let parsed: QuerySessionsResponse = client.read_json(resp).await?;
    Ok(parsed)
}
