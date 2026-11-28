use crate::client::KsefClient;
use crate::client::error::KsefError;
use crate::client::routes;

pub async fn revoke_current_session(client: &KsefClient) -> Result<(), KsefError> {
    let url = client.api_url(routes::AUTH_SESSIONS_CURRENT_PATH, &[])?;

    client
        .send_empty(client.request(reqwest::Method::DELETE, url)?)
        .await
}
