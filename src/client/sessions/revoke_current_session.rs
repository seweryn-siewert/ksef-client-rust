use crate::client::KsefClient;
use crate::client::error::KsefError;
use crate::client::routes;

pub async fn revoke_current_session(client: &KsefClient) -> Result<(), KsefError> {
    let url = client.api_url(routes::AUTH_SESSIONS_CURRENT_PATH, &[])?;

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
