use crate::client::KsefClient;
use crate::client::error::{KsefError, sanitize_for_log};
use crate::client::ident::IdentifierKind;
use crate::client::traits::*;
use crate::client::{param, routes};
use serde::Deserialize;

#[derive(Deserialize)]
struct StatusResponse {
    status: StatusObject,
}

#[derive(Deserialize)]
struct StatusObject {
    code: i32,
    description: String,
}

/// Polls the status of the current authentication operation within the client's
/// [`PollPolicy`](crate::client::http::PollPolicy); on success redeems the access token.
pub async fn get_auth_status(client: &mut KsefClient) -> Result<bool, KsefError> {
    let reference = client.auth_token.reference_number.clone();
    let url = client.api_url(
        routes::AUTH_STATUS,
        &[param(
            "authentication reference_number",
            IdentifierKind::ReferenceNumber,
            &reference,
        )],
    )?;
    let poll = client.poll_policy();
    let start = std::time::Instant::now();
    let mut attempts = 0;
    loop {
        attempts += 1;
        let parsed: StatusResponse = client
            .send_json(
                client
                    .api()
                    .get(url.clone())
                    .header("Accept", "application/json")
                    .bearer_auth(KsefClient::secret_str(
                        &client.auth_token.authentication_token,
                    )),
            )
            .await?;

        match parsed.status.code {
            100 => {
                if attempts >= poll.max_attempts
                    || start.elapsed() + poll.interval > poll.max_elapsed
                {
                    return Err(KsefError::PollingBudgetExhausted {
                        operation: "authentication",
                        reference_number: reference,
                        attempts,
                        elapsed: start.elapsed(),
                    });
                }
                tokio::time::sleep(poll.interval).await;
            }
            200 => {
                client.get_access_token().await?;
                return Ok(true);
            }
            code => {
                return Err(KsefError::ApplicationError(
                    code,
                    sanitize_for_log(&parsed.status.description, 512),
                ));
            }
        }
    }
}
