use crate::client::KsefClient;
use crate::client::error::{KsefError, sanitize_for_log};
use crate::client::http::{Poll, poll};
use crate::client::ident::IdentifierKind;
use crate::client::traits::*;
use crate::client::{param, routes};
use secrecy::ExposeSecret;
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
    let shared: &KsefClient = client;
    let token = shared.auth_token.authentication_token.expose_secret();
    poll(
        shared.poll_policy(),
        "authentication",
        &reference,
        || async {
            let parsed: StatusResponse = shared
                .send_json(
                    shared
                        .api()
                        .get(url.clone())
                        .header("Accept", "application/json")
                        .bearer_auth(token),
                )
                .await?;
            match parsed.status.code {
                100 => Ok(Poll::Pending),
                200 => Ok(Poll::Done(())),
                code => Err(KsefError::ApplicationError(
                    code,
                    sanitize_for_log(&parsed.status.description, 512),
                )),
            }
        },
    )
    .await?;
    client.get_access_token().await?;
    Ok(true)
}
