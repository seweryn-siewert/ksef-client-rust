use crate::client::KsefClient;
use crate::client::error::KsefError;
use crate::client::ident::IdentifierKind;
use crate::client::param;
use crate::client::routes;
use crate::client::types::ReferenceNumber;

pub async fn close_online_session(
    client: &KsefClient,
    session_reference_number: &ReferenceNumber,
) -> Result<(), KsefError> {
    let url = client.api_url(
        routes::SESSION_ONLINE_CLOSE,
        &[param(
            "session_reference_number",
            IdentifierKind::ReferenceNumber,
            session_reference_number,
        )],
    )?;

    let access_token = client.bearer()?;

    client
        .send_empty(
            client
                .api()
                .post(url)
                .header("Accept", "application/json")
                .bearer_auth(access_token),
        )
        .await
}
