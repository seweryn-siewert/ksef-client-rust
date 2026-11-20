use crate::client::KsefClient;
use crate::client::error::KsefError;
use crate::client::ident::IdentifierKind;
use crate::client::param;
use crate::client::routes;

pub async fn close_batch_session(
    client: &KsefClient,
    reference_number: &str,
) -> Result<(), KsefError> {
    let url = client.api_url(
        routes::SESSION_BATCH_CLOSE,
        &[param(
            "reference_number",
            IdentifierKind::ReferenceNumber,
            reference_number,
        )],
    )?;

    let token = client.bearer()?;

    client
        .send_empty(
            client
                .api()
                .post(url)
                .header("Accept", "application/json")
                .bearer_auth(token),
        )
        .await
}
