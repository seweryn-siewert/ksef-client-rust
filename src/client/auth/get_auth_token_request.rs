use crate::auth::AuthTokenRequest;
use crate::auth::AuthTokenRequestBuilder;
use crate::auth::SubjectIdentifierType;
use crate::client::KsefClient;
use crate::client::error::KsefError;
use crate::client::traits::*;

pub async fn get_auth_token_request(
    client: &KsefClient,
    subject_type: SubjectIdentifierType,
) -> Result<AuthTokenRequest, KsefError> {
    let challenge = client.get_auth_challenge().await?.challenge;
    AuthTokenRequestBuilder::new()
        .with_challenge(&challenge)
        .with_context(client.context.id_type.clone(), &client.context.value)
        .with_subject_type(subject_type)
        .build()
        .map_err(|e| {
            KsefError::ApplicationError(0, format!("Unable to build AuthTokenRequest: {e}"))
        })
}
