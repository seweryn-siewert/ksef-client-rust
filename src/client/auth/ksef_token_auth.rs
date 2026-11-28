use crate::client::KsefClient;
use crate::client::auth::xades_auth::AuthTokens;
use crate::client::error::KsefError;
use crate::client::get_public_key_certificates::{PublicKeyCertificateUsage, select_certificate};
use crate::client::routes;
use crate::client::traits::*;
use crate::prelude::ContextIdentifierType;
use base64::{Engine as _, engine::general_purpose};
use openssl::md::Md;
use openssl::pkey::{PKey, Public};
use openssl::rsa::Padding;
use secrecy::ExposeSecret;
use secrecy::Secret;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct KsefTokenAuthRequest {
    challenge: String,
    context_identifier: KsefTokenContextIdentifier,
    encrypted_token: String,
}

#[derive(Serialize)]
struct KsefTokenContextIdentifier {
    #[serde(rename = "type")]
    id_type: String,
    value: String,
}

#[derive(Deserialize)]
struct AuthResponse {
    #[serde(rename = "referenceNumber")]
    reference_number: String,
    #[serde(rename = "authenticationToken")]
    authentication_token: TokenObject,
}

#[derive(Deserialize)]
struct TokenObject {
    token: String,
}

pub async fn submit_ksef_token_auth_request(
    client: &mut KsefClient,
) -> Result<AuthTokens, KsefError> {
    // The KSeF token belongs to one context; it is never used for another one.
    if let Some(token_type) = &client.ksef_token.context_type
        && *token_type != client.context.id_type
    {
        return Err(KsefError::InvalidState(
            "the loaded KSeF token belongs to a different context type".to_string(),
        ));
    }
    if let Some(token_value) = &client.ksef_token.context_value
        && *token_value != client.context.value
    {
        return Err(KsefError::InvalidState(
            "the loaded KSeF token belongs to a different context".to_string(),
        ));
    }
    if client.ksef_token.token.expose_secret().is_empty() {
        return Err(KsefError::InvalidState("no KSeF token loaded".to_string()));
    }

    let challenge = client.get_auth_challenge().await?;
    let certificates = client.get_public_key_certificates().await?;
    let certificate = select_certificate(
        &certificates,
        PublicKeyCertificateUsage::KsefTokenEncryption,
        chrono::Utc::now(),
    )?;
    let public_key = certificate.public_key()?;
    let encrypted_token = encrypt_token(
        client.ksef_token.token.expose_secret(),
        challenge.timestamp_ms,
        &public_key,
    )?;

    let context_type_str = match client.context.id_type {
        ContextIdentifierType::Nip => "Nip",
        ContextIdentifierType::InternalId => "InternalId",
        ContextIdentifierType::NipVatUe => "NipVatUe",
    };

    let request_body = KsefTokenAuthRequest {
        challenge: challenge.challenge,
        context_identifier: KsefTokenContextIdentifier {
            id_type: context_type_str.to_string(),
            value: client.context.value.clone(),
        },
        encrypted_token,
    };
    let url = client.api_url(routes::AUTH_KSEF_TOKEN_PATH, &[])?;
    let parsed: AuthResponse = client
        .send_json(
            client
                .api()
                .post(url)
                .header("Accept", "application/json")
                .json(&request_body),
        )
        .await?;
    let tokens = AuthTokens {
        authentication_token: Secret::new(parsed.authentication_token.token),
        reference_number: parsed.reference_number,
    };

    client.auth_token = tokens.clone();

    Ok(tokens)
}

/// RSA-OAEP (SHA-256) encryption of `token|timestampMs`. The plaintext buffer is zeroed.
fn encrypt_token(
    token: &str,
    timestamp_ms: i64,
    public_key: &PKey<Public>,
) -> Result<String, openssl::error::ErrorStack> {
    let plaintext = Zeroizing::new(format!("{}|{}", token, timestamp_ms).into_bytes());

    let mut ctx = openssl::pkey_ctx::PkeyCtx::new(public_key)?;
    ctx.encrypt_init()?;
    ctx.set_rsa_padding(Padding::PKCS1_OAEP)?;
    ctx.set_rsa_oaep_md(Md::sha256())?;
    ctx.set_rsa_mgf1_md(Md::sha256())?;

    let mut output = vec![];
    ctx.encrypt_to_vec(&plaintext, &mut output)?;

    Ok(general_purpose::STANDARD.encode(output))
}
