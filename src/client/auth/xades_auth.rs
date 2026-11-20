use crate::client::KsefClient;
use crate::client::error::KsefError;
use crate::client::models::Environment;
use crate::client::routes;
use secrecy::Secret;
use serde::Deserialize;

#[derive(Debug, Deserialize, Clone)]
pub struct AuthTokens {
    pub authentication_token: Secret<String>,
    pub reference_number: String,
}

impl Default for AuthTokens {
    fn default() -> Self {
        Self {
            authentication_token: Secret::new(String::new()),
            reference_number: String::new(),
        }
    }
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

/// The `verifyCertificateChain` parameter of `/auth/xades-signature`.
///
/// Per the KSeF API it *forces* chain-trust and revocation (OCSP/CRL) checks on environments that
/// accept self-generated certificates (TEST, DEMO). PRODUCTION always verifies the chain, so the
/// parameter is not sent there.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CertificateChainVerification {
    /// TEST and DEMO: `false` (self-signed test certificates are accepted); PRODUCTION and a
    /// custom base URL: parameter not sent (the server's own policy applies).
    #[default]
    EnvironmentDefault,
    /// Send `true`: on TEST/DEMO the chain and revocation status are checked as on PRODUCTION.
    Verify,
    /// Send `false`. Has no effect on PRODUCTION.
    Skip,
}

impl CertificateChainVerification {
    pub(crate) fn query_value(self, environment: Option<Environment>) -> Option<&'static str> {
        match self {
            Self::Verify => Some("true"),
            Self::Skip => Some("false"),
            Self::EnvironmentDefault => match environment {
                Some(Environment::Test) | Some(Environment::Demo) => Some("false"),
                _ => None,
            },
        }
    }
}

pub async fn submit_xades_auth_request(
    client: &KsefClient,
    signed_xml: String,
    chain: CertificateChainVerification,
) -> Result<AuthTokens, KsefError> {
    let url = client.api_url(routes::AUTH_XADES_SIGANTURE_PATH, &[])?;
    let mut request = client
        .api()
        .post(url)
        .header("Content-Type", "application/xml")
        .header("Accept", "application/json");
    if let Some(value) = chain.query_value(client.environment) {
        request = request.query(&[("verifyCertificateChain", value)]);
    }
    let parsed: AuthResponse = client.send_json(request.body(signed_xml)).await?;

    Ok(AuthTokens {
        authentication_token: Secret::new(parsed.authentication_token.token),
        reference_number: parsed.reference_number,
    })
}

pub async fn submit_xades_auth_request_and_load(
    client: &mut KsefClient,
    signed_xml: String,
    chain: CertificateChainVerification,
) -> Result<(), KsefError> {
    let tokens = submit_xades_auth_request(client, signed_xml, chain).await?;
    client.auth_token = tokens;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chain_verification_follows_environment() {
        use CertificateChainVerification::*;
        assert_eq!(
            EnvironmentDefault.query_value(Some(Environment::Prod)),
            None
        );
        assert_eq!(
            EnvironmentDefault.query_value(Some(Environment::Test)),
            Some("false")
        );
        assert_eq!(
            EnvironmentDefault.query_value(Some(Environment::Demo)),
            Some("false")
        );
        assert_eq!(EnvironmentDefault.query_value(None), None);
        assert_eq!(Skip.query_value(Some(Environment::Prod)), Some("false"));
        assert_eq!(Verify.query_value(Some(Environment::Test)), Some("true"));
    }
}
