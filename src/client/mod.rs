use crate::client::auth::get_access_token::AccessTokens;
use crate::client::auth::xades_auth::AuthTokens;

pub use crate::client::error::KsefError;

use crate::client::http::{Limits, PollPolicy, TransportPolicy};
use crate::client::ident::{IdentifierKind, normalize_internal_id, validate};
use crate::client::ksef_tokens::new_ksef_token::KsefToken;
use crate::client::models::{ContextIdentifier, ContextIdentifierType, Environment};
use crate::client::xades::XadesSigner;
use reqwest::{RequestBuilder, Response, Url};
use secrecy::{ExposeSecret, Secret};
use serde::de::DeserializeOwned;
use std::sync::Arc;
use tokio::sync::Semaphore;

pub mod auth;
pub mod batch_session;
pub mod error;
pub mod fetching_invoices;
pub mod get_public_key_certificates;
pub mod http;
pub mod ident;
pub mod ksef_certificates;
pub mod ksef_tokens;
pub mod models;
pub mod online_session;
pub mod peppol;
pub mod permissions;
pub mod qr;
mod routes;
pub mod sessions;
pub mod traits;
pub mod types;
pub mod upo;
pub mod xades;

/// KSeF API client.
///
/// The base URL and the context are fixed when the client is built. Credentials (authentication
/// token, access and refresh tokens, KSeF token) always belong to that base URL and context:
/// changing the context with [`KsefClient::switch_context`] removes them, and there is no way to
/// point an authenticated client at another address.
pub struct KsefClient {
    base_url: Url,
    environment: Option<Environment>,
    context: ContextIdentifier,
    api: reqwest::Client,
    storage: reqwest::Client,
    policy: Arc<TransportPolicy>,
    limits: Limits,
    poll: PollPolicy,
    import_slots: Arc<Semaphore>,
    pub xades: XadesSigner,
    pub(crate) auth_token: AuthTokens,
    pub(crate) access_token: AccessTokens,
    pub(crate) ksef_token: KsefToken,
}

/// Builder of [`KsefClient`].
pub struct KsefClientBuilder {
    base_url: String,
    environment: Option<Environment>,
    context: ContextIdentifier,
    policy: TransportPolicy,
    limits: Limits,
    poll: PollPolicy,
}

impl KsefClientBuilder {
    /// Transport rules (HTTPS, allowed storage hosts, blocking of local networks).
    pub fn transport_policy(mut self, policy: TransportPolicy) -> Self {
        self.policy = policy;
        self
    }

    pub fn limits(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self
    }

    pub fn poll_policy(mut self, poll: PollPolicy) -> Self {
        self.poll = poll;
        self
    }

    pub fn build(self) -> Result<KsefClient, KsefError> {
        let base_url = Url::parse(&self.base_url).map_err(|e| KsefError::UrlRejected {
            context: "base URL",
            reason: e.to_string(),
        })?;
        self.policy.check_base_url(&base_url)?;
        let context = checked_context(self.context)?;
        let policy = Arc::new(self.policy);
        let api = policy.build_api_client()?;
        let storage = policy.build_storage_client()?;
        let import_slots = Arc::new(Semaphore::new(self.limits.concurrent_imports.max(1)));
        Ok(KsefClient {
            base_url,
            environment: self.environment,
            context,
            api,
            storage,
            policy,
            limits: self.limits,
            poll: self.poll,
            import_slots,
            xades: XadesSigner::default(),
            auth_token: AuthTokens::default(),
            access_token: AccessTokens::default(),
            ksef_token: KsefToken::default(),
        })
    }
}

fn checked_context(mut context: ContextIdentifier) -> Result<ContextIdentifier, KsefError> {
    match context.id_type {
        ContextIdentifierType::Nip => {
            validate("context.value", IdentifierKind::Nip, &context.value)?
        }
        ContextIdentifierType::InternalId => {
            context.value = normalize_internal_id("context.value", &context.value)?
        }
        ContextIdentifierType::NipVatUe => {
            validate("context.value", IdentifierKind::Other, &context.value)?;
            if context.value.len() > 64
                || !context
                    .value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'+' || b == b'*')
            {
                return Err(crate::client::ident::InvalidIdentifier::new(
                    "context.value",
                    crate::client::ident::IdentifierProblem::InvalidFormat,
                    &context.value,
                )
                .into());
            }
        }
    }
    Ok(context)
}

/// A path parameter: validated before the URL is built.
pub(crate) struct PathParam<'a> {
    pub field: &'static str,
    pub kind: IdentifierKind,
    pub value: &'a str,
}

pub(crate) fn param<'a>(
    field: &'static str,
    kind: IdentifierKind,
    value: &'a str,
) -> PathParam<'a> {
    PathParam { field, kind, value }
}

impl KsefClient {
    /// Client for one of the KSeF environments with the default (production) transport policy.
    pub fn new(environment: Environment, context: ContextIdentifier) -> Result<Self, KsefError> {
        Self::builder(environment, context).build()
    }

    pub fn builder(environment: Environment, context: ContextIdentifier) -> KsefClientBuilder {
        KsefClientBuilder {
            base_url: environment.base_url().to_string(),
            environment: Some(environment),
            context,
            policy: TransportPolicy::production(),
            limits: Limits::default(),
            poll: PollPolicy::default(),
        }
    }

    /// Builder for a custom base URL (e.g. an API gateway with its own path prefix). HTTPS is
    /// required unless the policy is [`TransportPolicy::local_testing`].
    pub fn builder_with_base(base_url: &str, context: ContextIdentifier) -> KsefClientBuilder {
        KsefClientBuilder {
            base_url: base_url.to_string(),
            environment: None,
            context,
            policy: TransportPolicy::production(),
            limits: Limits::default(),
            poll: PollPolicy::default(),
        }
    }

    pub fn new_with_base(base_url: &str, context: ContextIdentifier) -> Result<Self, KsefError> {
        Self::builder_with_base(base_url, context).build()
    }

    pub fn base_url(&self) -> &str {
        self.base_url.as_str()
    }

    pub fn environment(&self) -> Option<Environment> {
        self.environment
    }

    pub fn context(&self) -> &ContextIdentifier {
        &self.context
    }

    pub fn limits(&self) -> &Limits {
        &self.limits
    }

    pub fn poll_policy(&self) -> PollPolicy {
        self.poll
    }

    pub fn transport_policy(&self) -> &TransportPolicy {
        &self.policy
    }

    /// Changes the context. All credentials of the previous context (authentication token,
    /// access and refresh tokens, loaded KSeF token) are removed; authenticate again afterwards.
    pub fn switch_context(&mut self, context: ContextIdentifier) -> Result<(), KsefError> {
        let context = checked_context(context)?;
        self.clear_credentials();
        self.context = context;
        Ok(())
    }

    /// Removes all credentials from the client.
    pub fn clear_credentials(&mut self) {
        self.auth_token = AuthTokens::default();
        self.access_token = AccessTokens::default();
        self.ksef_token = KsefToken::default();
    }

    pub fn secret_str(secret: &Secret<String>) -> &str {
        secret.expose_secret()
    }

    /// URL of an API route (`/v2/...`). Path parameters (`{}` in the template) are validated and
    /// added as single, encoded path segments.
    pub(crate) fn api_url(
        &self,
        template: &'static str,
        params: &[PathParam<'_>],
    ) -> Result<Url, KsefError> {
        for p in params {
            validate(p.field, p.kind, p.value)?;
        }
        let mut url = self.base_url.clone();
        {
            let mut segments = url
                .path_segments_mut()
                .map_err(|_| KsefError::UrlRejected {
                    context: "base URL",
                    reason: "not a base URL".to_string(),
                })?;
            segments.pop_if_empty();
            let mut params = params.iter();
            for part in template.trim_start_matches('/').split('/') {
                if part == "{}" {
                    let p = params.next().ok_or_else(|| {
                        KsefError::Unexpected("missing path parameter".to_string())
                    })?;
                    segments.push(p.value);
                } else {
                    segments.push(part);
                }
            }
            if params.next().is_some() {
                return Err(KsefError::Unexpected("extra path parameter".to_string()));
            }
        }
        Ok(url)
    }

    /// HTTP client for the KSeF API (no redirects).
    pub(crate) fn api(&self) -> &reqwest::Client {
        &self.api
    }

    /// HTTP client for pre-signed storage URLs (no credentials, URL policy enforced).
    pub(crate) fn storage(&self) -> &reqwest::Client {
        &self.storage
    }

    pub(crate) fn import_slots(&self) -> &Arc<Semaphore> {
        &self.import_slots
    }

    /// Parses and checks a pre-signed storage URL returned by KSeF.
    pub(crate) fn storage_url(&self, url: &str) -> Result<Url, KsefError> {
        let url = Url::parse(url).map_err(|e| KsefError::UrlRejected {
            context: "storage URL",
            reason: e.to_string(),
        })?;
        self.policy.check_storage_url(&url)?;
        Ok(url)
    }

    /// The access token, or an error when the client is not authenticated (checked before any
    /// connection).
    pub(crate) fn bearer(&self) -> Result<&str, KsefError> {
        let token = self.access_token.access_token.expose_secret();
        if token.is_empty() {
            return Err(KsefError::InvalidState(
                "no access token; authenticate first".to_string(),
            ));
        }
        Ok(token)
    }

    /// Sends an API request; a non-2xx response becomes an error with the body read up to the
    /// error-body limit.
    pub(crate) async fn send(&self, request: RequestBuilder) -> Result<Response, KsefError> {
        let resp = request.send().await?;
        let status = resp.status();
        if !status.is_success() {
            let body = http::read_error_body(resp, self.limits.error_body).await;
            return Err(KsefError::from_api_body(status.as_u16(), body));
        }
        Ok(resp)
    }

    /// Sends an API request and decodes the JSON response (size-limited).
    pub(crate) async fn send_json<T: DeserializeOwned>(
        &self,
        request: RequestBuilder,
    ) -> Result<T, KsefError> {
        let resp = self.send(request).await?;
        let bytes = http::read_limited(resp, self.limits.json_response, "JSON response").await?;
        serde_json::from_slice(&bytes).map_err(http::json_error)
    }

    /// Decodes a successful JSON response (size-limited).
    pub(crate) async fn read_json<T: DeserializeOwned>(
        &self,
        resp: Response,
    ) -> Result<T, KsefError> {
        let bytes = http::read_limited(resp, self.limits.json_response, "JSON response").await?;
        serde_json::from_slice(&bytes).map_err(http::json_error)
    }

    /// Sends an API request and ignores the (size-limited) body.
    pub(crate) async fn send_empty(&self, request: RequestBuilder) -> Result<(), KsefError> {
        let resp = self.send(request).await?;
        http::read_limited(resp, self.limits.json_response, "response").await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx(value: &str) -> ContextIdentifier {
        ContextIdentifier {
            id_type: ContextIdentifierType::Nip,
            value: value.to_string(),
        }
    }

    fn client(base: &str) -> KsefClient {
        KsefClient::builder_with_base(base, ctx("6161425044"))
            .transport_policy(TransportPolicy::local_testing())
            .build()
            .unwrap()
    }

    #[test]
    fn urls_are_built_from_segments_with_gateway_prefix() {
        let c = client("https://gw.example.com/ksef/api/");
        let url = c
            .api_url(
                "/v2/sessions/{}/invoices/{}/upo",
                &[
                    param(
                        "session",
                        IdentifierKind::ReferenceNumber,
                        "20251010-SO-1234567890-ABCDEF1234-12",
                    ),
                    param(
                        "invoice",
                        IdentifierKind::ReferenceNumber,
                        "20251010-EE-1234567890-ABCDEF1234-12",
                    ),
                ],
            )
            .unwrap();
        assert_eq!(
            url.as_str(),
            "https://gw.example.com/ksef/api/v2/sessions/20251010-SO-1234567890-ABCDEF1234-12/invoices/20251010-EE-1234567890-ABCDEF1234-12/upo"
        );
        for bad in ["..", "x/../../auth", "%2e%2e", "a?b", "a#b"] {
            assert!(
                c.api_url(
                    "/v2/sessions/{}",
                    &[param("session", IdentifierKind::Other, bad)]
                )
                .is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn context_is_validated_and_internal_id_normalized() {
        assert!(KsefClient::new(Environment::Test, ctx("123456789ą")).is_err());
        assert!(KsefClient::new(Environment::Test, ctx("6161425044</Nip><X>")).is_err());
        let c = KsefClient::new(
            Environment::Test,
            ContextIdentifier {
                id_type: ContextIdentifierType::InternalId,
                value: "616142504400001".to_string(),
            },
        )
        .unwrap();
        assert_eq!(c.context().value, "6161425044-00001");
    }

    #[test]
    fn production_policy_requires_https_base() {
        assert!(
            KsefClient::new_with_base("http://api.example.com/api", ctx("6161425044")).is_err()
        );
        assert!(
            KsefClient::new_with_base("https://api.example.com/api", ctx("6161425044")).is_ok()
        );
    }

    #[test]
    fn switching_context_removes_credentials() {
        let mut c = client("http://127.0.0.1:9");
        c.access_token.access_token = Secret::new("synthetic".to_string());
        c.auth_token.reference_number = "R".to_string();
        c.switch_context(ctx("5261234567")).unwrap();
        assert!(c.bearer().is_err());
        assert!(c.auth_token.reference_number.is_empty());
        assert_eq!(c.context().value, "5261234567");
    }
}
