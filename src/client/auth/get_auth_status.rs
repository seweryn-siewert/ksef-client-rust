use crate::client::KsefClient;
use crate::client::error::{ERROR_EXCERPT_CHARS, KsefError, sanitize_for_log};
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
    /// What exactly was wrong (e.g. with the certificate); absent or null when not given.
    details: Option<Vec<String>>,
}

impl StatusObject {
    /// Error for a final status other than success: description and details, sanitized.
    fn into_error(self) -> KsefError {
        let details = self.details.unwrap_or_default().join("; ");
        let text = if details.is_empty() {
            self.description
        } else {
            format!("{} ({details})", self.description)
        };
        KsefError::ApplicationError(self.code, sanitize_for_log(&text, ERROR_EXCERPT_CHARS))
    }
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
                _ => Err(parsed.status.into_error()),
            }
        },
    )
    .await?;
    client.get_access_token().await?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(status: serde_json::Value) -> String {
        let parsed: StatusResponse =
            serde_json::from_value(serde_json::json!({ "status": status })).unwrap();
        parsed.status.into_error().to_string()
    }

    #[test]
    fn failed_login_reports_the_details_from_ksef() {
        assert_eq!(
            message(serde_json::json!({
                "code": 460,
                "description": "Certificate error",
                "details": ["Invalid certificate chain", "Second reason"]
            })),
            "Application error: Code 460 - Certificate error (Invalid certificate chain; Second reason)"
        );
    }

    #[test]
    fn details_are_optional_and_sanitized() {
        for status in [
            serde_json::json!({"code": 450, "description": "Bad token"}),
            serde_json::json!({"code": 450, "description": "Bad token", "details": null}),
            serde_json::json!({"code": 450, "description": "Bad token", "details": []}),
        ] {
            assert_eq!(message(status), "Application error: Code 450 - Bad token");
        }
        let long = message(serde_json::json!({
            "code": 460, "description": "x", "details": ["a\nb", "y".repeat(5000)]
        }));
        assert!(long.contains("a\\nb") && !long.contains('\n'), "{long}");
        assert!(
            long.chars().count() < ERROR_EXCERPT_CHARS + 60,
            "{}",
            long.len()
        );
    }
}
