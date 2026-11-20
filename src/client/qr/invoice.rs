use crate::client::KsefClient;
use crate::client::error::KsefError;
use crate::client::ident::{IdentifierKind, IdentifierProblem, InvalidIdentifier, validate};
use crate::prelude::Environment;
use reqwest::Url;

pub(crate) fn qr_host(client: &KsefClient) -> &'static str {
    match client.environment() {
        Some(Environment::Test) => "https://qr-test.ksef.mf.gov.pl",
        Some(Environment::Demo) => "https://qr-demo.ksef.mf.gov.pl",
        Some(Environment::Prod) => "https://qr.ksef.mf.gov.pl",
        None => "https://qr-test.ksef.mf.gov.pl",
    }
}

/// SHA-256 in Base64URL without padding (43 characters); standard Base64 input is converted.
pub(crate) fn normalize_hash(field: &'static str, input: &str) -> Result<String, KsefError> {
    let hash: String = input
        .trim()
        .chars()
        .filter(|c| *c != '=')
        .map(|c| match c {
            '+' => '-',
            '/' => '_',
            other => other,
        })
        .collect();
    if hash.len() != 43
        || !hash
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(InvalidIdentifier::new(field, IdentifierProblem::InvalidFormat, input).into());
    }
    Ok(hash)
}

/// URL from validated segments (each added as one encoded path segment).
pub(crate) fn qr_url(host: &str, segments: &[&str]) -> Result<Url, KsefError> {
    let mut url = Url::parse(host).map_err(|e| KsefError::UrlRejected {
        context: "QR host",
        reason: e.to_string(),
    })?;
    url.path_segments_mut()
        .map_err(|_| KsefError::Unexpected("QR host is not a base URL".to_string()))?
        .pop_if_empty()
        .extend(segments);
    Ok(url)
}

/// KOD I: `https://qr[-env].ksef.mf.gov.pl/invoice/{nip}/{dd-mm-rrrr}/{hash}`. All inputs are
/// validated (NIP, date format, 43-character Base64URL hash).
pub fn build_invoice_verification_url(
    client: &KsefClient,
    seller_nip: &str,
    issue_date_ddmmrrrr: &str,
    invoice_hash_b64url: &str,
) -> Result<String, KsefError> {
    let nip = seller_nip.trim();
    validate("seller_nip", IdentifierKind::Nip, nip)?;
    let date = issue_date_ddmmrrrr.trim();
    let b = date.as_bytes();
    let date_ok = b.len() == 10
        && b[2] == b'-'
        && b[5] == b'-'
        && b.iter()
            .enumerate()
            .all(|(i, c)| i == 2 || i == 5 || c.is_ascii_digit());
    if !date_ok {
        return Err(InvalidIdentifier::new(
            "issue_date_ddmmrrrr",
            IdentifierProblem::InvalidFormat,
            issue_date_ddmmrrrr,
        )
        .into());
    }
    let hash = normalize_hash("invoice_hash", invoice_hash_b64url)?;
    Ok(qr_url(qr_host(client), &["invoice", nip, date, &hash])?.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prelude::{ContextIdentifier, ContextIdentifierType};

    #[test]
    fn test_normalize_hash_and_build_url_test_env() {
        let context = ContextIdentifier {
            id_type: ContextIdentifierType::Nip,
            value: "1111111111".to_string(),
        };
        let client = KsefClient::new(Environment::Test, context).unwrap();

        let input_hash = "UtQp9Gpc51y+u3xApZjIjgkpZ01js/J8KflSPW8WzIE==";
        let url = build_invoice_verification_url(&client, "1111111111", "01-02-2026", input_hash)
            .unwrap();

        let expected_hash = "UtQp9Gpc51y-u3xApZjIjgkpZ01js_J8KflSPW8WzIE";
        let expected = format!(
            "https://qr-test.ksef.mf.gov.pl/invoice/1111111111/01-02-2026/{}",
            expected_hash
        );
        assert_eq!(url, expected);
    }

    #[test]
    fn test_build_url_prod_env_and_trim_inputs() {
        let context = ContextIdentifier {
            id_type: ContextIdentifierType::Nip,
            value: "2222222222".to_string(),
        };
        let client = KsefClient::new(Environment::Prod, context).unwrap();

        let input_hash = "UtQp9Gpc51y-u3xApZjIjgkpZ01js_J8KflSPW8WzIE";
        let url =
            build_invoice_verification_url(&client, " 3333333333 ", " 02-03-2024 ", input_hash)
                .unwrap();

        let expected =
            format!("https://qr.ksef.mf.gov.pl/invoice/3333333333/02-03-2024/{input_hash}");
        assert_eq!(url, expected);
    }

    #[test]
    fn invalid_segments_are_rejected() {
        let context = ContextIdentifier {
            id_type: ContextIdentifierType::Nip,
            value: "2222222222".to_string(),
        };
        let client = KsefClient::new(Environment::Prod, context).unwrap();
        let hash = "UtQp9Gpc51y-u3xApZjIjgkpZ01js_J8KflSPW8WzIE";
        assert!(build_invoice_verification_url(&client, "33/../1", "02-03-2024", hash).is_err());
        assert!(
            build_invoice_verification_url(&client, "3333333333", "02-03-2024/x", hash).is_err()
        );
        assert!(
            build_invoice_verification_url(&client, "3333333333", "02-03-2024", "a/../b").is_err()
        );
    }
}
