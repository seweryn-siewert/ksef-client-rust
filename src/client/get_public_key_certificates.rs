use crate::client::KsefClient;
use crate::client::error::KsefError;
use crate::client::routes;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublicKeyCertificate {
    pub certificate: String,
    #[serde(rename = "validFrom")]
    pub valid_from: DateTime<Utc>,
    #[serde(rename = "validTo")]
    pub valid_to: DateTime<Utc>,
    pub usage: Vec<PublicKeyCertificateUsage>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum PublicKeyCertificateUsage {
    KsefTokenEncryption,
    SymmetricKeyEncryption,
}

pub async fn get_public_key_certificates(
    client: &KsefClient,
) -> Result<Vec<PublicKeyCertificate>, KsefError> {
    let url = client.api_url(routes::PUBLIC_KEYS_PATH, &[])?;
    client
        .send_json(client.api().get(url).header("Accept", "application/json"))
        .await
}

/// Chooses the KSeF public-key certificate for `usage` that is valid at `now`. When several
/// qualify, the one that became valid most recently wins (KSeF publishes the next key before the
/// current one expires). Certificates for other usages, expired or not yet valid ones are never
/// used, and the validity in the DER certificate itself must agree with the listing.
pub fn select_certificate(
    certificates: &[PublicKeyCertificate],
    usage: PublicKeyCertificateUsage,
    now: DateTime<Utc>,
) -> Result<openssl::x509::X509, KsefError> {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    let mut candidates: Vec<&PublicKeyCertificate> = certificates
        .iter()
        .filter(|c| c.usage.contains(&usage) && c.valid_from <= now && now < c.valid_to)
        .collect();
    candidates.sort_by_key(|c| std::cmp::Reverse(c.valid_from));
    for c in candidates {
        let Ok(der) = STANDARD.decode(&c.certificate) else {
            continue;
        };
        let Ok(x509) = openssl::x509::X509::from_der(&der) else {
            continue;
        };
        let now_asn1 = openssl::asn1::Asn1Time::from_unix(now.timestamp())?;
        if x509.not_before() <= now_asn1 && now_asn1 < x509.not_after() {
            return Ok(x509);
        }
    }
    Err(KsefError::InvalidResponse(format!(
        "no valid KSeF public-key certificate for {usage:?}"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use openssl::{
        asn1::Asn1Time, hash::MessageDigest, pkey::PKey, rsa::Rsa, x509::X509Builder,
        x509::X509NameBuilder,
    };

    fn cert(cn: &str, from: i64, to: i64) -> String {
        let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", cn).unwrap();
        let name = name.build();
        let mut b = X509Builder::new().unwrap();
        b.set_subject_name(&name).unwrap();
        b.set_issuer_name(&name).unwrap();
        b.set_pubkey(&key).unwrap();
        b.set_not_before(&Asn1Time::from_unix(from).unwrap())
            .unwrap();
        b.set_not_after(&Asn1Time::from_unix(to).unwrap()).unwrap();
        b.sign(&key, MessageDigest::sha256()).unwrap();
        STANDARD.encode(b.build().to_der().unwrap())
    }

    fn entry(
        cn: &str,
        from: i64,
        to: i64,
        usage: PublicKeyCertificateUsage,
    ) -> PublicKeyCertificate {
        PublicKeyCertificate {
            certificate: cert(cn, from, to),
            valid_from: DateTime::from_timestamp(from, 0).unwrap(),
            valid_to: DateTime::from_timestamp(to, 0).unwrap(),
            usage: vec![usage],
        }
    }

    fn cn(x: &openssl::x509::X509) -> String {
        x.subject_name()
            .entries()
            .next()
            .unwrap()
            .data()
            .as_slice()
            .to_vec()
            .into_iter()
            .map(char::from)
            .collect()
    }

    #[test]
    fn selects_by_usage_and_validity_not_position() {
        use PublicKeyCertificateUsage::*;
        let now = 2_000_000_000;
        let list = vec![
            entry("token", now - 100, now + 100, KsefTokenEncryption),
            entry("expired", now - 200, now - 100, SymmetricKeyEncryption),
            entry("future", now + 100, now + 200, SymmetricKeyEncryption),
            entry("old", now - 300, now + 300, SymmetricKeyEncryption),
            entry("current", now - 50, now + 300, SymmetricKeyEncryption),
        ];
        let now = DateTime::from_timestamp(now, 0).unwrap();
        assert_eq!(
            cn(&select_certificate(&list, SymmetricKeyEncryption, now).unwrap()),
            "current"
        );
        assert_eq!(
            cn(&select_certificate(&list, KsefTokenEncryption, now).unwrap()),
            "token"
        );
        assert!(select_certificate(&list[1..3], SymmetricKeyEncryption, now).is_err());
    }
}
