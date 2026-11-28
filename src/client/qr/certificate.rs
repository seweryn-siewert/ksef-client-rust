use crate::client::KsefClient;
use crate::client::error::KsefError;
use crate::client::ident::{IdentifierKind, IdentifierProblem, InvalidIdentifier, validate};
use crate::client::qr::invoice::{normalize_hash, qr_host, qr_url};
use base64::{Engine as _, engine::general_purpose};
use openssl::ecdsa::EcdsaSig;
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::rsa::Padding;
use openssl::sign::RsaPssSaltlen;
use openssl::sign::Signer;

/// Signs `data` for KOD II: ECDSA P-256 / SHA-256 as `r || s` (32 + 32 bytes, IEEE P1363) or
/// RSASSA-PSS (SHA-256, MGF1-SHA-256, salt 32) with an RSA key of at least 2048 bits. Other
/// curves and key types are rejected before signing; `r` and `s` are checked to fit 32 bytes
/// (never truncated).
pub fn sign_kod2(pkey: &PKey<Private>, data: &[u8]) -> Result<Vec<u8>, KsefError> {
    match pkey.id() {
        openssl::pkey::Id::RSA => {
            if pkey.bits() < 2048 {
                return Err(KsefError::ApplicationError(
                    0,
                    "RSA key shorter than 2048 bits".to_string(),
                ));
            }
            let mut signer = Signer::new(MessageDigest::sha256(), pkey)?;
            signer.set_rsa_padding(Padding::PKCS1_PSS)?;
            signer.set_rsa_mgf1_md(MessageDigest::sha256())?;
            signer.set_rsa_pss_saltlen(RsaPssSaltlen::custom(32))?;
            signer.update(data)?;
            Ok(signer.sign_to_vec()?)
        }
        openssl::pkey::Id::EC => {
            let ec = pkey.ec_key()?;
            if ec.group().curve_name() != Some(Nid::X9_62_PRIME256V1) {
                return Err(KsefError::ApplicationError(
                    0,
                    "EC key is not on curve P-256".to_string(),
                ));
            }
            let mut signer = Signer::new(MessageDigest::sha256(), pkey)?;
            signer.update(data)?;
            let sig = EcdsaSig::from_der(&signer.sign_to_vec()?)?;
            if sig.r().num_bytes() > 32 || sig.s().num_bytes() > 32 {
                return Err(KsefError::ApplicationError(
                    0,
                    "ECDSA signature component wider than 32 bytes".to_string(),
                ));
            }
            let mut raw = sig.r().to_vec_padded(32)?;
            raw.extend(sig.s().to_vec_padded(32)?);
            Ok(raw)
        }
        other => Err(KsefError::ApplicationError(
            0,
            format!("Unsupported key type for signing: {:?}", other),
        )),
    }
}

/// KOD II: `https://qr[-env].ksef.mf.gov.pl/certificate/{type}/{value}/{nip}/{serial}/{hash}`
/// plus the signature of the link (without `https://`) when a key is given.
pub fn build_certificate_verification_url(
    client: &KsefClient,
    context_id_type: &str,
    context_id_value: &str,
    seller_nip: &str,
    cert_serial: &str,
    invoice_hash_b64url: &str,
    private_key_pem_opt: Option<&str>,
) -> Result<String, KsefError> {
    let ctx_type = context_id_type.trim();
    let ctx_value = context_id_value.trim();
    let nip = seller_nip.trim();
    let cert = cert_serial.trim();
    let value_kind = match ctx_type {
        "Nip" => IdentifierKind::Nip,
        "InternalId" => IdentifierKind::InternalId,
        "NipVatUe" => IdentifierKind::NipVatUe,
        "PeppolId" => IdentifierKind::Other,
        _ => {
            return Err(InvalidIdentifier::new(
                "context_id_type",
                IdentifierProblem::InvalidFormat,
                context_id_type,
            )
            .into());
        }
    };
    validate("context_id_value", value_kind, ctx_value)?;
    validate("seller_nip", IdentifierKind::Nip, nip)?;
    validate("cert_serial", IdentifierKind::CertificateSerialNumber, cert)?;
    let hash = normalize_hash("invoice_hash", invoice_hash_b64url)?;

    let unsigned = qr_url(
        qr_host(client),
        &["certificate", ctx_type, ctx_value, nip, cert, &hash],
    )?;
    let unsigned = unsigned.as_str().trim_end_matches('/').to_string();

    let Some(private_pem) = private_key_pem_opt else {
        return Ok(unsigned);
    };
    let signing_input = unsigned
        .strip_prefix("https://")
        .unwrap_or(&unsigned)
        .to_string();
    let pkey = PKey::private_key_from_pem(private_pem.as_bytes())?;
    let signature = sign_kod2(&pkey, signing_input.as_bytes())?;
    Ok(format!(
        "{}/{}",
        unsigned,
        general_purpose::URL_SAFE_NO_PAD.encode(signature)
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prelude::{ContextIdentifier, ContextIdentifierType, Environment, KsefClient};
    use openssl::ec::EcKey;
    use openssl::nid::Nid;
    use openssl::pkey::PKey;
    use openssl::rsa::Rsa;

    #[test]
    fn invoice_hash_normalization_and_unsigned_url() {
        let context = ContextIdentifier {
            id_type: ContextIdentifierType::Nip,
            value: "1111111111".to_string(),
        };
        let client = KsefClient::new(Environment::Test, context).unwrap();

        let hash = "UtQp9Gpc51y+u3xApZjIjgkpZ01js/J8KflSPW8WzIE==";
        let url = build_certificate_verification_url(
            &client,
            "Nip",
            "1111111111",
            "1111111111",
            "01F20A5D352AE590",
            hash,
            None,
        )
        .expect("should produce unsigned url");
        assert!(url.starts_with("https://qr-test.ksef.mf.gov.pl/certificate/"));
        assert!(url.contains("UtQp9Gpc51y-u3xApZjIjgkpZ01js_J8KflSPW8WzIE"));
    }

    #[test]
    fn sign_with_ec_and_rsa_keys() {
        let ec_key =
            EcKey::generate(&openssl::ec::EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap())
                .expect("ec gen");
        let pkey_ec = PKey::from_ec_key(ec_key).expect("pkey ec");
        let pem_ec = String::from_utf8(pkey_ec.private_key_to_pem_pkcs8().unwrap()).unwrap();

        let context = ContextIdentifier {
            id_type: ContextIdentifierType::Nip,
            value: "2222222222".to_string(),
        };
        let client = KsefClient::new(Environment::Test, context).unwrap();

        let url_ec = build_certificate_verification_url(
            &client,
            "Nip",
            "2222222222",
            "2222222222",
            "01F20A5D352AE591",
            "UtQp9Gpc51y-u3xApZjIjgkpZ01js_J8KflSPW8WzIE",
            Some(&pem_ec),
        )
        .expect("ec signed url");
        assert!(url_ec.contains("/01F20A5D352AE591/"));
        assert!(url_ec.rsplit('/').next().unwrap().len() > 10);

        let rsa = Rsa::generate(2048).expect("rsa gen");
        let pkey_rsa = PKey::from_rsa(rsa).expect("pkey rsa");
        let pem_rsa = String::from_utf8(pkey_rsa.private_key_to_pem_pkcs8().unwrap()).unwrap();

        let url_rsa = build_certificate_verification_url(
            &client,
            "Nip",
            "2222222222",
            "2222222222",
            "01F20A5D352AE592",
            "UtQp9Gpc51y-u3xApZjIjgkpZ01js_J8KflSPW8WzIE",
            Some(&pem_rsa),
        )
        .expect("rsa signed url");
        assert!(url_rsa.contains("/01F20A5D352AE592/"));
        assert!(url_rsa.rsplit('/').next().unwrap().len() > 10);
    }

    #[test]
    fn other_curves_and_short_rsa_keys_are_rejected() {
        let p384 = EcKey::generate(&openssl::ec::EcGroup::from_curve_name(Nid::SECP384R1).unwrap())
            .unwrap();
        assert!(sign_kod2(&PKey::from_ec_key(p384).unwrap(), b"x").is_err());
        let rsa1024 = PKey::from_rsa(Rsa::generate(1024).unwrap()).unwrap();
        assert!(sign_kod2(&rsa1024, b"x").is_err());
        let p256 =
            EcKey::generate(&openssl::ec::EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap())
                .unwrap();
        let sig = sign_kod2(&PKey::from_ec_key(p256.clone()).unwrap(), b"x").unwrap();
        assert_eq!(sig.len(), 64);
        let parsed = EcdsaSig::from_private_components(
            openssl::bn::BigNum::from_slice(&sig[..32]).unwrap(),
            openssl::bn::BigNum::from_slice(&sig[32..]).unwrap(),
        )
        .unwrap();
        let digest = openssl::sha::sha256(b"x");
        assert!(parsed.verify(&digest, &p256).unwrap());
    }

    #[test]
    fn path_segments_are_validated() {
        let context = ContextIdentifier {
            id_type: ContextIdentifierType::Nip,
            value: "2222222222".to_string(),
        };
        let client = KsefClient::new(Environment::Test, context).unwrap();
        let hash = "UtQp9Gpc51y-u3xApZjIjgkpZ01js_J8KflSPW8WzIE";
        for (t, v, serial) in [
            ("Nip/..", "2222222222", "01F20A5D352AE591"),
            ("Nip", "22/22", "01F20A5D352AE591"),
            ("Nip", "2222222222", "../x"),
        ] {
            assert!(
                build_certificate_verification_url(&client, t, v, "2222222222", serial, hash, None)
                    .is_err()
            );
        }
    }
}
