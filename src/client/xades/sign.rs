//! XAdES-BES enveloped signature of XML documents built by the library (KSeF
//! `AuthTokenRequest`).
//!
//! Digests and the signature are computed over real canonical forms
//! ([`c14n`](super::c14n)): the document with the `enveloped-signature` transform and exclusive
//! C14N, `SignedProperties` with exclusive C14N in its final position, `SignedInfo` with
//! inclusive C14N in its final position. A document that already contains a `ds:Signature` is
//! rejected (counter-signatures and re-signing are not supported).

use crate::client::error::KsefError;
use crate::client::xades::c14n::{self, Mode, NS_DSIG, NS_XADES};
use crate::client::xades::utils::xml_escape;
use base64::{Engine as _, engine::general_purpose};
use chrono::{SecondsFormat, Utc};
use openssl::ecdsa::EcdsaSig;
use openssl::hash::MessageDigest;
use openssl::pkcs12::ParsedPkcs12_2;
use openssl::pkey::PKey;
use openssl::pkey::{Id, PKeyRef};
use openssl::sign::Signer;
use openssl::x509::X509;

const DOC_DIGEST: &str = "@@KSEF-DOCUMENT-DIGEST@@";
const PROPS_DIGEST: &str = "@@KSEF-SIGNED-PROPERTIES-DIGEST@@";
const SIGNATURE_VALUE: &str = "@@KSEF-SIGNATURE-VALUE@@";

pub fn sign(xml: &str, pkcs12: &ParsedPkcs12_2) -> Result<String, KsefError> {
    let pkey: &PKey<openssl::pkey::Private> = pkcs12.pkey.as_ref().ok_or_else(|| {
        KsefError::Unexpected("PKCS#12 does not contain a private key".to_string())
    })?;
    let cert: &X509 = pkcs12.cert.as_ref().ok_or_else(|| {
        KsefError::Unexpected("PKCS#12 does not contain a certificate".to_string())
    })?;

    // Parse the input with the restricted parser; refuse an already signed document.
    {
        let doc = c14n::parse(xml)?;
        if doc
            .descendants()
            .any(|n| n.has_tag_name((NS_DSIG, "Signature")))
        {
            return Err(KsefError::Unexpected(
                "the document already contains a ds:Signature; re-signing is not supported"
                    .to_string(),
            ));
        }
        for marker in [DOC_DIGEST, PROPS_DIGEST, SIGNATURE_VALUE] {
            if xml.contains(marker) {
                return Err(KsefError::Unexpected(
                    "reserved marker in document".to_string(),
                ));
            }
        }
    }

    let cert_der = cert.to_der()?;
    let cert_b64 = general_purpose::STANDARD.encode(&cert_der);
    let algorithm = SignatureAlgorithm::for_key(pkey.as_ref())?;
    let signed_properties = build_signed_properties(cert, cert_der)?;
    let signed_info = build_signed_info(algorithm, DOC_DIGEST, PROPS_DIGEST);
    let signature = format!(
        "<Signature Id=\"Signature\" xmlns=\"{NS_DSIG}\">{signed_info}<SignatureValue>{SIGNATURE_VALUE}</SignatureValue><KeyInfo><X509Data><X509Certificate>{cert_b64}</X509Certificate></X509Data></KeyInfo><Object><xades:QualifyingProperties Target=\"#Signature\" xmlns:xades=\"{NS_XADES}\" xmlns=\"{NS_DSIG}\">{signed_properties}</xades:QualifyingProperties></Object></Signature>"
    );
    let draft = insert_signature_into_enveloped(xml, &signature)?;

    // Reference digests over the document as it will be sent.
    let (doc_digest, props_digest) = {
        let doc = c14n::parse(&draft)?;
        let sig = signature_element(&doc)?;
        let document = c14n::canonicalize(&draft, doc.root(), Mode::Exclusive, Some(sig.id()))?;
        let props = sig
            .descendants()
            .find(|n| n.has_tag_name((NS_XADES, "SignedProperties")))
            .ok_or_else(|| KsefError::Unexpected("SignedProperties missing".to_string()))?;
        let props = c14n::canonicalize(&draft, props, Mode::Exclusive, None)?;
        (
            sha256_b64(document.as_bytes()),
            sha256_b64(props.as_bytes()),
        )
    };
    let with_digests =
        draft
            .replacen(DOC_DIGEST, &doc_digest, 1)
            .replacen(PROPS_DIGEST, &props_digest, 1);

    let signed_info_c14n = {
        let doc = c14n::parse(&with_digests)?;
        let sig = signature_element(&doc)?;
        let si = sig
            .children()
            .find(|n| n.has_tag_name((NS_DSIG, "SignedInfo")))
            .ok_or_else(|| KsefError::Unexpected("SignedInfo missing".to_string()))?;
        c14n::canonicalize(&with_digests, si, Mode::Inclusive, None)?
    };
    let signature_value = match algorithm {
        SignatureAlgorithm::RsaSha256 => {
            rsa_sha256_sign_b64(pkey.as_ref(), signed_info_c14n.as_bytes())?
        }
        SignatureAlgorithm::EcdsaSha256 { field_bytes } => {
            ecdsa_sha256_sign_b64(pkey.as_ref(), signed_info_c14n.as_bytes(), field_bytes)?
        }
    };
    Ok(with_digests.replacen(SIGNATURE_VALUE, &signature_value, 1))
}

fn signature_element<'a, 'i>(
    doc: &'a roxmltree::Document<'i>,
) -> Result<roxmltree::Node<'a, 'i>, KsefError> {
    let mut found = doc
        .root_element()
        .children()
        .filter(|n| n.has_tag_name((NS_DSIG, "Signature")));
    let sig = found
        .next()
        .ok_or_else(|| KsefError::Unexpected("Signature missing".to_string()))?;
    if found.next().is_some() {
        return Err(KsefError::Unexpected("more than one Signature".to_string()));
    }
    Ok(sig)
}

/// Inserts the signature as the last child of the document element (also when the document
/// element is empty, `<Root/>`).
fn insert_signature_into_enveloped(
    xml: &str,
    signature_fragment: &str,
) -> Result<String, KsefError> {
    let doc = c14n::parse(xml)?;
    let root = doc.root_element();
    let range = root.range();
    let element = &xml[range.clone()];
    let mut out = String::with_capacity(xml.len() + signature_fragment.len() + 64);
    if element.ends_with("/>") {
        let name_end = element[1..]
            .find(|c: char| c.is_ascii_whitespace() || c == '/' || c == '>')
            .map(|i| i + 1)
            .ok_or_else(|| KsefError::Unexpected("invalid root element".to_string()))?;
        let qname = &element[1..name_end];
        out.push_str(&xml[..range.end - 2]);
        out.push('>');
        out.push_str(signature_fragment);
        out.push_str("</");
        out.push_str(qname);
        out.push('>');
        out.push_str(&xml[range.end..]);
    } else {
        let close = element
            .rfind("</")
            .ok_or_else(|| KsefError::Unexpected("closing root tag not found".to_string()))?;
        let pos = range.start + close;
        out.push_str(&xml[..pos]);
        out.push_str(signature_fragment);
        out.push_str(&xml[pos..]);
    }
    Ok(out)
}

fn build_signed_properties(cert: &X509, cert_der: Vec<u8>) -> Result<String, KsefError> {
    let cert_digest_b64 = sha256_b64(&cert_der);

    let issuer = cert
        .issuer_name()
        .entries()
        .map(|e| {
            format!(
                "{}={}",
                e.object().nid().short_name().unwrap_or(""),
                String::from_utf8_lossy(e.data().as_slice())
            )
        })
        .collect::<Vec<_>>()
        .join(", ");

    let serial_bn = cert
        .serial_number()
        .to_bn()
        .and_then(|bn| bn.to_dec_str().map(|s| s.to_string()))?;

    Ok(format!(
        "<xades:SignedProperties Id=\"SignedProperties\"><xades:SignedSignatureProperties><xades:SigningTime>{}</xades:SigningTime><xades:SigningCertificate><xades:Cert><xades:CertDigest><DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\" xmlns=\"{NS_DSIG}\"></DigestMethod><DigestValue xmlns=\"{NS_DSIG}\">{}</DigestValue></xades:CertDigest><xades:IssuerSerial><X509IssuerName xmlns=\"{NS_DSIG}\">{}</X509IssuerName><X509SerialNumber xmlns=\"{NS_DSIG}\">{}</X509SerialNumber></xades:IssuerSerial></xades:Cert></xades:SigningCertificate></xades:SignedSignatureProperties></xades:SignedProperties>",
        Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
        cert_digest_b64,
        xml_escape(&issuer),
        xml_escape(&serial_bn)
    ))
}

/// Signature algorithm chosen from the private key: KSeF certificates have RSA or EC (ECDSA)
/// keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SignatureAlgorithm {
    RsaSha256,
    /// `field_bytes`: size of the curve's field in bytes (32 for P-256), the length of each of
    /// `r` and `s` in the XML-DSig signature value.
    EcdsaSha256 {
        field_bytes: usize,
    },
}

impl SignatureAlgorithm {
    fn for_key(pkey: &PKeyRef<openssl::pkey::Private>) -> Result<Self, KsefError> {
        match pkey.id() {
            Id::RSA => Ok(Self::RsaSha256),
            Id::EC => {
                let degree = pkey.ec_key()?.group().degree() as usize;
                Ok(Self::EcdsaSha256 {
                    field_bytes: degree.div_ceil(8),
                })
            }
            other => Err(KsefError::Unexpected(format!(
                "unsupported private key type for XAdES: {:?}",
                other
            ))),
        }
    }

    fn uri(self) -> &'static str {
        match self {
            Self::RsaSha256 => "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
            Self::EcdsaSha256 { .. } => "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256",
        }
    }
}

fn build_signed_info(
    algorithm: SignatureAlgorithm,
    digest_doc_b64: &str,
    digest_signed_props_b64: &str,
) -> String {
    format!(
        "<SignedInfo><CanonicalizationMethod Algorithm=\"http://www.w3.org/TR/2001/REC-xml-c14n-20010315\"></CanonicalizationMethod><SignatureMethod Algorithm=\"{}\"></SignatureMethod><Reference URI=\"\"><Transforms><Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#enveloped-signature\"></Transform><Transform Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"></Transform></Transforms><DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"></DigestMethod><DigestValue>{}</DigestValue></Reference><Reference URI=\"#SignedProperties\" Type=\"http://uri.etsi.org/01903#SignedProperties\"><Transforms><Transform Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"></Transform></Transforms><DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"></DigestMethod><DigestValue>{}</DigestValue></Reference></SignedInfo>",
        algorithm.uri(),
        digest_doc_b64,
        digest_signed_props_b64
    )
}

fn rsa_sha256_sign_b64(
    pkey: &PKeyRef<openssl::pkey::Private>,
    data: &[u8],
) -> Result<String, KsefError> {
    let mut signer = Signer::new(MessageDigest::sha256(), pkey)?;
    signer.update(data)?;
    let sig = signer.sign_to_vec()?;
    Ok(general_purpose::STANDARD.encode(&sig))
}

/// ECDSA signature as XML-DSig requires it (RFC 4050): `r` and `s` as big-endian integers,
/// each left-padded to the field size, concatenated - not the DER encoding OpenSSL produces.
fn ecdsa_sha256_sign_b64(
    pkey: &PKeyRef<openssl::pkey::Private>,
    data: &[u8],
    field_bytes: usize,
) -> Result<String, KsefError> {
    let mut signer = Signer::new(MessageDigest::sha256(), pkey)?;
    signer.update(data)?;
    let der = signer.sign_to_vec()?;
    let sig = EcdsaSig::from_der(&der)?;
    let field = i32::try_from(field_bytes)
        .map_err(|_| KsefError::Unexpected("EC field size too large".to_string()))?;
    let mut raw = sig.r().to_vec_padded(field)?;
    raw.extend(sig.s().to_vec_padded(field)?);
    Ok(general_purpose::STANDARD.encode(&raw))
}

pub(crate) fn sha256_b64(bytes: &[u8]) -> String {
    general_purpose::STANDARD.encode(openssl::sha::sha256(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::xades::gen_selfsign_cert::gen_selfsign_cert;
    use crate::client::xades::verify::verify_signature;
    use openssl::bn::BigNum;
    use openssl::ec::{EcGroup, EcKey};
    use openssl::nid::Nid;
    use openssl::rsa::Rsa;

    pub(crate) fn pkcs12_for(pkey: &PKey<openssl::pkey::Private>) -> ParsedPkcs12_2 {
        let mut name = openssl::x509::X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "Test").unwrap();
        name.append_entry_by_text("O", "Zażółć & <Co>").unwrap();
        let name = name.build();
        let mut builder = openssl::x509::X509Builder::new().unwrap();
        builder.set_version(2).unwrap();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(&name).unwrap();
        builder.set_pubkey(pkey).unwrap();
        let serial = BigNum::from_hex_str("01C40634A92F04B2").unwrap();
        builder
            .set_serial_number(&serial.to_asn1_integer().unwrap())
            .unwrap();
        builder
            .set_not_before(&openssl::asn1::Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        builder
            .set_not_after(&openssl::asn1::Asn1Time::days_from_now(1).unwrap())
            .unwrap();
        builder.sign(pkey, MessageDigest::sha256()).unwrap();
        openssl::pkcs12::Pkcs12::builder()
            .name("t")
            .pkey(pkey)
            .cert(&builder.build())
            .build2("pw")
            .unwrap()
            .parse2("pw")
            .unwrap()
    }

    const AUTH_REQUEST: &str = r#"<?xml version="1.0" encoding="utf-8"?><AuthTokenRequest xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns="http://ksef.mf.gov.pl/auth/token/2.0"><Challenge>20250514-CR-226FB7B000-3ACF9BE4C0-10</Challenge><ContextIdentifier><Nip>6161425044</Nip></ContextIdentifier><SubjectIdentifierType>certificateSubject</SubjectIdentifierType></AuthTokenRequest>"#;

    #[test]
    fn rsa_and_ec_signatures_verify_completely() {
        let rsa = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let ec = PKey::from_ec_key(
            EcKey::generate(&EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap()).unwrap(),
        )
        .unwrap();
        for (key, method) in [(rsa, "rsa-sha256"), (ec, "ecdsa-sha256")] {
            let signed = sign(AUTH_REQUEST, &pkcs12_for(&key)).unwrap();
            assert!(signed.contains(method));
            assert!(signed.starts_with("<?xml version=\"1.0\" encoding=\"utf-8\"?>"));
            verify_signature(&signed).expect("signature verifies");
        }
    }

    #[test]
    fn tampering_is_detected() {
        let key = PKey::from_ec_key(
            EcKey::generate(&EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap()).unwrap(),
        )
        .unwrap();
        let signed = sign(AUTH_REQUEST, &pkcs12_for(&key)).unwrap();
        for (from, to) in [
            ("<Nip>6161425044</Nip>", "<Nip>5261234567</Nip>"),
            (
                "certificateSubject</SubjectIdentifierType>",
                "certificateFingerprint</SubjectIdentifierType>",
            ),
            ("<xades:SigningTime>2", "<xades:SigningTime>1"),
        ] {
            let tampered = signed.replacen(from, to, 1);
            assert_ne!(tampered, signed, "{from}");
            assert!(verify_signature(&tampered).is_err(), "{from}");
        }
    }

    #[test]
    fn signed_documents_and_dtds_are_rejected() {
        let pkcs12 =
            gen_selfsign_cert("Jan", "Kowalski", "TNPL", "6161425044", "Jan Kowalski").unwrap();
        let signed = sign(AUTH_REQUEST, &pkcs12).unwrap();
        assert!(sign(&signed, &pkcs12).is_err(), "re-signing is refused");
        let dtd = r#"<!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]><r>&x;</r>"#;
        assert!(sign(dtd, &pkcs12).is_err());
    }

    #[test]
    fn signature_goes_into_empty_root_too() {
        let pkcs12 =
            gen_selfsign_cert("Jan", "Kowalski", "TNPL", "6161425044", "Jan Kowalski").unwrap();
        let signed = sign("<Root a=\"1\"/>", &pkcs12).unwrap();
        assert!(signed.starts_with("<Root a=\"1\"><Signature"));
        assert!(signed.ends_with("</Signature></Root>"));
        verify_signature(&signed).unwrap();
    }

    #[test]
    fn ecdsa_signature_is_raw_r_s() {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let ec = EcKey::generate(&group).unwrap();
        let pkey = PKey::from_ec_key(ec.clone()).unwrap();
        let raw = general_purpose::STANDARD
            .decode(ecdsa_sha256_sign_b64(pkey.as_ref(), b"hello", 32).unwrap())
            .unwrap();
        assert_eq!(raw.len(), 64);
        let sig = EcdsaSig::from_private_components(
            BigNum::from_slice(&raw[..32]).unwrap(),
            BigNum::from_slice(&raw[32..]).unwrap(),
        )
        .unwrap();
        assert!(sig.verify(&openssl::sha::sha256(b"hello"), &ec).unwrap());
    }

    #[test]
    fn sha256_of_empty() {
        assert_eq!(
            sha256_b64(b""),
            "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="
        );
    }

    /// Writes RSA and EC signed samples (and tampered copies) for the independent verifier
    /// `scripts/verify_xades.py`. Run on demand:
    /// `KSEF_XADES_SAMPLE_DIR=dir cargo test --lib write_signed_samples -- --ignored`.
    #[test]
    #[ignore]
    fn write_signed_samples() {
        let dir = std::env::var("KSEF_XADES_SAMPLE_DIR").expect("KSEF_XADES_SAMPLE_DIR");
        let rsa = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let ec = PKey::from_ec_key(
            EcKey::generate(&EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap()).unwrap(),
        )
        .unwrap();
        for (name, key) in [("rsa", rsa), ("ec", ec)] {
            let signed = sign(AUTH_REQUEST, &pkcs12_for(&key)).unwrap();
            std::fs::write(format!("{dir}/signed-{name}.xml"), &signed).unwrap();
            let tampered = signed.replacen("<Nip>6161425044</Nip>", "<Nip>5261234567</Nip>", 1);
            std::fs::write(format!("{dir}/tampered-{name}.xml"), tampered).unwrap();
        }
    }
}
