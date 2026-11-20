//! Verification of the XAdES enveloped signatures produced by [`sign`](super::sign).
//!
//! Checks the whole signature, not just one value: exactly one `ds:Signature` as a child of the
//! document element; supported algorithms only; every `Reference` (document with
//! `enveloped-signature` + exclusive C14N, and `SignedProperties` inside this signature's
//! `QualifyingProperties`, found by a unique `Id`); `SignatureValue` over the canonical
//! `SignedInfo` with the key of the embedded certificate (RSA PKCS#1 v1.5 or ECDSA P-256 `r‖s`);
//! and that `SigningCertificate` names that certificate (digest and serial number).
//! Certificate trust is not checked — KSeF does that.

use crate::client::error::KsefError;
use crate::client::xades::c14n::{self, Mode, NS_DSIG, NS_XADES};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use openssl::bn::BigNum;
use openssl::ecdsa::EcdsaSig;
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::Id;
use openssl::sign::Verifier;
use openssl::x509::X509;
use roxmltree::Node;

const C14N: &str = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";
const EXC_C14N: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
const ENVELOPED: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
const SHA256: &str = "http://www.w3.org/2001/04/xmlenc#sha256";
const RSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
const ECDSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256";
const SIGNED_PROPERTIES_TYPE: &str = "http://uri.etsi.org/01903#SignedProperties";

fn fail(reason: &str) -> KsefError {
    KsefError::InvalidResponse(format!("XAdES verification failed: {reason}"))
}

fn child<'a, 'i>(node: Node<'a, 'i>, ns: &str, name: &str) -> Result<Node<'a, 'i>, KsefError> {
    let mut it = node.children().filter(|n| n.has_tag_name((ns, name)));
    let first = it.next().ok_or_else(|| fail(&format!("{name} missing")))?;
    if it.next().is_some() {
        return Err(fail(&format!("more than one {name}")));
    }
    Ok(first)
}

fn algorithm<'a>(node: Node<'a, '_>) -> Result<&'a str, KsefError> {
    node.attribute("Algorithm")
        .ok_or_else(|| fail("Algorithm attribute missing"))
}

fn text(node: Node) -> String {
    node.text()
        .unwrap_or("")
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect()
}

/// Verifies the signature and returns the signing certificate.
pub fn verify_signature(xml: &str) -> Result<X509, KsefError> {
    let doc = c14n::parse(xml)?;
    let root = doc.root_element();
    let all: Vec<Node> = doc
        .descendants()
        .filter(|n| n.has_tag_name((NS_DSIG, "Signature")))
        .collect();
    if all.len() != 1 {
        return Err(fail("exactly one Signature expected"));
    }
    let signature = all[0];
    if signature.parent() != Some(root) {
        return Err(fail("Signature must be a child of the document element"));
    }
    let signed_info = child(signature, NS_DSIG, "SignedInfo")?;
    if algorithm(child(signed_info, NS_DSIG, "CanonicalizationMethod")?)? != C14N {
        return Err(fail("unsupported CanonicalizationMethod"));
    }
    let method = algorithm(child(signed_info, NS_DSIG, "SignatureMethod")?)?;

    let qualifying = child(
        child(signature, NS_DSIG, "Object")?,
        NS_XADES,
        "QualifyingProperties",
    )?;
    if qualifying
        .attribute("Target")
        .map(|t| t.trim_start_matches('#'))
        != signature.attribute("Id")
    {
        return Err(fail(
            "QualifyingProperties Target does not point at the Signature",
        ));
    }

    let references: Vec<Node> = signed_info
        .children()
        .filter(|n| n.is_element())
        .filter(|n| !n.has_tag_name((NS_DSIG, "CanonicalizationMethod")))
        .filter(|n| !n.has_tag_name((NS_DSIG, "SignatureMethod")))
        .collect();
    let mut covered_document = false;
    let mut covered_properties = false;
    for reference in references {
        if !reference.has_tag_name((NS_DSIG, "Reference")) {
            return Err(fail("unexpected element in SignedInfo"));
        }
        let uri = reference
            .attribute("URI")
            .ok_or_else(|| fail("Reference without URI"))?;
        let transforms: Vec<&str> = child(reference, NS_DSIG, "Transforms")?
            .children()
            .filter(|n| n.is_element())
            .map(|t| {
                if t.has_tag_name((NS_DSIG, "Transform")) {
                    algorithm(t)
                } else {
                    Err(fail("unexpected element in Transforms"))
                }
            })
            .collect::<Result<_, _>>()?;
        if algorithm(child(reference, NS_DSIG, "DigestMethod")?)? != SHA256 {
            return Err(fail("unsupported DigestMethod"));
        }
        let canonical = if uri.is_empty() {
            if transforms != [ENVELOPED, EXC_C14N] {
                return Err(fail("unsupported transforms for the document reference"));
            }
            covered_document = true;
            c14n::canonicalize(xml, doc.root(), Mode::Exclusive, Some(signature.id()))?
        } else {
            let id = uri
                .strip_prefix('#')
                .ok_or_else(|| fail("only same-document references are supported"))?;
            let targets: Vec<Node> = doc
                .descendants()
                .filter(|n| n.attribute("Id") == Some(id))
                .collect();
            if targets.len() != 1 {
                return Err(fail("reference target must be unique"));
            }
            let target = targets[0];
            if transforms != [EXC_C14N] {
                return Err(fail("unsupported transforms"));
            }
            if reference.attribute("Type") == Some(SIGNED_PROPERTIES_TYPE) {
                if !target.has_tag_name((NS_XADES, "SignedProperties"))
                    || target.parent() != Some(qualifying)
                {
                    return Err(fail("SignedProperties reference points elsewhere"));
                }
                covered_properties = true;
            }
            c14n::canonicalize(xml, target, Mode::Exclusive, None)?
        };
        let expected = text(child(reference, NS_DSIG, "DigestValue")?);
        if crate::client::xades::sign::sha256_b64(canonical.as_bytes()) != expected {
            return Err(fail(&format!("digest mismatch for reference \"{uri}\"")));
        }
    }
    if !covered_document || !covered_properties {
        return Err(fail("document and SignedProperties must both be signed"));
    }

    let cert_b64 = text(child(
        child(child(signature, NS_DSIG, "KeyInfo")?, NS_DSIG, "X509Data")?,
        NS_DSIG,
        "X509Certificate",
    )?);
    let cert_der = STANDARD
        .decode(cert_b64)
        .map_err(|_| fail("certificate is not Base64"))?;
    let cert = X509::from_der(&cert_der).map_err(|_| fail("invalid certificate"))?;

    // SigningCertificate must name the embedded certificate.
    let signed_props = qualifying
        .children()
        .find(|n| n.has_tag_name((NS_XADES, "SignedProperties")))
        .ok_or_else(|| fail("SignedProperties missing"))?;
    let cert_node = signed_props
        .descendants()
        .find(|n| n.has_tag_name((NS_XADES, "Cert")))
        .ok_or_else(|| fail("SigningCertificate missing"))?;
    let cert_digest = cert_node
        .descendants()
        .find(|n| n.has_tag_name((NS_DSIG, "DigestValue")))
        .map(text)
        .ok_or_else(|| fail("CertDigest missing"))?;
    if crate::client::xades::sign::sha256_b64(&cert_der) != cert_digest {
        return Err(fail(
            "SigningCertificate digest does not match the certificate",
        ));
    }
    let serial = cert_node
        .descendants()
        .find(|n| n.has_tag_name((NS_DSIG, "X509SerialNumber")))
        .map(text)
        .ok_or_else(|| fail("X509SerialNumber missing"))?;
    if cert.serial_number().to_bn()?.to_dec_str()?.to_string() != serial {
        return Err(fail(
            "SigningCertificate serial does not match the certificate",
        ));
    }

    let signed_info_c14n = c14n::canonicalize(xml, signed_info, Mode::Inclusive, None)?;
    let value = STANDARD
        .decode(text(child(signature, NS_DSIG, "SignatureValue")?))
        .map_err(|_| fail("SignatureValue is not Base64"))?;
    let key = cert.public_key()?;
    let ok = match (method, key.id()) {
        (RSA_SHA256, Id::RSA) => {
            let mut v = Verifier::new(MessageDigest::sha256(), &key)?;
            v.update(signed_info_c14n.as_bytes())?;
            v.verify(&value).unwrap_or(false)
        }
        (ECDSA_SHA256, Id::EC) => {
            let ec = key.ec_key()?;
            if ec.group().curve_name() != Some(Nid::X9_62_PRIME256V1) || value.len() != 64 {
                return Err(fail("ECDSA signature must be P-256 r||s (64 bytes)"));
            }
            let sig = EcdsaSig::from_private_components(
                BigNum::from_slice(&value[..32])?,
                BigNum::from_slice(&value[32..])?,
            )?;
            sig.verify(&openssl::sha::sha256(signed_info_c14n.as_bytes()), &ec)
                .unwrap_or(false)
        }
        _ => return Err(fail("SignatureMethod does not match the certificate key")),
    };
    if !ok {
        return Err(fail("SignatureValue does not verify"));
    }
    Ok(cert)
}
