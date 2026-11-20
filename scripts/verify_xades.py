#!/usr/bin/env python3
"""Independent verifier of the XAdES signatures made by ksef-client.

A test aid, not part of the library: canonicalization comes from libxml2 (lxml) and the
cryptography from the `cryptography` package, so a passing result does not depend on the
library's own C14N code.

Usage: python3 -I scripts/verify_xades.py FILE.xml [FILE.xml ...]
Exit status 0 when every file verifies.
"""
import base64
import copy
import hashlib
import sys

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from lxml import etree

DS = "http://www.w3.org/2000/09/xmldsig#"
XADES = "http://uri.etsi.org/01903/v1.3.2#"
NS = {"ds": DS, "xades": XADES}
C14N = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315"
EXC = "http://www.w3.org/2001/10/xml-exc-c14n#"
ENV = "http://www.w3.org/2000/09/xmldsig#enveloped-signature"


def c14n(node, exclusive):
    return etree.tostring(node, method="c14n", exclusive=exclusive, with_comments=False)


def inclusive_subset(node):
    """Inclusive C14N of the document subset rooted at `node`.

    lxml's tostring(method="c14n") on a non-root element emits a spurious xmlns="" on
    descendants (seen with lxml 6.1.3 / libxml2 2.15.4), so the subset is rebuilt as a
    standalone document whose root declares every namespace in scope at `node` (exactly what
    inclusive C14N renders on the apex) and that whole document is canonicalized by libxml2.
    """
    apex = etree.Element(node.tag, attrib=dict(node.attrib), nsmap=node.nsmap)
    apex.text = node.text
    for child in node:
        apex.append(copy.deepcopy(child))
    standalone = etree.fromstring(etree.tostring(apex))
    return c14n(standalone, exclusive=False)


def b64sha256(data):
    return base64.b64encode(hashlib.sha256(data).digest()).decode()


def verify(path):
    parser = etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False,
                             remove_blank_text=False, huge_tree=False)
    tree = etree.parse(path, parser)
    if tree.docinfo.doctype:
        raise ValueError("DTD present")
    root = tree.getroot()
    sigs = root.findall(".//ds:Signature", NS)
    if len(sigs) != 1 or sigs[0].getparent() is not root:
        raise ValueError("exactly one ds:Signature as a child of the root expected")
    sig = sigs[0]
    si = sig.find("ds:SignedInfo", NS)
    if si.find("ds:CanonicalizationMethod", NS).get("Algorithm") != C14N:
        raise ValueError("unexpected CanonicalizationMethod")
    method = si.find("ds:SignatureMethod", NS).get("Algorithm")
    for ref in si.findall("ds:Reference", NS):
        uri = ref.get("URI")
        transforms = [t.get("Algorithm") for t in ref.findall("ds:Transforms/ds:Transform", NS)]
        if uri == "":
            assert transforms == [ENV, EXC], transforms
            doc = copy.deepcopy(root)
            doc.remove(doc.find("ds:Signature", NS))
            data = c14n(doc, exclusive=True)
        else:
            assert transforms == [EXC], transforms
            targets = root.xpath("//*[@Id=$id]", id=uri[1:])
            if len(targets) != 1:
                raise ValueError(f"reference {uri}: target not unique")
            data = c14n(targets[0], exclusive=True)
        expected = "".join(ref.find("ds:DigestValue", NS).text.split())
        if b64sha256(data) != expected:
            raise ValueError(f"digest mismatch for reference '{uri}'")
    cert_der = base64.b64decode("".join(
        sig.find("ds:KeyInfo/ds:X509Data/ds:X509Certificate", NS).text.split()))
    cert = x509.load_der_x509_certificate(cert_der)
    cert_digest = sig.find(".//xades:SigningCertificate/xades:Cert/xades:CertDigest/ds:DigestValue", NS)
    if b64sha256(cert_der) != "".join(cert_digest.text.split()):
        raise ValueError("SigningCertificate digest mismatch")
    serial = sig.find(".//xades:IssuerSerial/ds:X509SerialNumber", NS).text.strip()
    if int(serial) != cert.serial_number:
        raise ValueError("SigningCertificate serial mismatch")
    value = base64.b64decode("".join(sig.find("ds:SignatureValue", NS).text.split()))
    signed_info = inclusive_subset(si)
    key = cert.public_key()
    if method.endswith("#rsa-sha256") and isinstance(key, rsa.RSAPublicKey):
        key.verify(value, signed_info, padding.PKCS1v15(), hashes.SHA256())
    elif method.endswith("#ecdsa-sha256") and isinstance(key, ec.EllipticCurvePublicKey):
        if len(value) != 64:
            raise ValueError("ECDSA value must be r||s, 64 bytes")
        der = encode_dss_signature(int.from_bytes(value[:32], "big"),
                                   int.from_bytes(value[32:], "big"))
        key.verify(der, signed_info, ec.ECDSA(hashes.SHA256()))
    else:
        raise ValueError("signature method does not match the key")
    return method.rsplit("#", 1)[-1]


def main(paths):
    failed = 0
    for p in paths:
        try:
            print(f"OK   {p} ({verify(p)})")
        except (ValueError, AssertionError, InvalidSignature, AttributeError) as e:
            failed += 1
            print(f"FAIL {p}: {type(e).__name__}: {e}")
    return 1 if failed or not paths else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
