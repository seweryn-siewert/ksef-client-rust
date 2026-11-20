# scripts

`verify_xades.py` — independent verifier of XAdES signatures made by the library (test aid, not
part of the library). Canonicalisation by libxml2 (`lxml`), cryptography by `cryptography`.

```bash
KSEF_XADES_SAMPLE_DIR=/tmp/xades cargo test --lib write_signed_samples -- --ignored
python3 -I scripts/verify_xades.py /tmp/xades/signed-rsa.xml /tmp/xades/signed-ec.xml
```

Requires `python3-lxml` and `python3-cryptography`. Exit status 0 when every file verifies;
`tampered-*.xml` must fail.
