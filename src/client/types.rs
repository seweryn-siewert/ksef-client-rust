//! Identifier newtypes. Each value is validated on construction (constructors, `TryFrom`,
//! `FromStr` and serde deserialization), so an invalid identifier cannot reach a URL path.

use crate::client::ident::{IdentifierKind, InvalidIdentifier, validate};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::ops::Deref;
use std::str::FromStr;

macro_rules! define_identifier {
    ($name:ident, $kind:expr, $field:literal, $doc:expr) => {
        #[doc = $doc]
        #[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
        #[serde(try_from = "String", into = "String")]
        pub struct $name(String);

        impl $name {
            /// Validates and wraps the value.
            pub fn new(s: impl Into<String>) -> Result<Self, InvalidIdentifier> {
                let s = s.into();
                validate($field, $kind, &s)?;
                Ok(Self(s))
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }

            pub fn into_inner(self) -> String {
                self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl TryFrom<String> for $name {
            type Error = InvalidIdentifier;
            fn try_from(s: String) -> Result<Self, Self::Error> {
                Self::new(s)
            }
        }

        impl TryFrom<&str> for $name {
            type Error = InvalidIdentifier;
            fn try_from(s: &str) -> Result<Self, Self::Error> {
                Self::new(s)
            }
        }

        impl FromStr for $name {
            type Err = InvalidIdentifier;
            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Self::new(s)
            }
        }

        impl From<$name> for String {
            fn from(v: $name) -> String {
                v.0
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }

        impl Deref for $name {
            type Target = str;

            fn deref(&self) -> &Self::Target {
                &self.0
            }
        }
    };
}

define_identifier!(
    Nip,
    IdentifierKind::Nip,
    "nip",
    "Tax Identification Number (NIP)."
);
define_identifier!(
    KsefNumber,
    IdentifierKind::KsefNumber,
    "ksef_number",
    "KSeF Invoice Number."
);
define_identifier!(
    ReferenceNumber,
    IdentifierKind::ReferenceNumber,
    "reference_number",
    "Reference Number (e.g. for a session or an operation)."
);
define_identifier!(
    CertificateSerialNumber,
    IdentifierKind::CertificateSerialNumber,
    "certificate_serial_number",
    "Certificate Serial Number."
);

/// SHA-256 hash of an invoice, Base64 (not used in URL paths; not validated).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub struct InvoiceHash(String);

impl InvoiceHash {
    pub fn new(s: impl Into<String>) -> Self {
        Self(s.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for InvoiceHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constructors_conversions_and_serde_validate() {
        let ok = "20251010-EE-1234567890-ABCDEF1234-12";
        assert!(ReferenceNumber::new(ok).is_ok());
        assert!(ReferenceNumber::try_from(ok).is_ok());
        assert!(ok.parse::<ReferenceNumber>().is_ok());
        assert!(serde_json::from_str::<ReferenceNumber>(&format!("\"{ok}\"")).is_ok());

        for bad in ["..", "a/b", "%2e%2e", "20251010-EE-1234567890-ABCDEF1234/1"] {
            assert!(ReferenceNumber::new(bad).is_err(), "{bad}");
            assert!(ReferenceNumber::try_from(bad.to_string()).is_err());
            assert!(bad.parse::<ReferenceNumber>().is_err());
            let json = serde_json::to_string(bad).unwrap();
            assert!(serde_json::from_str::<ReferenceNumber>(&json).is_err());
        }
        assert!(KsefNumber::new("6161425044-20261028-720184000005-41").is_ok());
        assert!(KsefNumber::new("../../v2/auth").is_err());
        assert!(Nip::new("123456789ą").is_err());
    }
}
