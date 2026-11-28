//! Validation of identifiers that end up in URL paths or request bodies.
//!
//! Every identifier passed by the caller (reference numbers, KSeF numbers, NIP, internal
//! identifiers, permission identifiers, certificate serial numbers) is checked before any
//! connection is made. A value that could change the meaning of a URL (path separators, dot
//! segments, percent-encoding, query or fragment markers, control characters, non-ASCII text) is
//! rejected with [`InvalidIdentifier`], which names the field and the category of the problem and
//! shows only a short, escaped preview of the value.

use regex::Regex;
use std::fmt;
use std::sync::LazyLock;

/// Upper bound for any identifier, independent of its kind.
pub const MAX_IDENTIFIER_LEN: usize = 128;
const PREVIEW_CHARS: usize = 24;

/// Kind of identifier; selects the format check applied after the generic checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum IdentifierKind {
    /// `ReferenceNumber` (36 characters: letters, digits, `-`).
    ReferenceNumber,
    /// `KsefNumber` (35–36 characters, pattern from the KSeF OpenAPI).
    KsefNumber,
    /// `Nip` (10 digits, pattern from the KSeF OpenAPI).
    Nip,
    /// `InternalId` (`NIP-NNNNN`, 16 characters).
    InternalId,
    /// `NipVatUe` (`NIP-<EU VAT number>`, pattern from the KSeF OpenAPI).
    NipVatUe,
    /// `PermissionId` (36 characters: letters, digits, `-`).
    PermissionId,
    /// Serial number of a KSeF certificate (16 upper-case hex digits).
    CertificateSerialNumber,
    /// Any other value placed in a path or query: generic checks only.
    Other,
}

/// Category of the problem found in an identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum IdentifierProblem {
    Empty,
    TooLong { max: usize },
    NonAscii,
    ControlCharacter,
    PathSeparator,
    QueryOrFragment,
    PercentEncoding,
    DotSegment,
    Whitespace,
    InvalidFormat,
}

impl fmt::Display for IdentifierProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("empty value"),
            Self::TooLong { max } => write!(f, "longer than {max} bytes"),
            Self::NonAscii => f.write_str("non-ASCII character"),
            Self::ControlCharacter => f.write_str("control character"),
            Self::PathSeparator => f.write_str("path separator"),
            Self::QueryOrFragment => f.write_str("query or fragment marker"),
            Self::PercentEncoding => f.write_str("percent-encoded sequence"),
            Self::DotSegment => f.write_str("dot segment"),
            Self::Whitespace => f.write_str("whitespace"),
            Self::InvalidFormat => f.write_str("invalid format"),
        }
    }
}

/// An identifier rejected before it reached the network.
#[derive(Clone, PartialEq, Eq)]
pub struct InvalidIdentifier {
    field: &'static str,
    problem: IdentifierProblem,
    preview: String,
}

impl InvalidIdentifier {
    pub(crate) fn new(field: &'static str, problem: IdentifierProblem, value: &str) -> Self {
        Self {
            field,
            problem,
            preview: safe_preview(value),
        }
    }

    /// Name of the field or parameter (e.g. `reference_number`).
    pub fn field(&self) -> &'static str {
        self.field
    }

    pub fn problem(&self) -> IdentifierProblem {
        self.problem
    }

    /// Escaped, shortened form of the rejected value (safe for logs: ASCII only, no control
    /// characters, at most 24 characters of input).
    pub fn preview(&self) -> &str {
        &self.preview
    }
}

impl fmt::Display for InvalidIdentifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "invalid {}: {} (value \"{}\")",
            self.field, self.problem, self.preview
        )
    }
}

impl fmt::Debug for InvalidIdentifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InvalidIdentifier")
            .field("field", &self.field)
            .field("problem", &self.problem)
            .field("preview", &self.preview)
            .finish()
    }
}

impl std::error::Error for InvalidIdentifier {}

/// Escapes a value for diagnostics: ASCII only, control and non-ASCII characters as `\u{..}`,
/// at most [`PREVIEW_CHARS`] characters of input followed by the total length.
pub(crate) fn safe_preview(value: &str) -> String {
    let mut out = String::new();
    for c in value.chars().take(PREVIEW_CHARS) {
        out.extend(c.escape_default());
    }
    let count = value.chars().count();
    if count > PREVIEW_CHARS {
        out.push_str(&format!("... ({} bytes)", value.len()));
    }
    out
}

static KSEF_NUMBER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^([1-9](\d[1-9]|[1-9]\d)\d{7})-(20[2-9][0-9]|2[1-9]\d{2}|[3-9]\d{3})(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])-([0-9A-F]{6})-?([0-9A-F]{6})-([0-9A-F]{2})$",
    )
    .expect("valid regex")
});
static NIP: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[1-9]((\d[1-9])|([1-9]\d))\d{7}$").expect("valid regex"));
static INTERNAL_ID: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[1-9]((\d[1-9])|([1-9]\d))\d{7}-\d{5}$").expect("valid regex"));
static NIP_VAT_UE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"^[1-9]((\d[1-9])|([1-9]\d))\d{7}-(ATU\d{8}|BE[01]{1}\d{9}|BG\d{9,10}|CY\d{8}[A-Z]|",
        r"CZ\d{8,10}|DE\d{9}|DK\d{8}|EE\d{9}|EL\d{9}|ES([A-Z]\d{8}|\d{8}[A-Z]|[A-Z]\d{7}[A-Z])|",
        r"FI\d{8}|FR[A-Z0-9]{2}\d{9}|HR\d{11}|HU\d{8}|IE(\d{7}[A-Z]{2}|\d[A-Z0-9+*]\d{5}[A-Z])|",
        r"IT\d{11}|LT(\d{9}|\d{12})|LU\d{8}|LV\d{11}|MT\d{8}|NL[A-Z0-9+*]{12}|PT\d{9}|",
        r"RO\d{2,10}|SE\d{12}|SI\d{8}|SK\d{10}|XI((\d{9}|\d{12})|(GD|HA)\d{3}))$"
    ))
    .expect("valid regex")
});
static CERT_SERIAL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[0-9A-F]{16}$").expect("valid regex"));

/// Checks `value` as an identifier of `kind`. Generic checks (length, ASCII, separators, dot
/// segments, percent-encoding, control characters) run first, then the format of the kind.
pub fn validate(
    field: &'static str,
    kind: IdentifierKind,
    value: &str,
) -> Result<(), InvalidIdentifier> {
    let err = |problem| Err(InvalidIdentifier::new(field, problem, value));
    if value.is_empty() {
        return err(IdentifierProblem::Empty);
    }
    if value.len() > MAX_IDENTIFIER_LEN {
        return err(IdentifierProblem::TooLong {
            max: MAX_IDENTIFIER_LEN,
        });
    }
    for c in value.chars() {
        let problem = match c {
            c if !c.is_ascii() => IdentifierProblem::NonAscii,
            c if c.is_ascii_control() => IdentifierProblem::ControlCharacter,
            '/' | '\\' => IdentifierProblem::PathSeparator,
            '?' | '#' => IdentifierProblem::QueryOrFragment,
            '%' => IdentifierProblem::PercentEncoding,
            ' ' => IdentifierProblem::Whitespace,
            _ => continue,
        };
        return err(problem);
    }
    if value == "." || value == ".." {
        return err(IdentifierProblem::DotSegment);
    }
    let format_ok = match kind {
        IdentifierKind::ReferenceNumber | IdentifierKind::PermissionId => {
            value.len() == 36
                && value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        }
        IdentifierKind::KsefNumber => KSEF_NUMBER.is_match(value),
        IdentifierKind::Nip => NIP.is_match(value),
        IdentifierKind::InternalId => INTERNAL_ID.is_match(value),
        IdentifierKind::NipVatUe => NIP_VAT_UE.is_match(value),
        IdentifierKind::CertificateSerialNumber => CERT_SERIAL.is_match(value),
        IdentifierKind::Other => true,
    };
    if format_ok {
        Ok(())
    } else {
        err(IdentifierProblem::InvalidFormat)
    }
}

/// Internal identifier in its canonical form `NIP-NNNNN`. Also accepts the 15 digits without the
/// hyphen. Anything else (other separators, letters, missing or extra digits) is rejected; digits
/// are never extracted from a longer text.
pub fn normalize_internal_id(
    field: &'static str,
    value: &str,
) -> Result<String, InvalidIdentifier> {
    let candidate = if value.len() == 15 && value.bytes().all(|b| b.is_ascii_digit()) {
        // ASCII digits only, so byte index 10 is a character boundary.
        format!("{}-{}", &value[..10], &value[10..])
    } else {
        value.to_string()
    };
    match validate(field, IdentifierKind::InternalId, &candidate) {
        Ok(()) => Ok(candidate),
        Err(e) => Err(InvalidIdentifier::new(field, e.problem(), value)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const REF: &str = "20251010-EE-1234567890-ABCDEF1234-12";

    #[test]
    fn valid_identifiers_pass() {
        validate("r", IdentifierKind::ReferenceNumber, REF).unwrap();
        validate(
            "k",
            IdentifierKind::KsefNumber,
            "6161425044-20261028-720184000005-41",
        )
        .unwrap();
        validate("n", IdentifierKind::Nip, "6161425044").unwrap();
        validate("i", IdentifierKind::InternalId, "6161425044-00001").unwrap();
        validate(
            "c",
            IdentifierKind::CertificateSerialNumber,
            "01C40634A92F04B2",
        )
        .unwrap();
    }

    #[test]
    fn dangerous_values_are_rejected_by_category() {
        use IdentifierProblem::*;
        let cases: &[(&str, IdentifierProblem)] = &[
            ("", Empty),
            (".", DotSegment),
            ("..", DotSegment),
            ("a/b", PathSeparator),
            ("a\\b", PathSeparator),
            ("a?b", QueryOrFragment),
            ("a#b", QueryOrFragment),
            ("%2e%2e", PercentEncoding),
            ("%2E%2e", PercentEncoding),
            ("%2f", PercentEncoding),
            ("%2F", PercentEncoding),
            ("a\r\nb", ControlCharacter),
            ("a\u{0}b", ControlCharacter),
            ("123456789ąx", NonAscii),
            ("a b", Whitespace),
        ];
        for (value, problem) in cases {
            let e = validate("field", IdentifierKind::Other, value).unwrap_err();
            assert_eq!(e.problem(), *problem, "value {value:?}");
            assert_eq!(e.field(), "field");
        }
        let long = "1".repeat(MAX_IDENTIFIER_LEN + 1);
        assert_eq!(
            validate("field", IdentifierKind::Other, &long)
                .unwrap_err()
                .problem(),
            TooLong {
                max: MAX_IDENTIFIER_LEN
            }
        );
    }

    #[test]
    fn formats_are_checked_per_kind() {
        assert_eq!(
            validate("r", IdentifierKind::ReferenceNumber, "ABC")
                .unwrap_err()
                .problem(),
            IdentifierProblem::InvalidFormat
        );
        assert!(validate("n", IdentifierKind::Nip, "0161425044").is_err());
        assert!(
            validate(
                "c",
                IdentifierKind::CertificateSerialNumber,
                "01c40634a92f04b2"
            )
            .is_err()
        );
    }

    #[test]
    fn internal_id_does_not_panic_on_multibyte_input() {
        // Previously `split_at(10)` panicked when byte 10 was inside a multi-byte character.
        let e = normalize_internal_id("internal_id", "123456789ąx").unwrap_err();
        assert_eq!(e.problem(), IdentifierProblem::NonAscii);
        let e = normalize_internal_id("internal_id", "123456789ą12345").unwrap_err();
        assert_eq!(e.problem(), IdentifierProblem::NonAscii);
    }

    #[test]
    fn internal_id_normalization_is_strict() {
        assert_eq!(
            normalize_internal_id("i", "616142504400001").unwrap(),
            "6161425044-00001"
        );
        assert_eq!(
            normalize_internal_id("i", "6161425044-00001").unwrap(),
            "6161425044-00001"
        );
        // Digits are not extracted from other text any more.
        for bad in [
            "6161-425044-00001",
            "61614250440000x1",
            "6161425044 00001",
            "6161425044000012",
        ] {
            assert!(normalize_internal_id("i", bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn preview_is_escaped_and_bounded() {
        let e = validate("f", IdentifierKind::Other, "a\r\n\u{1b}[31m").unwrap_err();
        assert!(!e.to_string().contains('\r'));
        assert!(!e.to_string().contains('\u{1b}'));
        let long = format!("{}/", "x".repeat(500));
        let e = validate("f", IdentifierKind::Other, &long).unwrap_err();
        assert!(e.preview().len() < 60, "{}", e.preview());
    }
}
