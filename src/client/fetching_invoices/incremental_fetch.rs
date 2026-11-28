use crate::client::KsefClient;
use crate::client::error::{IntegrityProblem, KsefError};
use crate::client::fetching_invoices::export_invoices::{ExportResult, InvoicePackageMetadata};
use crate::client::fetching_invoices::fetch_invoice_metadata::{
    DateRangeBuilder, DateType, InvoiceMetadata, QueryCriteriaBuilder, SubjectType,
};
use crate::client::http::{Limits, integrity};
use crate::client::ident::{IdentifierKind, validate};
use crate::client::traits::*;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::io::Read;

const METADATA_ENTRY: &str = "_metadata.json";

/// Where a synchronization cursor belongs: API address, context and role (subject type).
/// A state is never used for another address or context.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateBinding {
    pub base_url: String,
    pub context_type: String,
    pub context_value: String,
}

impl StateBinding {
    fn of(client: &KsefClient) -> Self {
        Self {
            base_url: client.base_url().to_string(),
            context_type: format!("{:?}", client.context().id_type),
            context_value: client.context().value.clone(),
        }
    }
}

/// Continuation points of incremental synchronization, per role (subject type).
///
/// The state is updated only after the exports of **all** requested roles were downloaded and
/// verified; after an error (or a cancelled future) it is exactly as before the call. It can be
/// persisted with serde; [`StateBinding`] ties it to one API address and context.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IncrementalFetchState {
    pub continuation_points: HashMap<String, DateTime<Utc>>,
    #[serde(default)]
    pub binding: Option<StateBinding>,
}

fn role_key(subject_type: &SubjectType) -> String {
    format!("{:?}", subject_type)
}

impl IncrementalFetchState {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get_start_date(
        &self,
        subject_type: &SubjectType,
        default_start: DateTime<Utc>,
    ) -> DateTime<Utc> {
        self.continuation_points
            .get(&role_key(subject_type))
            .cloned()
            .unwrap_or(default_start)
    }

    fn check_binding(&self, client: &KsefClient) -> Result<(), KsefError> {
        match &self.binding {
            Some(b) if *b != StateBinding::of(client) => Err(KsefError::InvalidState(
                "incremental-fetch state belongs to another API address or context".to_string(),
            )),
            _ => Ok(()),
        }
    }

    /// Computes the next continuation point for an export started at `start`:
    /// `lastPermanentStorageDate` for a truncated package, `permanentStorageHwmDate` otherwise.
    /// The point must parse, must not move backwards, must not pass `window_end`, and a
    /// truncated package must make progress.
    pub(crate) fn next_point(
        export_result: &ExportResult,
        start: DateTime<Utc>,
        window_end: Option<DateTime<Utc>>,
    ) -> Result<DateTime<Utc>, KsefError> {
        let package = export_result
            .status
            .package
            .as_ref()
            .ok_or_else(|| integrity("export status", IntegrityProblem::InvalidMetadata))?;
        let raw = if package.is_truncated {
            package.last_permanent_storage_date.as_deref()
        } else {
            package.permanent_storage_hwm_date.as_deref()
        }
        .ok_or_else(|| integrity("continuation point", IntegrityProblem::InvalidDate))?;
        let point = DateTime::parse_from_rfc3339(raw)
            .map_err(|_| integrity("continuation point", IntegrityProblem::InvalidDate))?
            .with_timezone(&Utc);
        if point < start {
            return Err(integrity(
                "continuation point",
                IntegrityProblem::InvalidDate,
            ));
        }
        if let Some(end) = window_end
            && point > end
        {
            return Err(integrity(
                "continuation point",
                IntegrityProblem::InvalidDate,
            ));
        }
        if point > Utc::now() + chrono::Duration::days(1) {
            return Err(integrity(
                "continuation point",
                IntegrityProblem::InvalidDate,
            ));
        }
        if package.is_truncated && point == start {
            return Err(integrity(
                "continuation point",
                IntegrityProblem::NoProgress,
            ));
        }
        Ok(point)
    }
}

/// An invoice from an export package. `Debug` shows only the KSeF number and the size: the
/// content contains personal and business data.
pub struct FetchedInvoice {
    pub metadata: InvoiceMetadata,
    pub content: String,
}

impl fmt::Debug for FetchedInvoice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FetchedInvoice")
            .field("ksef_number", &self.metadata.ksef_number)
            .field("content_len", &self.content.len())
            .finish_non_exhaustive()
    }
}

/// Number of entries declared by the end-of-central-directory record (ZIP64 aware). The `zip`
/// crate indexes entries by name and silently merges entries with the same name, so comparing
/// this number with the crate's entry count detects duplicate names.
fn declared_entries(archive: &[u8]) -> Option<u64> {
    const EOCD: [u8; 4] = [0x50, 0x4b, 0x05, 0x06];
    const ZIP64_LOCATOR: [u8; 4] = [0x50, 0x4b, 0x06, 0x07];
    const ZIP64_EOCD: [u8; 4] = [0x50, 0x4b, 0x06, 0x06];
    let le16 = |b: &[u8]| u64::from(u16::from_le_bytes([b[0], b[1]]));
    let min_start = archive.len().saturating_sub(22 + 65_535);
    let eocd = (min_start..=archive.len().checked_sub(22)?)
        .rev()
        .find(|&i| archive[i..i + 4] == EOCD)?;
    let total = le16(&archive[eocd + 10..eocd + 12]);
    if total != 0xFFFF {
        return Some(total);
    }
    let loc = eocd.checked_sub(20)?;
    if archive[loc..loc + 4] != ZIP64_LOCATOR {
        return Some(total);
    }
    let off = usize::try_from(u64::from_le_bytes(
        archive[loc + 8..loc + 16].try_into().ok()?,
    ))
    .ok()?;
    let rec = archive.get(off..off + 40)?;
    if rec[..4] != ZIP64_EOCD {
        return None;
    }
    Some(u64::from_le_bytes(rec[32..40].try_into().ok()?))
}

fn read_entry(
    file: &mut impl Read,
    limit: u64,
    budget: &mut u64,
    what: &str,
) -> Result<Vec<u8>, KsefError> {
    let mut out = Vec::new();
    let cap = limit.min(*budget);
    file.take(cap + 1)
        .read_to_end(&mut out)
        .map_err(|_| integrity(what, IntegrityProblem::InvalidArchive))?;
    if out.len() as u64 > cap {
        return Err(KsefError::ResponseTooLarge {
            what: "archive entry",
            limit: cap,
        });
    }
    *budget -= out.len() as u64;
    Ok(out)
}

/// Unpacks and validates an export package (the parts already joined in order):
/// exactly one `_metadata.json`, one `<ksefNumber>.xml` per listed invoice and nothing else, no
/// duplicate entries or KSeF numbers, `invoiceCount` equal to the number of invoices. Size and
/// count limits are enforced while reading, independent of what the archive declares.
pub fn unpack_package(
    archive: &[u8],
    invoice_count: i64,
    limits: &Limits,
) -> Result<Vec<FetchedInvoice>, KsefError> {
    let what = "export package";
    if archive.is_empty() {
        return if invoice_count == 0 {
            Ok(Vec::new())
        } else {
            Err(integrity(what, IntegrityProblem::MissingMetadata))
        };
    }
    let mut zip = zip::ZipArchive::new(std::io::Cursor::new(archive))
        .map_err(|_| integrity(what, IntegrityProblem::InvalidArchive))?;
    match declared_entries(archive) {
        Some(n) if n == zip.len() as u64 => {}
        Some(_) => return Err(integrity(what, IntegrityProblem::DuplicateEntry)),
        None => return Err(integrity(what, IntegrityProblem::InvalidArchive)),
    }
    if zip.len() > limits.archive_entries {
        return Err(KsefError::ResponseTooLarge {
            what: "number of archive entries",
            limit: limits.archive_entries as u64,
        });
    }
    let mut budget = limits.archive_total;
    let mut names = HashSet::new();
    let mut xml_by_number: HashMap<String, String> = HashMap::new();
    let mut metadata: Option<InvoicePackageMetadata> = None;
    for i in 0..zip.len() {
        let mut file = zip
            .by_index(i)
            .map_err(|_| integrity(what, IntegrityProblem::InvalidArchive))?;
        let name = file
            .name()
            .map_err(|_| integrity(what, IntegrityProblem::InvalidArchive))?
            .into_owned();
        if !names.insert(name.clone()) {
            return Err(integrity(what, IntegrityProblem::DuplicateEntry));
        }
        if file.is_dir() || file.is_symlink() {
            return Err(integrity(what, IntegrityProblem::UnexpectedEntry));
        }
        if name == METADATA_ENTRY {
            let bytes = read_entry(&mut file, limits.archive_metadata, &mut budget, what)?;
            metadata = Some(
                serde_json::from_slice(&bytes)
                    .map_err(|_| integrity(what, IntegrityProblem::InvalidMetadata))?,
            );
        } else if let Some(number) = name.strip_suffix(".xml") {
            if validate("archive entry", IdentifierKind::KsefNumber, number).is_err() {
                return Err(integrity(what, IntegrityProblem::UnexpectedEntry));
            }
            let bytes = read_entry(&mut file, limits.archive_entry, &mut budget, what)?;
            let xml = String::from_utf8(bytes)
                .map_err(|_| integrity(what, IntegrityProblem::InvalidArchive))?;
            xml_by_number.insert(number.to_string(), xml);
        } else {
            return Err(integrity(what, IntegrityProblem::UnexpectedEntry));
        }
    }
    let metadata = metadata.ok_or_else(|| integrity(what, IntegrityProblem::MissingMetadata))?;
    let mut seen = HashSet::new();
    let mut invoices = Vec::with_capacity(metadata.invoices.len());
    for meta in metadata.invoices {
        if !seen.insert(meta.ksef_number.clone()) {
            return Err(integrity(what, IntegrityProblem::DuplicateEntry));
        }
        let content = xml_by_number
            .remove(&meta.ksef_number)
            .ok_or_else(|| integrity(what, IntegrityProblem::MissingInvoice))?;
        invoices.push(FetchedInvoice {
            metadata: meta,
            content,
        });
    }
    if !xml_by_number.is_empty() {
        return Err(integrity(what, IntegrityProblem::UnexpectedEntry));
    }
    let expected = u64::try_from(invoice_count)
        .map_err(|_| integrity(what, IntegrityProblem::InvalidMetadata))?;
    if invoices.len() as u64 != expected {
        return Err(integrity(
            what,
            IntegrityProblem::InvoiceCountMismatch {
                expected,
                actual: invoices.len() as u64,
            },
        ));
    }
    Ok(invoices)
}

/// Incremental synchronization (PermanentStorage dates, HWM) for the given roles.
///
/// For every role: export from the role's continuation point, download and verify the parts,
/// join them by `ordinalNumber`, unpack and validate the package, compute the next point. The
/// state is committed only when all roles succeeded; invoices seen in more than one role are
/// returned once (exact KSeF-number match).
pub async fn fetch_invoices_incrementally(
    client: &KsefClient,
    state: &mut IncrementalFetchState,
    subject_types: Vec<SubjectType>,
    window_end: Option<DateTime<Utc>>,
    default_start: DateTime<Utc>,
) -> Result<Vec<FetchedInvoice>, KsefError> {
    state.check_binding(client)?;
    let mut all_fetched_invoices = Vec::new();
    let mut processed_ksef_numbers = HashSet::new();
    let mut new_points = Vec::new();

    for subject_type in subject_types {
        let start_date = state.get_start_date(&subject_type, default_start);

        if let Some(end) = window_end
            && start_date >= end
        {
            continue;
        }

        let mut dr_builder = DateRangeBuilder::new()
            .date_type(DateType::PermanentStorage)
            .from(start_date.to_rfc3339())
            .restrict_to_permanent_storage_hwm_date(true);

        if let Some(end_dt) = window_end.as_ref() {
            dr_builder = dr_builder.to(end_dt.to_rfc3339());
        }

        let date_range = dr_builder.build().map_err(|e| {
            KsefError::ApplicationError(0, format!("Failed to build DateRange: {}", e))
        })?;

        let query = QueryCriteriaBuilder::new()
            .subject_type(subject_type.clone())
            .date_range(date_range)
            .build()
            .map_err(|e| {
                KsefError::ApplicationError(0, format!("Failed to build QueryCriteria: {}", e))
            })?;

        let export_result = client.export_invoices(query).await?;
        let next = IncrementalFetchState::next_point(&export_result, start_date, window_end)?;
        let invoice_count = export_result
            .status
            .package
            .as_ref()
            .map(|p| p.invoice_count)
            .unwrap_or(0);
        let archive = export_result.archive();
        let limits = client.limits().clone();
        let invoices =
            tokio::task::spawn_blocking(move || unpack_package(&archive, invoice_count, &limits))
                .await
                .map_err(|e| KsefError::RuntimeError(format!("unpack task: {e}")))??;

        for invoice in invoices {
            if processed_ksef_numbers.insert(invoice.metadata.ksef_number.clone()) {
                all_fetched_invoices.push(invoice);
            }
        }
        new_points.push((role_key(&subject_type), next));
    }

    // Commit only after every role succeeded.
    for (key, point) in new_points {
        state.continuation_points.insert(key, point);
    }
    state.binding = Some(StateBinding::of(client));
    Ok(all_fetched_invoices)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use zip::write::SimpleFileOptions;

    const K1: &str = "6161425044-20261028-720184000005-41";
    const K2: &str = "6161425044-20261028-720184000006-42";

    fn meta_json(numbers: &[&str]) -> String {
        let items: Vec<String> = numbers
            .iter()
            .map(|n| {
                format!(
                    r#"{{"ksefNumber":"{n}","invoiceNumber":"F/1","issueDate":"2026-10-28",
                    "invoicingDate":"2026-10-28T10:00:00Z","seller":{{"nip":"6161425044"}},
                    "buyer":{{"identifier":{{"type":"None"}}}},"netAmount":1.0,"grossAmount":1.0,
                    "vatAmount":0.0,"currency":"PLN","invoicingMode":"Online","invoiceType":"Vat",
                    "formCode":{{"systemCode":"FA (3)","schemaVersion":"1-0E","value":"FA"}},
                    "isSelfInvoicing":false,"hasAttachment":false,"invoiceHash":"x"}}"#
                )
            })
            .collect();
        format!(r#"{{"invoices":[{}]}}"#, items.join(","))
    }

    fn zip_of(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut w = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        for (name, data) in entries {
            w.start_file(*name, SimpleFileOptions::default()).unwrap();
            w.write_all(data).unwrap();
        }
        w.finish().unwrap().into_inner()
    }

    fn problem(r: Result<Vec<FetchedInvoice>, KsefError>) -> IntegrityProblem {
        match r {
            Err(KsefError::Integrity { problem, .. }) => problem,
            other => panic!("expected integrity error, got {other:?}"),
        }
    }

    #[test]
    fn valid_package_and_exact_names() {
        serde_json::from_str::<InvoicePackageMetadata>(&meta_json(&[K1]))
            .expect("fixture matches InvoiceMetadata");
        let m = meta_json(&[K1, K2]);
        let z = zip_of(&[
            (METADATA_ENTRY, m.as_bytes()),
            (&format!("{K1}.xml"), b"<a/>"),
            (&format!("{K2}.xml"), b"<b/>"),
        ]);
        let invoices = unpack_package(&z, 2, &Limits::default()).unwrap();
        assert_eq!(invoices.len(), 2);
        assert_eq!(invoices[0].content, "<a/>");
        // Debug hides the content.
        assert!(!format!("{:?}", invoices[0]).contains("<a/>"));
    }

    #[test]
    fn package_validation_errors() {
        let l = Limits::default();
        let m1 = meta_json(&[K1]);
        let x1 = format!("{K1}.xml");
        // Missing XML.
        let z = zip_of(&[(METADATA_ENTRY, m1.as_bytes())]);
        assert_eq!(
            problem(unpack_package(&z, 1, &l)),
            IntegrityProblem::MissingInvoice
        );
        // Missing metadata.
        let z = zip_of(&[(&x1, b"<a/>")]);
        assert_eq!(
            problem(unpack_package(&z, 1, &l)),
            IntegrityProblem::MissingMetadata
        );
        // Name that only contains the number (was accepted by `contains`).
        let z = zip_of(&[
            (METADATA_ENTRY, m1.as_bytes()),
            (&format!("x{K1}.xml"), b"<a/>"),
        ]);
        assert_eq!(
            problem(unpack_package(&z, 1, &l)),
            IntegrityProblem::UnexpectedEntry
        );
        // Path in the name.
        let z = zip_of(&[
            (METADATA_ENTRY, m1.as_bytes()),
            (&format!("../{K1}.xml"), b"<a/>"),
        ]);
        assert_eq!(
            problem(unpack_package(&z, 1, &l)),
            IntegrityProblem::UnexpectedEntry
        );
        // Duplicate KSeF number in metadata.
        let m = meta_json(&[K1, K1]);
        let z = zip_of(&[(METADATA_ENTRY, m.as_bytes()), (&x1, b"<a/>")]);
        assert_eq!(
            problem(unpack_package(&z, 2, &l)),
            IntegrityProblem::DuplicateEntry
        );
        // invoiceCount mismatch.
        let z = zip_of(&[(METADATA_ENTRY, m1.as_bytes()), (&x1, b"<a/>")]);
        assert!(matches!(
            problem(unpack_package(&z, 2, &l)),
            IntegrityProblem::InvoiceCountMismatch { .. }
        ));
        // Not a ZIP (e.g. parts joined in the wrong order).
        assert_eq!(
            problem(unpack_package(b"garbage", 1, &l)),
            IntegrityProblem::InvalidArchive
        );
    }

    #[test]
    fn duplicate_archive_entry_is_rejected() {
        // Build an archive with two entries, then rename the second to the first (same length)
        // in the local and central headers.
        let m1 = meta_json(&[K1]);
        let z = zip_of(&[
            (METADATA_ENTRY, m1.as_bytes()),
            (&format!("{K1}.xml"), b"<a/>"),
            (&format!("{K2}.xml"), b"<b/>"),
        ]);
        let (from, to) = (K2.as_bytes(), K1.as_bytes());
        let mut dup = z.clone();
        let mut i = 0;
        while i + from.len() <= dup.len() {
            if &dup[i..i + from.len()] == from {
                dup[i..i + from.len()].copy_from_slice(to);
            }
            i += 1;
        }
        let r = unpack_package(&dup, 1, &Limits::default());
        assert!(
            matches!(
                r,
                Err(KsefError::Integrity {
                    problem: IntegrityProblem::DuplicateEntry,
                    ..
                })
            ),
            "{r:?}"
        );
    }

    #[test]
    fn valid_empty_export() {
        let m = meta_json(&[]);
        let z = zip_of(&[(METADATA_ENTRY, m.as_bytes())]);
        assert!(
            unpack_package(&z, 0, &Limits::default())
                .unwrap()
                .is_empty()
        );
        assert!(
            unpack_package(&[], 0, &Limits::default())
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn limits_are_enforced_while_reading() {
        let m1 = meta_json(&[K1]);
        let x1 = format!("{K1}.xml");
        let big = vec![b'a'; 10_000];
        let z = zip_of(&[(METADATA_ENTRY, m1.as_bytes()), (&x1, &big)]);
        let limits = Limits {
            archive_entry: 1000,
            ..Limits::default()
        };
        assert!(matches!(
            unpack_package(&z, 1, &limits),
            Err(KsefError::ResponseTooLarge { .. })
        ));
        let limits = Limits {
            archive_total: 2000,
            ..Limits::default()
        };
        assert!(matches!(
            unpack_package(&z, 1, &limits),
            Err(KsefError::ResponseTooLarge { .. })
        ));
        let limits = Limits {
            archive_entries: 1,
            ..Limits::default()
        };
        assert!(matches!(
            unpack_package(&z, 1, &limits),
            Err(KsefError::ResponseTooLarge { .. })
        ));
    }
}
