[Polska wersja](fetching_invoices.md) / English version

__[Official Documentation](https://github.com/CIRFMF/ksef-docs/blob/main/pobieranie-faktur/pobieranie-faktur.md)__

# Fetching invoices

### 1. Fetching invoice metadata

```rust,ignore
let now = chrono::Utc::now();
let start_of_day = now.date_naive().and_hms_opt(0, 0, 0).unwrap().and_utc();
let from_date = start_of_day.to_rfc3339();
let to_date = (now + chrono::Duration::hours(1)).to_rfc3339();

let date_range = DateRangeBuilder::new()
    .date_type(DateType::Invoicing)
    .from(from_date.clone())
    .to(to_date.clone())
    .build()?;

let query = QueryCriteriaBuilder::new()
    .subject_type(SubjectType::Subject1)
    .date_range(date_range)
    .build()?;

let query_req = FetchInvoiceMetadataRequestBuilder::new()
    .query(query)
    .page_offset(0)
    .page_size(100)
    .build()?;

let metadata_resp = client.fetch_invoice_metadata(query_req.clone()).await?;
println!("Total results: {}", metadata_resp.total_results);
```

- `page_size` and `page_offset` control pagination. Pay attention to API limits and the size of result sets.

### `DateRangeBuilder`

- `date_type(DateType)` — required. Which date field to use for filtering. Available values: `Issue`, `Invoicing`, `PermanentStorage`.
- `from(String)` — required. Start of the range in RFC3339 format (e.g. "2024-02-01T00:00:00Z").
- `to(String)` — optional. End of the range (RFC3339). If omitted, treated as open-ended (up to now).
- `restrict_to_permanent_storage_hwm_date(bool)` — optional. If set, restricts the range in relation to permanent storage HWM (useful for incremental flows).

```rust,ignore
let date_range = DateRangeBuilder::new()
    .date_type(DateType::Invoicing)
    .from("2024-02-01T00:00:00Z")
    .to("2024-02-02T00:00:00Z")
    .restrict_to_permanent_storage_hwm_date(false)
    .build()?;
```

- Choose `DateType` based on the semantics you need (issue date vs invoicing date vs permanent storage).
- Use `chrono` to produce RFC3339 strings to avoid formatting errors.

### `QueryCriteriaBuilder`

Required:
- `subject_type(SubjectType)` — required. Which subject type to query (e.g. `Subject1`, `Subject2`, `Subject3`, `SubjectAuthorized`).
- `date_range(DateRange)` — required. Built with `DateRangeBuilder`.

Optional fields:
- `ksef_number(String)` — filter by exact KSeF number.
- `invoice_number(String)` — supplier invoice number.
- `amount(AmountFilter)` — amount filter (with `AmountType`: Brutto/Netto/Vat and optional `from`/`to`).
- `seller_nip(String)` — seller NIP.
- `buyer_identifier(BuyerIdentifier)` — buyer identifier type and optional value.
- `currency_codes(Vec<String>)` — currency codes, e.g. `["PLN", "EUR"]`.
- `invoicing_mode(InvoicingMode)` — `Online` or `Offline`.
- `is_self_invoicing(bool)` — filter self-invoiced documents.
- `form_type(FormType)` — document form (e.g. `FA`, `PEF`, `RR`).
- `invoice_types(Vec<InvoiceType>)` — list of invoice kinds (e.g. `Vat`, `Kor`).
- `has_attachment(bool)` — whether the invoice has an attachment.

```rust,ignore
let query = QueryCriteriaBuilder::new()
    .subject_type(SubjectType::Subject1)
    .date_range(date_range)
    .seller_nip("1234567890")
    .currency_codes(vec!["PLN".to_string()])
    .invoicing_mode(InvoicingMode::Offline)
    .has_attachment(false)
    .build()?;
```

- Combine only meaningful filters; unnecessary filters may undesirably narrow results.
- `BuyerIdentifier` contains `identifier_type: BuyerIdentifierType` and optional `value`.

### `FetchInvoiceMetadataRequestBuilder`

- `query(QueryCriteria)` — required. Criteria built by `QueryCriteriaBuilder`.
- `page_offset(i32)` — optional. Pagination offset (default 0).
- `page_size(i32)` — optional. Page size (results per page).

```rust,ignore
let req = FetchInvoiceMetadataRequestBuilder::new()
    .query(query)
    .page_offset(0)
    .page_size(100)
    .build()?;
```

### 2. Fetching a single invoice (XML)

If you know the invoice `ksefNumber` you can fetch its content:

```rust,ignore
use ksef_client::types::KsefNumber;

let ksef_number_str = /* KSeF invoice number as String */;
let ksef_number = KsefNumber::new(ksef_number_str)?;

let invoice = client.fetch_invoice(ksef_number).await?;
let xml_bytes = invoice.content; // Vec<u8>
let xml_text = String::from_utf8_lossy(&xml_bytes);
println!("Invoice XML:\n{}", xml_text);
```

- Note: Depending on configuration, the API might transfer encrypted bytes; the client typically returns decrypted bytes in `content`.

### 3. Exporting invoices

Export flow:
1. Generate encryption data (symmetric key + IV, with the symmetric key encrypted for the server),
2. Start export (`POST /v2/invoices/exports`),
3. Poll export status (`GET /v2/invoices/exports/{ref}`),
4. On success download the package parts, verify and decrypt them.

An export returns the parts of one ZIP archive: each part is downloaded, verified (HTTP status, sizes, SHA-256 of ciphertext and content) and decrypted. A single part is **not** a ZIP file of its own — the archive is the parts joined by `ordinalNumber` (`ExportResult::archive()`).

Safe extraction:
- `unpack_package` checks the archive: exactly one `_metadata.json`, only `<KSeF number>.xml` files listed in the metadata, no duplicates, directories or links, `invoiceCount` equal to the number of invoices, size and entry-count limits enforced while reading;
- file names on disk come only from the verified KSeF number, never from names in the archive;
- the target directory is **new** and private (`0700`); files are created with `create_new` (`0600`), so an existing file or link is an error instead of being overwritten.

```rust
use ksef_client::invoices::{FetchedInvoice, unpack_package};
use ksef_client::transport::Limits;
use ksef_client::types::KsefNumber;
use std::io::Write;
use std::path::Path;

/// Saves verified invoices into a new, private directory.
fn save_invoices(invoices: &[FetchedInvoice], dir: &Path) -> std::io::Result<()> {
    // A new directory only: an existing one (e.g. a planted link) is an error.
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(dir)?;
    for invoice in invoices {
        // File name only from the verified KSeF number.
        let number = KsefNumber::new(invoice.metadata.ksef_number.as_str())
            .map_err(std::io::Error::other)?;
        let path = dir.join(format!("{number}.xml"));
        // create_new: a name collision or an existing link is an error, not an overwrite.
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        options.open(&path)?.write_all(invoice.content.as_bytes())?;
    }
    Ok(())
}

# fn sample_package() -> (Vec<u8>, i64) {
#     let n = "6161425044-20261028-720184000005-41";
#     let meta = serde_json::json!({"invoices": [{"ksefNumber": n, "invoiceNumber": "F/1",
#         "issueDate": "2026-10-28", "invoicingDate": "2026-10-28T10:00:00Z",
#         "seller": {"nip": "6161425044"}, "buyer": {"identifier": {"type": "None"}},
#         "netAmount": 1.0, "grossAmount": 1.0, "vatAmount": 0.0, "currency": "PLN",
#         "invoicingMode": "Online", "invoiceType": "Vat",
#         "formCode": {"systemCode": "FA (3)", "schemaVersion": "1-0E", "value": "FA"},
#         "isSelfInvoicing": false, "hasAttachment": false, "invoiceHash": "x"}]});
#     let mut w = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
#     let o = zip::write::SimpleFileOptions::default();
#     w.start_file("_metadata.json", o).unwrap();
#     w.write_all(meta.to_string().as_bytes()).unwrap();
#     w.start_file(format!("{n}.xml"), o).unwrap();
#     w.write_all(b"<Faktura/>").unwrap();
#     (w.finish().unwrap().into_inner(), 1)
# }
# fn main() -> Result<(), Box<dyn std::error::Error>> {
// In an application: the result of `client.export_invoices(query).await?`.
// let export_result = client.export_invoices(query).await?;
// let archive = export_result.archive(); // Parts joined by ordinalNumber.
// let count = export_result.status.package.as_ref().map(|p| p.invoice_count).unwrap_or(0);
# let (archive, count) = sample_package();
let invoices = unpack_package(&archive, count, &Limits::default())?;
# let dir = std::env::temp_dir().join(format!("ksef-doc-{}", std::process::id()));
# let _ = std::fs::remove_dir_all(&dir);
save_invoices(&invoices, &dir)?;
# assert!(dir.join("6161425044-20261028-720184000005-41.xml").exists());
# assert!(save_invoices(&invoices, &dir).is_err(), "an existing directory is refused");
# std::fs::remove_dir_all(&dir)?;
# Ok(())
# }
```

### 4. Incremental fetching (HWM — High Water Mark)

For long-term synchronization it is recommended to use incremental fetching:
- Keep continuation state per `SubjectType` (e.g. `Subject1`, `Subject2`).
- Fetch a time window starting from the start point (default: last known HWM).
- After processing a package, update the continuation point:
  - if `isTruncated == true` → use `lastPermanentStorageDate` as the next start,
  - otherwise → use `permanentStorageHwmDate`.

Example using the helper:

```rust,ignore
let mut state = IncrementalFetchState::new();
let subject_types = vec![SubjectType::Subject1];
let default_start = chrono::Utc::now() - chrono::Duration::days(1);
let window_end = Some(chrono::Utc::now() + chrono::Duration::days(1));

let fetched_invoices = client
    .export_invoices_incrementally(&mut state, subject_types, window_end, default_start)
    .await?; // Returns a vector of unique invoices with metadata and content

println!("Incrementally fetched {} invoices", fetched_invoices.len());

for invoice in &fetched_invoices {
    println!(
        "Fetched invoice: {} (KSeF: {})",
        invoice.metadata.invoice_number, invoice.metadata.ksef_number
    );
}
```

- If an export response has `isTruncated`, repeat subsequent exports advancing the start point according to HWM rules until the full window is fetched.
