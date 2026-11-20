Polska wersja / [English version](fetching_invoices.en.md)

__[Oficjalna Dokumentacja](https://github.com/CIRFMF/ksef-docs/blob/main/pobieranie-faktur/pobieranie-faktur.md)__

# Pobieranie faktur

### 1. Pobieranie metadanych faktur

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

- `page_size` i `page_offset` kontrolują paginację. Zwróć uwagę na limity API i rozmiar wyników.

### `DateRangeBuilder`

- `date_type(DateType)` — wymagane. Typ daty, dostępne wartości: `Issue`, `Invoicing`, `PermanentStorage`.
- `from(String)` — wymagane. Początek zakresu w formacie RFC3339 (np. "2024-02-01T00:00:00Z").
- `to(String)` — opcjonalne. Koniec zakresu (RFC3339). Jeżeli puste, oznacza „do teraz”.
- `restrict_to_permanent_storage_hwm_date(bool)` — opcjonalne. Flaga, która wskazuje czy zakres ma być ograniczony do wartości HWM (przydatne w scenariuszach przyrostowych).

```rust,ignore
let date_range = DateRangeBuilder::new()
    .date_type(DateType::Invoicing)
    .from("2024-02-01T00:00:00Z")
    .to("2024-02-02T00:00:00Z")
    .restrict_to_permanent_storage_hwm_date(false)
    .build()?;
```

- `DateType` wybierasz w zależności od tego, po jakim znaczeniu dat chcesz filtrować (data wystawienia, data księgowania itp.).
- `from` i `to` powinny być poprawnie zserializowane do RFC3339 — warto użyć `chrono` do generacji tych wartości.


### `QueryCriteriaBuilder`

Wymagane:
- `subject_type(SubjectType)` — wymagane. Typ podmiotu (np. `Subject1`, `Subject2`, `Subject3`, `SubjectAuthorized`).
- `date_range(DateRange)` — wymagane. Zakres dat utworzony z `DateRangeBuilder`.

Opcjonalne pola:
- `ksef_number(String)` — numer KSeF.
- `invoice_number(String)` — numer faktury nadany przez wystawcę.
- `amount(AmountFilter)` — filtr po kwocie (z typem: Brutto/Netto/Vat oraz opcjonalnym zakresem from/to).
- `seller_nip(String)` — NIP sprzedawcy.
- `buyer_identifier(BuyerIdentifier)` — typ i opcjonalna wartość identyfikatora nabywcy.
- `currency_codes(Vec<String>)` — lista kodów walut (np. ["PLN", "EUR"]).
- `invoicing_mode(InvoicingMode)` — `Online` lub `Offline`.
- `is_self_invoicing(bool)` — filtr faktur samofakturowanych.
- `form_type(FormType)` — typ dokumentu (np. `FA`, `PEF`, `RR`).
- `invoice_types(Vec<InvoiceType>)` — lista typów faktur (np. `Vat`, `Kor`).
- `has_attachment(bool)` — czy faktura ma załącznik.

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

### `FetchInvoiceMetadataRequestBuilder`

- `query(QueryCriteria)` — wymagane. Kryteria wyszukiwania (zbudowane przez `QueryCriteriaBuilder`).
- `page_offset(i32)` — opcjonalne. Offset paginacji (domyślnie 0).
- `page_size(i32)` — opcjonalne. Rozmiar strony (ile wyników na jedną stronę).

```rust,ignore
let req = FetchInvoiceMetadataRequestBuilder::new()
    .query(query)
    .page_offset(0)
    .page_size(100)
    .build()?;
```

### 2. Pobieranie pojedynczej faktury (XML)

Jeżeli znasz `ksefNumber` (numer KSeF) faktury, możesz pobrać jej treść

```rust,ignore
use ksef_client::types::KsefNumber;

let ksef_number_str = /* numer KSeF faktury jako String */;
let ksef_number = KsefNumber::new(ksef_number_str)?;

let invoice = client.fetch_invoice(ksef_number).await?;
let xml_bytes = invoice.content; // Vec<u8>
let xml_text = String::from_utf8_lossy(&xml_bytes);
println!("Invoice XML:\n{}", xml_text);
```

### 3. Eksportowanie faktur

Eksport to flow, które:
1. Generuje dane szyfrujące (symetryczny klucz + IV i zaszyfrowany klucz wysyłany do KSeF),
2. Uruchamia eksport (`POST /v2/invoices/exports`),
3. Polluje status eksportu (`GET /v2/invoices/exports/{ref}`),
4. Po sukcesie pobiera części paczki, sprawdza je i odszyfrowuje.



Eksport zwraca części jednego archiwum ZIP: każda część jest pobrana, sprawdzona (status HTTP, rozmiary, SHA-256 szyfrogramu i treści) i odszyfrowana. Pojedyncza część **nie jest** samodzielnym plikiem ZIP — archiwum to części połączone według `ordinalNumber` (`ExportResult::archive()`).

Bezpieczne rozpakowanie:
- `unpack_package` sprawdza archiwum: dokładnie jeden `_metadata.json`, tylko pliki `<numer KSeF>.xml` z metadanych, bez duplikatów, katalogów i linków, `invoiceCount` zgodne z liczbą faktur, limity rozmiaru i liczby wpisów egzekwowane podczas odczytu;
- nazwy plików na dysku pochodzą wyłącznie ze zweryfikowanego numeru KSeF, nigdy z nazw w archiwum;
- katalog docelowy jest **nowy** i prywatny (`0700`); pliki są tworzone z `create_new` (`0600`), więc istniejący plik lub link powoduje błąd zamiast nadpisania.

```rust
use ksef_client::invoices::{FetchedInvoice, unpack_package};
use ksef_client::transport::Limits;
use ksef_client::types::KsefNumber;
use std::io::Write;
use std::path::Path;

/// Zapisuje zweryfikowane faktury w nowym, prywatnym katalogu.
fn save_invoices(invoices: &[FetchedInvoice], dir: &Path) -> std::io::Result<()> {
    // Tylko nowy katalog: istniejący (np. podstawiony link) jest błędem.
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(dir)?;
    for invoice in invoices {
        // Nazwa pliku tylko ze zweryfikowanego numeru KSeF.
        let number = KsefNumber::new(invoice.metadata.ksef_number.as_str())
            .map_err(std::io::Error::other)?;
        let path = dir.join(format!("{number}.xml"));
        // create_new: kolizja nazw albo istniejący link to błąd, nie nadpisanie.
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
// W aplikacji: wynik `client.export_invoices(query).await?`.
// let export_result = client.export_invoices(query).await?;
// let archive = export_result.archive(); // Części połączone według ordinalNumber.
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

### 4. Przyrostowe pobieranie (HWM — High Water Mark)

Dla synchronizacji długoterminowej zalecane jest pobieranie przyrostowe. Idea:
- Utrzymuj stan kontynuacji osobno dla każdego `SubjectType` (np. `Subject1`, `Subject2`).
- Pobieraj okno czasowe (window) zaczynając od punktu startowego (domyślnie ostatni znany HWM).
- Po każdej udanej paczce aktualizuj punkt kontynuacji:
  - jeżeli `isTruncated == true` → użyj `lastPermanentStorageDate` jako kolejnego punktu startowego,
  - w przeciwnym razie → użyj `permanentStorageHwmDate`.

Przykład użycia helpera:

```rust,ignore
let mut state = IncrementalFetchState::new();
let subject_types = vec![SubjectType::Subject1];
let default_start = chrono::Utc::now() - chrono::Duration::days(1);
let window_end = Some(chrono::Utc::now() + chrono::Duration::days(1));

let fetched_invoices = client
    .export_invoices_incrementally(&mut state, subject_types, window_end, default_start)
    .await?; // Zwraca wektor unikatowych faktur z metadanymi i treścią

println!("Incrementally fetched {} invoices", fetched_invoices.len());

for invoice in &fetched_invoices {
    println!(
        "Fetched invoice: {} (KSeF: {})",
        invoice.metadata.invoice_number, invoice.metadata.ksef_number
    );
}
```

- Jeżeli eksport był `isTruncated`, trzeba powtórzyć kolejne wywołania eksportu, przesuwając punkt startowy zgodnie z regułą HWM, aż do momentu, gdy wszystkie dane w oknie zostaną pobrane.
