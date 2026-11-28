Polska wersja / [English version](migration-2.0.en.md)

# Migracja z 1.0 do 2.0

Wersja 2.0.0 wprowadza poprawki bezpieczeństwa z audytu z listopada 2026 i zmienia publiczne API.

## Najpierw: tokeny w logach

Przykłady z dokumentacji 1.0 (`docs/authentication*.md`, `docs/ksef_tokens*.md`) i test
`access_token` wypisywały tokeny KSeF, tokeny dostępu lub ich fragmenty. Jeśli ich używałeś:

1. przejrzyj logi i wyniki CI z okresu użycia,
2. unieważnij tokeny KSeF (`revoke_ksef_token`) i zakończ sesje uwierzytelnienia
   (`revoke_session` / `revoke_current_session`), których wartości mogły trafić do logów,
3. usuń te wpisy z logów zgodnie z polityką retencji.

## Budowa klienta

- `KsefClient::new(env, context)` i `new_with_base(url, context)` zwracają `Result`. Kontekst jest
  walidowany (NIP wg wzorca KSeF, `InternalId` w postaci `NIP-NNNNN`; 15 cyfr jest
  normalizowanych, inne formaty są odrzucane).
- Konfiguracja przez `KsefClient::builder(env, context)` / `builder_with_base(url, context)`:
  `.transport_policy(..)`, `.limits(..)`, `.poll_policy(..)`, `.build()?`.
- Własny adres bazowy (np. bramka API z prefiksem ścieżki) wymaga HTTPS. Lokalny HTTP tylko z
  `TransportPolicy::local_testing()` — wyłącznie do testów.
- Pola `base_url`, `environment`, `context`, `client`, `auth_token`, `access_token`, `ksef_token`
  są prywatne. Odczyt: `base_url()`, `environment()`, `context()`, `auth_token()`,
  `access_token()`, `ksef_token()`. `url_for` usunięto (URL-e są budowane z segmentów).

## Transport

- Klient API nie podąża za przekierowaniami (token i podpisany XML nie trafią pod inny adres).
- Transfer części paczek (sesja wsadowa, eksport) idzie osobnym klientem bez tokenu, ciasteczek
  i domyślnych nagłówków. Adres musi spełniać `TransportPolicy`: HTTPS, host z listy
  dozwolonych (domyślnie `*.mf.gov.pl`), bez sieci lokalnych (sprawdzane także w wynikach DNS i
  po przekierowaniach). Jeżeli KSeF zwróci adresy na innym hoście, dodaj go:
  `TransportPolicy::production().allow_storage_host(".example.net")`.
- Blokada sieci lokalnych wyłącza dla transferów proxy systemowe (przy proxy nazwę rozwiązuje
  proxy i sprawdzenie DNS nie miałoby zastosowania).

## Stan uwierzytelnienia

- Poświadczenia należą do adresu i kontekstu klienta. `switch_context(..)` usuwa wszystkie
  poświadczenia; `clear_credentials()` czyści je jawnie.
- Ponowne uwierzytelnienie w tym samym kontekście działa jak dotąd: poprzedni token dostępu
  działa do chwili odebrania nowego.
- `load_ksef_token(token)` zwraca `Result` i odrzuca token innego kontekstu.
- `verifyCertificateChain`: domyślnie `false` na TEST/DEMO, na PRODUKCJI parametr nie jest
  wysyłany (produkcja zawsze weryfikuje łańcuch). Wybór jawny:
  `authenticate_by_xades_signature_with(xml, CertificateChainVerification::Verify)`.

## Stan synchronizacji (pobieranie przyrostowe)

- `IncrementalFetchState` ma pole `binding` (adres API i kontekst) i obsługuje serde. Stan innego
  adresu lub kontekstu daje `KsefError::InvalidState`.
- Stan jest zatwierdzany dopiero po pobraniu i weryfikacji eksportów **wszystkich** ról; po błędzie
  jest niezmieniony — wywołanie można po prostu powtórzyć.
- `ExportStatus` nie ma już `completed_date` i `package_expiration_date`; są w
  `ExportInvoicesStatusResponse` (zgodnie z kontraktem API).
- `ExportResult::archive()` zwraca całe archiwum (części według `ordinalNumber`).
  `unpack_package` waliduje archiwum — patrz przykład w [Pobieranie faktur](fetching_invoices.md).

## Model błędów

- Nowe warianty `KsefError` (enum jest `#[non_exhaustive]`): `InvalidIdentifier`, `UrlRejected`,
  `ResponseTooLarge`, `Integrity`, `PermissionOperationFailed`, `PollingBudgetExhausted`,
  `Operation`, `InvalidState`.
- `Operation { stage, references, source }`: etap i znane numery referencyjne (sesja, faktura,
  operacja, wysłane części). `err.reconciliation()` zwraca je, `err.root()` — błąd źródłowy;
  `status_code()` i `api_exception()` działają także dla błędów opakowanych.
- `ApiErrorRaw(u16, ErrorBody)`: treść odczytana z limitem; `Display`/`Debug` pokazują
  oczyszczony fragment (bez CR/LF i znaków sterujących), surowe bajty tylko przez
  `ErrorBody::raw_bytes()`.
- `RequestError` nie zawiera URL (podpisane adresy są poświadczeniem).
- Uprawnienia: status 410 (i każdy inny niż 200) to `PermissionOperationFailed` z numerem
  operacji. Biblioteka nie ponawia już operacji z innym identyfikatorem (wcześniej 410 dla
  `InternalId` powodowało ponowne nadanie na NIP jednostki nadrzędnej). Odpytywanie ma limit
  prób i czasu (`PollPolicy`).

## Inne

- Identyfikatory (`ReferenceNumber`, `KsefNumber`) są
  walidowane w `new`, `TryFrom`, `FromStr` i serde; `new` zwraca `Result`. Nieużywane typy `Nip`,
  `CertificateSerialNumber` i `InvoiceHash` usunięto.
- `FetchInvoiceResponse::hash` i `GetInvoiceUpoResponse::hash` to `Option<String>`: nagłówek
  `x-ms-meta-hash` jest sprawdzany z treścią; brak nagłówka = `None` (treść niezweryfikowana).
- `split_zip(content, max)` zwraca `Result`; `max` dotyczy rozmiaru **po** zaszyfrowaniu.
- `build_invoice_verification_url` zwraca `Result` (walidacja NIP, daty i skrótu).
- Podpis XAdES używa prawdziwej kanonikalizacji C14N / exc-C14N; dokument już podpisany jest
  odrzucany. `ksef_client::xades::verify_signature` weryfikuje cały podpis.
- `KsefClient::secret_str` usunięto — użyj `expose_secret()` z `secrecy::ExposeSecret`.
