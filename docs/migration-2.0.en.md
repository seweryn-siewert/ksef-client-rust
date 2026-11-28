[Polska wersja](migration-2.0.md) / English version

# Migrating from 1.0 to 2.0

Version 2.0.0 contains the security fixes of the November 2026 audit and changes the public API.

## First: tokens in logs

Examples in the 1.0 documentation (`docs/authentication*.md`, `docs/ksef_tokens*.md`) and the
`access_token` test printed KSeF tokens, access tokens or fragments of them. If you used them:

1. review logs and CI output from that period,
2. revoke the KSeF tokens (`revoke_ksef_token`) and end the authentication sessions
   (`revoke_session` / `revoke_current_session`) whose values may have reached the logs,
3. remove those entries according to your retention policy.

## Building the client

- `KsefClient::new(env, context)` and `new_with_base(url, context)` return `Result`. The context
  is validated (NIP per the KSeF pattern, `InternalId` as `NIP-NNNNN`; 15 digits are normalized,
  other formats are rejected).
- Configuration via `KsefClient::builder(env, context)` / `builder_with_base(url, context)`:
  `.transport_policy(..)`, `.limits(..)`, `.poll_policy(..)`, `.build()?`.
- A custom base URL (e.g. an API gateway with a path prefix) requires HTTPS. Local HTTP only with
  `TransportPolicy::local_testing()` — for tests only.
- The fields `base_url`, `environment`, `context`, `client`, `auth_token`, `access_token`,
  `ksef_token` are private. Read them with `base_url()`, `environment()`, `context()`,
  `auth_token()`, `access_token()`, `ksef_token()`. `url_for` was removed (URLs are built from
  segments).

## Transport

- The API client does not follow redirects (the token and signed XML never go to another address).
- Part transfers (batch session, export) use a separate client without the token, cookies or
  default headers. The URL must satisfy the `TransportPolicy`: HTTPS, a host on the allowed list
  (default `*.mf.gov.pl`), no local networks (also checked on DNS results and after redirects).
  If KSeF returns URLs on another host, add it:
  `TransportPolicy::production().allow_storage_host(".example.net")`.
- Blocking local networks disables system proxies for transfers (with a proxy the name is
  resolved by the proxy, so the DNS check would not apply).

## Authentication state

- Credentials belong to the client's address and context. `switch_context(..)` removes all
  credentials; `clear_credentials()` clears them explicitly.
- Re-authenticating in the same context works as before: the previous access token keeps working
  until the new one is redeemed.
- `load_ksef_token(token)` returns `Result` and rejects a token of another context.
- `verifyCertificateChain`: `false` by default on TEST/DEMO; on PRODUCTION the parameter is not
  sent (production always verifies the chain). Explicit choice:
  `authenticate_by_xades_signature_with(xml, CertificateChainVerification::Verify)`.

## Sync state (incremental fetching)

- `IncrementalFetchState` has a `binding` field (API address and context) and supports serde. A
  state of another address or context gives `KsefError::InvalidState`.
- The state is committed only after the exports of **all** roles were downloaded and verified;
  after an error it is unchanged, so the call can simply be repeated.
- `ExportStatus` no longer has `completed_date` and `package_expiration_date`; they are in
  `ExportInvoicesStatusResponse` (as in the API contract).
- `ExportResult::archive()` returns the whole archive (parts by `ordinalNumber`).
  `unpack_package` validates it — see the example in [Fetching invoices](fetching_invoices.en.md).

## Error model

- New `KsefError` variants (the enum is `#[non_exhaustive]`): `InvalidIdentifier`,
  `UrlRejected`, `ResponseTooLarge`, `Integrity`, `PermissionOperationFailed`,
  `PollingBudgetExhausted`, `Operation`, `InvalidState`.
- `Operation { stage, references, source }`: the stage and known reference numbers (session,
  invoice, operation, uploaded parts). `err.reconciliation()` returns them, `err.root()` the
  source error; `status_code()` and `api_exception()` also work on wrapped errors.
- `ApiErrorRaw(u16, ErrorBody)`: the body is read with a limit; `Display`/`Debug` show a
  sanitized excerpt (no CR/LF or control characters), raw bytes only via `ErrorBody::raw_bytes()`.
- `RequestError` does not contain the URL (signed addresses are credentials).
- Permissions: status 410 (and any status other than 200) is `PermissionOperationFailed` with the
  operation reference number. The library no longer resubmits an operation with another
  identifier (previously 410 for an `InternalId` caused a new grant on the parent NIP). Polling
  is limited in attempts and time (`PollPolicy`).

## Other

- Identifiers (`ReferenceNumber`, `KsefNumber`) are validated in
  `new`, `TryFrom`, `FromStr` and serde; `new` returns `Result`. The unused types `Nip`,
  `CertificateSerialNumber` and `InvoiceHash` were removed.
- `FetchInvoiceResponse::hash` and `GetInvoiceUpoResponse::hash` are `Option<String>`: the
  `x-ms-meta-hash` header is checked against the content; a missing header gives `None` (content
  not verified).
- `split_zip(content, max)` returns `Result`; `max` is the size **after** encryption.
- `build_invoice_verification_url` returns `Result` (NIP, date and hash are validated).
- The XAdES signature uses real C14N / exc-C14N canonicalization; an already signed document is
  rejected. `ksef_client::xades::verify_signature` verifies the whole signature.
- `KsefClient::secret_str` was removed — use `expose_secret()` from `secrecy::ExposeSecret`.
