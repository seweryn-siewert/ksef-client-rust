use crate::client::KsefClient;
use crate::client::error::KsefError;
use crate::client::ident::IdentifierKind;
use crate::client::param;
use crate::client::routes;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use tokio::time::sleep;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetInvoiceStatusResponse {
    pub ordinal_number: i32,
    pub invoice_number: Option<String>,
    #[serde(rename = "ksefNumber")]
    pub ksef_number: Option<String>,
    #[serde(rename = "referenceNumber")]
    pub reference_number: String,
    pub invoice_hash: String,
    pub invoice_file_name: Option<String>,
    pub acquisition_date: Option<DateTime<Utc>>,
    pub invoicing_date: DateTime<Utc>,
    pub permanent_storage_date: Option<DateTime<Utc>>,
    pub upo_download_url: Option<String>,
    pub upo_download_url_expiration_date: Option<DateTime<Utc>>,
    pub invoicing_mode: Option<String>,
    #[serde(rename = "status")]
    pub invoice_status: InvoiceStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InvoiceStatus {
    pub code: i32,
    pub description: String,
    pub details: Option<Vec<String>>,
    pub extensions: Option<HashMap<String, String>>,
}

pub async fn get_invoice_status(
    client: &KsefClient,
    session_reference_number: &str,
    invoice_reference_number: &str,
) -> Result<GetInvoiceStatusResponse, KsefError> {
    let url = client.api_url(
        routes::SESSION_INVOICE,
        &[
            param(
                "session_reference_number",
                IdentifierKind::ReferenceNumber,
                session_reference_number,
            ),
            param(
                "invoice_reference_number",
                IdentifierKind::ReferenceNumber,
                invoice_reference_number,
            ),
        ],
    )?;

    let access_token = client.bearer()?;
    let poll = client.poll_policy();
    let start = std::time::Instant::now();
    let mut attempts = 0u32;

    loop {
        attempts += 1;

        let resp = client
            .send(
                client
                    .api()
                    .get(url.clone())
                    .header("Accept", "application/json")
                    .bearer_auth(access_token),
            )
            .await?;

        let parsed: GetInvoiceStatusResponse = client.read_json(resp).await?;

        if parsed.invoice_status.code == 100 || parsed.invoice_status.code == 150 {
            if attempts >= poll.max_attempts || start.elapsed() + poll.interval > poll.max_elapsed {
                return Err(KsefError::PollingBudgetExhausted {
                    operation: "invoice status",
                    reference_number: invoice_reference_number.to_string(),
                    attempts,
                    elapsed: start.elapsed(),
                });
            }
            sleep(poll.interval).await;
            continue;
        }

        return Ok(parsed);
    }
}
