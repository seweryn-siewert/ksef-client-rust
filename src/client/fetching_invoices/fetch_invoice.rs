use crate::client::KsefClient;
use crate::client::error::KsefError;
use crate::client::ident::IdentifierKind;
use crate::client::param;
use crate::client::routes;
use crate::client::types::KsefNumber;
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Clone)]
pub struct FetchInvoiceResponse {
    pub content: Vec<u8>,
    /// Value of the `x-ms-meta-hash` header, verified against `content`; `None` when KSeF did
    /// not send the header (the content is then not verified).
    pub hash: Option<String>,
}

/// Shows only the size: invoice content contains personal and business data.
impl std::fmt::Debug for FetchInvoiceResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FetchInvoiceResponse")
            .field("content_len", &self.content.len())
            .field("hash", &self.hash)
            .finish()
    }
}

pub async fn fetch_invoice(
    client: &KsefClient,
    ksef_number: &KsefNumber,
) -> Result<FetchInvoiceResponse, KsefError> {
    let url = client.api_url(
        routes::INVOICE,
        &[param(
            "ksef_number",
            IdentifierKind::KsefNumber,
            ksef_number,
        )],
    )?;

    let token = client.bearer()?;

    let resp = client
        .send(
            client
                .api()
                .get(url)
                .header("Accept", "application/octet-stream")
                .bearer_auth(token),
        )
        .await?;

    let (content, hash) =
        crate::client::http::read_document(resp, client.limits().document, "invoice").await?;
    Ok(FetchInvoiceResponse { content, hash })
}
