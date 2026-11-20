use crate::client::KsefClient;
use crate::client::error::KsefError;
use crate::client::ident::IdentifierKind;
use crate::client::types::ReferenceNumber;
use crate::client::{param, routes};
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Clone)]
pub struct GetInvoiceUpoResponse {
    pub content: String,
    /// Value of the `x-ms-meta-hash` header, verified against `content`; `None` when KSeF did
    /// not send the header (the content is then not verified).
    pub hash: Option<String>,
}

impl std::fmt::Debug for GetInvoiceUpoResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GetInvoiceUpoResponse")
            .field("content_len", &self.content.len())
            .field("hash", &self.hash)
            .finish()
    }
}

#[derive(Debug, Clone)]
pub enum InvoiceIdentifier {
    KsefNumber(String),
    InvoiceReference(String),
}

impl From<&str> for InvoiceIdentifier {
    fn from(s: &str) -> Self {
        InvoiceIdentifier::InvoiceReference(s.to_string())
    }
}

pub async fn get_invoice_upo(
    client: &KsefClient,
    reference_number: &ReferenceNumber,
    identifier: InvoiceIdentifier,
) -> Result<GetInvoiceUpoResponse, KsefError> {
    let session = param(
        "session reference_number",
        IdentifierKind::ReferenceNumber,
        reference_number.as_str(),
    );
    let url = match &identifier {
        InvoiceIdentifier::KsefNumber(k) => client.api_url(
            routes::SESSION_KSEF_INVOICE_UPO,
            &[session, param("ksef_number", IdentifierKind::KsefNumber, k)],
        )?,
        InvoiceIdentifier::InvoiceReference(r) => client.api_url(
            routes::SESSION_INVOICE_UPO,
            &[
                session,
                param(
                    "invoice reference_number",
                    IdentifierKind::ReferenceNumber,
                    r,
                ),
            ],
        )?,
    };
    let access_token = client.bearer()?;
    let resp = client
        .send(
            client
                .api()
                .get(url)
                .header("Accept", "application/xml")
                .bearer_auth(access_token),
        )
        .await?;
    let (content, hash) =
        crate::client::http::read_document(resp, client.limits().document, "UPO").await?;
    let content = String::from_utf8(content)
        .map_err(|_| KsefError::InvalidResponse("UPO is not UTF-8".to_string()))?;
    Ok(GetInvoiceUpoResponse { content, hash })
}
