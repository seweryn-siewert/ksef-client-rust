use crate::client::KsefClient;
use crate::client::error::{KnownReferences, KsefError, OperationStage};
use crate::client::online_session::close_online_session::close_online_session;
use crate::client::online_session::encryption::generate_encryption_data;
use crate::client::online_session::open_online_session::{
    OpenOnlineSessionRequestBuilder, open_online_session,
};
use crate::client::online_session::send_invoice::send_invoice_with_mode;
use crate::client::types::ReferenceNumber;

#[derive(Debug, Clone)]
pub struct OnlineSubmissionResult {
    pub session_reference_number: ReferenceNumber,
    pub invoice_reference_number: ReferenceNumber,
}

pub async fn submit_online(
    client: &KsefClient,
    invoice: &[u8],
    system_code: Option<&str>,
    schema_version: Option<&str>,
    value: Option<&str>,
) -> Result<OnlineSubmissionResult, KsefError> {
    submit_online_with_mode(client, invoice, system_code, schema_version, value, false).await
}

/// Like [`submit_online`]; `offline_mode` sends an invoice issued offline.
pub async fn submit_online_with_mode(
    client: &KsefClient,
    invoice: &[u8],
    system_code: Option<&str>,
    schema_version: Option<&str>,
    value: Option<&str>,
    offline_mode: bool,
) -> Result<OnlineSubmissionResult, KsefError> {
    let encryption_data = generate_encryption_data(client).await?;

    let mut builder = OpenOnlineSessionRequestBuilder::new().with_encryption(
        &encryption_data.encrypted_symmetric_key,
        &encryption_data.initialization_vector,
    );

    if let Some(code) = system_code {
        builder = builder.with_system_code(code);
    }
    if let Some(version) = schema_version {
        builder = builder.with_schema_version(version);
    }
    if let Some(v) = value {
        builder = builder.with_value(v);
    }

    let request = builder.build()?;

    let session_response = open_online_session(client, request).await.map_err(|e| {
        e.at(
            OperationStage::OpenOnlineSession,
            KnownReferences::default(),
        )
    })?;
    let mut references = KnownReferences {
        session_reference_number: Some(session_response.reference_number.clone()),
        ..Default::default()
    };
    let session_reference_number = ReferenceNumber::new(session_response.reference_number)
        .map_err(|e| {
            KsefError::from(e).at(OperationStage::OpenOnlineSession, references.clone())
        })?;

    // An error here leaves the invoice state unknown: it may have been accepted. Check the
    // session's invoice list before sending it again.
    let send_result = send_invoice_with_mode(
        client,
        &session_reference_number,
        invoice,
        &encryption_data,
        offline_mode,
    )
    .await
    .map_err(|e| e.at(OperationStage::SendInvoice, references.clone()))?;
    references.invoice_reference_number = Some(send_result.reference_number.clone());
    let invoice_reference_number = ReferenceNumber::new(send_result.reference_number)
        .map_err(|e| KsefError::from(e).at(OperationStage::SendInvoice, references.clone()))?;

    // The invoice was accepted for processing; only closing failed. Do not resend it.
    close_online_session(client, &session_reference_number)
        .await
        .map_err(|e| e.at(OperationStage::CloseOnlineSession, references.clone()))?;

    Ok(OnlineSubmissionResult {
        session_reference_number,
        invoice_reference_number,
    })
}
