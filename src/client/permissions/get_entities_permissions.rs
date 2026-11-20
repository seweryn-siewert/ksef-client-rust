use crate::client::KsefClient;
use crate::client::error::KsefError;
use crate::client::ident::{IdentifierKind, normalize_internal_id, validate};
use crate::client::routes;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EntitiesContextIdentifier {
    #[serde(rename = "type")]
    pub identifier_type: String,
    pub value: String,
}

impl EntitiesContextIdentifier {
    /// Validates an `InternalId`; 15 digits get the canonical `NIP-NNNNN` form. Digits are
    /// never extracted from other text.
    fn normalize(&mut self) -> Result<(), KsefError> {
        match self.identifier_type.as_str() {
            "InternalId" => {
                self.value = normalize_internal_id("identifier.value", &self.value)?;
            }
            "Nip" => validate("identifier.value", IdentifierKind::Nip, &self.value)?,
            _ => validate("identifier.value", IdentifierKind::Other, &self.value)?,
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetEntitiesPermissionsRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context_identifier: Option<EntitiesContextIdentifier>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EntityPermissionItem {
    pub id: String,
    pub context_identifier: EntitiesContextIdentifier,
    pub permission_scope: String,
    pub description: String,
    pub start_date: String,
    pub can_delegate: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetEntitiesPermissionsResponse {
    pub permissions: Vec<EntityPermissionItem>,
    pub has_more: bool,
}

pub async fn get_entities_permissions(
    client: &KsefClient,
    page_offset: Option<i32>,
    page_size: Option<i32>,
    request_body: Option<GetEntitiesPermissionsRequest>,
) -> Result<GetEntitiesPermissionsResponse, KsefError> {
    let url = client.api_url(routes::PERMISSIONS_QUERY_ENTITIES_GRANTS_PATH, &[])?;

    let token = client.bearer()?;

    let mut req = client
        .api()
        .post(url)
        .header("Accept", "application/json")
        .header("Content-Type", "application/json")
        .bearer_auth(token);

    if let Some(offset) = page_offset {
        req = req.query(&[("pageOffset", offset.to_string())]);
    }
    if let Some(size) = page_size {
        req = req.query(&[("pageSize", size.to_string())]);
    }

    if let Some(body) = &request_body {
        let mut body_clone = body.clone();
        if let Some(ctx_id) = &mut body_clone.context_identifier {
            ctx_id.normalize()?;
        }
        req = req.json(&body_clone);
    } else {
        req = req.json(&serde_json::json!({}));
    }

    let resp = client.send(req).await?;

    let parsed: GetEntitiesPermissionsResponse = client.read_json(resp).await?;
    Ok(parsed)
}
