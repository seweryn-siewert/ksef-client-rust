use crate::client::KsefClient;
use crate::client::error::KsefError;
use crate::client::routes;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ParentEntityIdentifier {
    #[serde(rename = "type")]
    pub identifier_type: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EntityRole {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_entity_identifier: Option<ParentEntityIdentifier>,
    pub role: String,
    pub description: String,
    pub start_date: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetEntityRolesResponse {
    pub roles: Vec<EntityRole>,
    pub has_more: bool,
}

pub async fn get_entity_roles(
    client: &KsefClient,
    page_offset: Option<i32>,
    page_size: Option<i32>,
) -> Result<GetEntityRolesResponse, KsefError> {
    let url = client.api_url(routes::PERMISSIONS_QUERY_ENTITIES_ROLES_PATH, &[])?;

    let token = client.bearer()?;

    let mut req = client
        .api()
        .get(url)
        .header("Accept", "application/json")
        .bearer_auth(token);

    if let Some(offset) = page_offset {
        req = req.query(&[("pageOffset", offset.to_string())]);
    }
    if let Some(size) = page_size {
        req = req.query(&[("pageSize", size.to_string())]);
    }

    let resp = client.send(req).await?;

    let parsed: GetEntityRolesResponse = client.read_json(resp).await?;
    Ok(parsed)
}
