use crate::client::KsefClient;
use crate::client::error::KsefError;
use crate::client::ident::{IdentifierKind, normalize_internal_id, validate};
use crate::client::routes;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubordinateEntityIdentifier {
    #[serde(rename = "type")]
    pub identifier_type: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetSubordinateEntitiesRolesRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subordinate_entity_identifier: Option<SubordinateEntityIdentifier>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubordinateEntityRole {
    pub subordinate_entity_identifier: SubordinateEntityIdentifier,
    pub role: String,
    pub description: String,
    pub start_date: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetSubordinateEntitiesRolesResponse {
    pub roles: Vec<SubordinateEntityRole>,
    pub has_more: bool,
}

pub async fn get_subordinate_entities_roles(
    client: &KsefClient,
    page_offset: Option<i32>,
    page_size: Option<i32>,
    request_body: Option<GetSubordinateEntitiesRolesRequest>,
) -> Result<GetSubordinateEntitiesRolesResponse, KsefError> {
    let url = client.api_url(
        routes::PERMISSIONS_QUERY_SUBORDINATE_ENTITIES_ROLES_PATH,
        &[],
    )?;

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

    if let Some(ref body) = request_body {
        let mut body_value = serde_json::to_value(body)?;

        if let Some(sub_id) = body_value.get_mut("subordinateEntityIdentifier") {
            let is_internal = sub_id.get("type").and_then(Value::as_str) == Some("InternalId");
            if let Some(v) = sub_id.get_mut("value")
                && let Some(s) = v.as_str()
            {
                let normalized = if is_internal {
                    normalize_internal_id("subordinate_entity_identifier.value", s)?
                } else {
                    validate(
                        "subordinate_entity_identifier.value",
                        IdentifierKind::Other,
                        s,
                    )?;
                    s.to_string()
                };
                *v = Value::String(normalized);
            }
        }

        req = req.json(&body_value);
    } else {
        req = req.json(&Value::Object(Map::new()));
    }

    let resp = client.send(req).await?;

    let parsed: GetSubordinateEntitiesRolesResponse = client.read_json(resp).await?;
    Ok(parsed)
}
