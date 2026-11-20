use crate::client::KsefClient;
use crate::client::error::KsefError;
use crate::client::ident::{IdentifierKind, normalize_internal_id, validate};
use crate::client::routes;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubunitIdentifier {
    #[serde(rename = "type")]
    pub identifier_type: String,
    pub value: String,
}

impl SubunitIdentifier {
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
pub struct GetSubunitsPermissionsRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subunit_identifier: Option<SubunitIdentifier>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PersonIdentifier {
    #[serde(rename = "type")]
    pub identifier_type: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IdDocument {
    #[serde(rename = "type")]
    pub document_type: String,
    pub number: String,
    pub country: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubjectPersonDetails {
    pub subject_details_type: String,
    pub first_name: String,
    pub last_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub person_identifier: Option<PersonIdentifier>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub birth_date: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id_document: Option<IdDocument>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthorizedIdentifier {
    #[serde(rename = "type")]
    pub identifier_type: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubunitPermission {
    pub id: String,
    pub authorized_identifier: AuthorizedIdentifier,
    pub subunit_identifier: SubunitIdentifier,
    pub author_identifier: AuthorizedIdentifier,
    pub permission_scope: String,
    pub description: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject_person_details: Option<SubjectPersonDetails>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub person_identifier: Option<PersonIdentifier>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id_document: Option<IdDocument>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subunit_name: Option<String>,
    pub start_date: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub can_delegate: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetSubunitsPermissionsResponse {
    pub permissions: Vec<SubunitPermission>,
    pub has_more: bool,
}

pub async fn get_subunits_permissions(
    client: &KsefClient,
    page_offset: Option<i32>,
    page_size: Option<i32>,
    request_body: Option<GetSubunitsPermissionsRequest>,
) -> Result<GetSubunitsPermissionsResponse, KsefError> {
    let url = client.api_url(routes::PERMISSIONS_QUERY_SUBUNITS_GRANTS_PATH, &[])?;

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
        if let Some(subunit_id) = &mut body_clone.subunit_identifier {
            subunit_id.normalize()?;
        }
        req = req.json(&body_clone);
    } else {
        req = req.json(&serde_json::json!({}));
    }

    let resp = client.send(req).await?;

    let parsed: GetSubunitsPermissionsResponse = client.read_json(resp).await?;
    Ok(parsed)
}
