use crate::client::KsefClient;
use crate::client::error::KsefError;
use crate::client::routes;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PeppolProvider {
    pub id: String,

    pub name: String,

    pub date_created: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetPeppolProvidersResponse {
    #[serde(rename = "peppolProviders")]
    pub peppol_providers: Vec<PeppolProvider>,

    pub has_more: bool,
}

pub async fn get_peppol_providers(
    client: &KsefClient,
    page_size: Option<i32>,
    page_offset: Option<i32>,
) -> Result<GetPeppolProvidersResponse, KsefError> {
    let url = client.api_url(routes::PEPPOL_QUERY_PATH, &[])?;

    let mut query_params = Vec::new();
    if let Some(size) = page_size {
        query_params.push(("pageSize", size.to_string()));
    }
    if let Some(offset) = page_offset {
        query_params.push(("pageOffset", offset.to_string()));
    }

    client
        .send_json(
            client
                .request(reqwest::Method::GET, url)?
                .query(&query_params),
        )
        .await
}
