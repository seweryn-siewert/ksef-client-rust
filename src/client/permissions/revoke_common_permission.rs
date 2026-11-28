use crate::client::KsefClient;
use crate::client::error::KsefError;
use crate::client::ident::IdentifierKind;
use crate::client::param;
use crate::client::permissions::get_operation_status::{
    OperationStatusResponse, process_status_response,
};
use crate::client::routes;
use serde_json::Value;

pub async fn revoke_common_permission(
    client: &KsefClient,
    permission_id: &str,
) -> Result<OperationStatusResponse, KsefError> {
    let url = client.api_url(
        routes::PERMISSIONS_COMMON_GRANT,
        &[param(
            "permission_id",
            IdentifierKind::PermissionId,
            permission_id,
        )],
    )?;

    let parsed_value: Value = client
        .send_json(client.request(reqwest::Method::DELETE, url)?)
        .await?;
    process_status_response(client, parsed_value).await
}

pub async fn get_common_permissions(client: &KsefClient) -> Result<Value, KsefError> {
    let url = client.api_url(routes::PERMISSIONS_COMMON_GRANTS_PATH, &[])?;

    client
        .send_json(client.request(reqwest::Method::GET, url)?)
        .await
}
