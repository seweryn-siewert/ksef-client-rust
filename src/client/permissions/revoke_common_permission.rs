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

    let access_token = client.bearer()?;

    let resp = client
        .send(
            client
                .api()
                .delete(url)
                .header("Accept", "application/json")
                .bearer_auth(access_token),
        )
        .await?;

    let parsed_value: serde_json::Value = client.read_json(resp).await?;
    process_status_response(client, parsed_value).await
}

pub async fn get_common_permissions(client: &KsefClient) -> Result<Value, KsefError> {
    let url = client.api_url(routes::PERMISSIONS_COMMON_GRANTS_PATH, &[])?;

    let access_token = client.bearer()?;

    let resp = client
        .send(
            client
                .api()
                .get(url)
                .header("Accept", "application/json")
                .bearer_auth(access_token),
        )
        .await?;

    let parsed: Value = client.read_json(resp).await?;
    Ok(parsed)
}
