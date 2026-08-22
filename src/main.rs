use anyhow::{bail, Context, Result};
use nixops4_resource::{framework::run_main, schema::v0};
use serde::{de::DeserializeOwned, Serialize};
use serde_json::Value;

mod router;

#[derive(Default)]
struct OpenWrtProvider;

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SectionOutput {
    pub(crate) changed: bool,
    pub(crate) applied: bool,
    pub(crate) changes: Vec<String>,
}

impl nixops4_resource::framework::ResourceProvider for OpenWrtProvider {
    async fn create(
        &self,
        request: v0::CreateResourceRequest,
    ) -> Result<v0::CreateResourceResponse> {
        let output = reconcile_resource(&request.type_, request.input_properties.0)?;
        Ok(v0::CreateResourceResponse {
            output_properties: serialize_properties(output)?,
        })
    }

    async fn update(
        &self,
        request: v0::UpdateResourceRequest,
    ) -> Result<v0::UpdateResourceResponse> {
        let output = reconcile_resource(&request.resource.type_, request.input_properties.0)?;
        Ok(v0::UpdateResourceResponse {
            output_properties: serialize_properties(output)?,
        })
    }
}

fn reconcile_resource(
    resource_type: &str,
    properties: serde_json::Map<String, Value>,
) -> Result<SectionOutput> {
    match resource_type {
        "uci_router" => router::reconcile(parse_properties(properties, resource_type)?),
        _ => bail!("unknown resource type {resource_type:?}"),
    }
}

fn parse_properties<T: DeserializeOwned>(
    properties: serde_json::Map<String, Value>,
    resource_type: &str,
) -> Result<T> {
    serde_json::from_value(Value::Object(properties))
        .with_context(|| format!("invalid input properties for {resource_type}"))
}

fn serialize_properties<T: Serialize>(value: T) -> Result<v0::OutputProperties> {
    match serde_json::to_value(value)? {
        Value::Object(properties) => Ok(v0::OutputProperties(properties)),
        _ => bail!("resource output must be an object"),
    }
}

#[tokio::main]
async fn main() {
    // Die immediately on Ctrl+C / SIGTERM instead of hanging while nixops4
    // waits for a graceful shutdown we don't implement.
    tokio::select! {
        _ = run_main(OpenWrtProvider) => {},
        _ = tokio::signal::ctrl_c() => std::process::exit(0),
    }
}
