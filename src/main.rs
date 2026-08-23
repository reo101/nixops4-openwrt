use eyre::WrapErr;
use nixops4_resource::{framework::run_main, schema::v0};
use serde::{de::DeserializeOwned, Serialize};
use serde_json::Value;

mod router;

use router::SectionOutput;

#[derive(Default)]
struct OpenWrtProvider;

impl nixops4_resource::framework::ResourceProvider for OpenWrtProvider {
    async fn create(
        &self,
        request: v0::CreateResourceRequest,
    ) -> anyhow::Result<v0::CreateResourceResponse> {
        Ok(v0::CreateResourceResponse {
            output_properties: serialize_properties(
                reconcile_resource(&request.type_, request.input_properties.0)
                    .await
                    .map_err(|r| report_to_anyhow(&r))?,
            )
            .map_err(|r| report_to_anyhow(&r))?,
        })
    }

    async fn update(
        &self,
        request: v0::UpdateResourceRequest,
    ) -> anyhow::Result<v0::UpdateResourceResponse> {
        Ok(v0::UpdateResourceResponse {
            output_properties: serialize_properties(
                reconcile_resource(&request.resource.type_, request.input_properties.0)
                    .await
                    .map_err(|r| report_to_anyhow(&r))?,
            )
            .map_err(|r| report_to_anyhow(&r))?,
        })
    }
}

// The SDK trait is hardwired to anyhow; everything below this boundary is
// eyre. Debug-formatting the report preserves its full cause chain.
fn report_to_anyhow(report: &eyre::Report) -> anyhow::Error {
    anyhow::Error::msg(report.to_string())
}

async fn reconcile_resource(
    resource_type: &str,
    properties: serde_json::Map<String, Value>,
) -> eyre::Result<SectionOutput> {
    match resource_type {
        "uci_router" => router::reconcile(parse_properties(properties, resource_type)?).await,
        _ => eyre::bail!("unknown resource type {resource_type:?}"),
    }
}

fn parse_properties<T: DeserializeOwned>(
    properties: serde_json::Map<String, Value>,
    resource_type: &str,
) -> eyre::Result<T> {
    serde_json::from_value(Value::Object(properties))
        .wrap_err_with(|| eyre::eyre!("invalid input properties for {resource_type}"))
}

fn serialize_properties<T: Serialize>(value: T) -> eyre::Result<v0::OutputProperties> {
    match serde_json::to_value(value)? {
        Value::Object(properties) => Ok(v0::OutputProperties(properties)),
        _ => eyre::bail!("resource output must be an object"),
    }
}

#[tokio::main]
async fn main() {
    // Styled panic/error reports for anything that escapes the framework.
    let _ = color_eyre::install();
    // Die immediately on Ctrl+C / SIGTERM instead of hanging while nixops4
    // waits for a graceful shutdown we don't implement.
    tokio::select! {
        () = run_main(OpenWrtProvider) => {},
        () = async {
            // Unsupported platforms merely yield an error; nothing to handle.
            let _ = tokio::signal::ctrl_c().await;
        } => std::process::exit(0),
    }
}
