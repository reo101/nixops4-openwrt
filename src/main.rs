use std::{
    collections::{BTreeMap, BTreeSet},
    io::Write,
    process::{Command, Stdio},
};

use anyhow::{bail, Context, Result};
use nixops4_resource::{framework::run_main, schema::v0};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::Value;

mod router;

#[derive(Default)]
struct OpenWrtProvider;

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SectionInput {
    host: String,
    #[serde(default = "default_user")]
    user: String,
    #[serde(default = "default_port")]
    port: u16,
    #[serde(default)]
    identity_file: Option<String>,
    config: String,
    section_type: String,
    name: String,
    #[serde(default)]
    options: BTreeMap<String, String>,
    #[serde(default)]
    lists: BTreeMap<String, Vec<String>>,
    #[serde(default = "default_true")]
    dry_run: bool,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ConfigInput {
    host: String,
    #[serde(default = "default_user")]
    user: String,
    #[serde(default = "default_port")]
    port: u16,
    #[serde(default)]
    identity_file: Option<String>,
    config: String,
    sections: Vec<SectionDeclaration>,
    #[serde(default = "default_true")]
    dry_run: bool,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SectionDeclaration {
    section_type: String,
    name: String,
    #[serde(default)]
    options: BTreeMap<String, String>,
    #[serde(default)]
    lists: BTreeMap<String, Vec<String>>,
}

impl ConfigInput {
    fn section_input(&self, section: &SectionDeclaration) -> SectionInput {
        SectionInput {
            host: self.host.clone(),
            user: self.user.clone(),
            port: self.port,
            identity_file: self.identity_file.clone(),
            config: self.config.clone(),
            section_type: section.section_type.clone(),
            name: section.name.clone(),
            options: section.options.clone(),
            lists: section.lists.clone(),
            dry_run: self.dry_run,
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize)]
struct UbusResponse {
    #[serde(default)]
    values: BTreeMap<String, Value>,
    #[serde(default)]
    missing: bool,
}

#[derive(Clone, Debug, Default, Deserialize)]
struct UbusConfigResponse {
    #[serde(default)]
    values: BTreeMap<String, BTreeMap<String, Value>>,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
struct SectionOutput {
    changed: bool,
    applied: bool,
    changes: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Plan {
    replace_section: bool,
    deletes: Vec<String>,
    values: BTreeMap<String, Value>,
}

impl Plan {
    fn is_empty(&self) -> bool {
        !self.replace_section && self.deletes.is_empty() && self.values.is_empty()
    }

    fn summaries(&self, input: &SectionInput) -> Vec<String> {
        let prefix = format!("{}.{}", input.config, input.name);
        let mut changes = Vec::new();
        if self.replace_section {
            changes.push(format!("replace {prefix} as {}", input.section_type));
        }
        changes.extend(
            self.deletes
                .iter()
                .map(|key| format!("delete {prefix}.{key}")),
        );
        changes.extend(self.values.keys().map(|key| format!("set {prefix}.{key}")));
        changes
    }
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
        "uci_section" => reconcile_section(parse_properties(properties, resource_type)?),
        "uci_config" => reconcile_config(parse_properties(properties, resource_type)?),
        "uci_router" => router::reconcile(parse_properties(properties, resource_type)?),
        _ => bail!("unknown resource type {resource_type:?}"),
    }
}

fn reconcile_section(input: SectionInput) -> Result<SectionOutput> {
    validate_input(&input)?;

    let desired = plan(&input, &read_section(&input)?)?;
    let changes = desired.summaries(&input);

    if !input.dry_run && !desired.is_empty() {
        apply(&input, &[(input.clone(), desired.clone())])?;
        if !plan(&input, &read_section(&input)?)?.is_empty() {
            bail!("OpenWrt accepted the UCI transaction, but the section still differs");
        }
    }

    Ok(SectionOutput {
        changed: !desired.is_empty(),
        applied: !input.dry_run && !desired.is_empty(),
        changes,
    })
}

fn reconcile_config(input: ConfigInput) -> Result<SectionOutput> {
    validate_config_input(&input)?;
    let current = read_config(&input)?;
    let desired = plan_config(&input, &current)?;
    let changes = desired
        .iter()
        .flat_map(|(section, plan)| plan.summaries(section))
        .collect::<Vec<_>>();

    if !input.dry_run && !desired.is_empty() {
        apply(&input.section_input(&input.sections[0]), &desired)?;
        if !plan_config(&input, &read_config(&input)?)?.is_empty() {
            bail!("OpenWrt accepted the UCI transaction, but the config still differs");
        }
    }

    Ok(SectionOutput {
        changed: !desired.is_empty(),
        applied: !input.dry_run && !desired.is_empty(),
        changes,
    })
}

fn plan_config(
    input: &ConfigInput,
    current: &UbusConfigResponse,
) -> Result<Vec<(SectionInput, Plan)>> {
    input
        .sections
        .iter()
        .map(|declaration| {
            let section = input.section_input(declaration);
            let live = UbusResponse {
                values: current
                    .values
                    .get(&section.name)
                    .cloned()
                    .unwrap_or_default(),
                missing: !current.values.contains_key(&section.name),
            };
            Ok((section.clone(), plan(&section, &live)?))
        })
        .filter_map(|result| match result {
            Ok((_, plan)) if plan.is_empty() => None,
            other => Some(other),
        })
        .collect()
}

fn plan(input: &SectionInput, current: &UbusResponse) -> Result<Plan> {
    let desired_keys = input
        .options
        .keys()
        .chain(
            input
                .lists
                .iter()
                .filter(|(_, values)| !values.is_empty())
                .map(|(key, _)| key),
        )
        .cloned()
        .collect::<BTreeSet<_>>();
    let replace_section = current.missing
        || current.values.get(".type").and_then(Value::as_str) != Some(input.section_type.as_str());
    let deletes = if replace_section {
        Vec::new()
    } else {
        current
            .values
            .keys()
            .filter(|key| !key.starts_with('.') && !desired_keys.contains(*key))
            .cloned()
            .collect()
    };
    let mut values = BTreeMap::new();

    for (key, value) in &input.options {
        if replace_section || current.values.get(key).and_then(Value::as_str) != Some(value) {
            values.insert(key.clone(), Value::String(value.clone()));
        }
    }
    for (key, desired) in input.lists.iter().filter(|(_, values)| !values.is_empty()) {
        if replace_section || current.values.get(key) != Some(&serde_json::to_value(desired)?) {
            values.insert(key.clone(), serde_json::to_value(desired)?);
        }
    }

    Ok(Plan {
        replace_section,
        deletes,
        values,
    })
}

fn read_section(input: &SectionInput) -> Result<UbusResponse> {
    let section = format!("{}.{}", input.config, input.name);
    let request = serde_json::json!({
        "config": input.config,
        "section": input.name,
    });
    let command = format!(
        "if uci -q get {section} >/dev/null; then ubus call uci get {}; else printf '%s\\n' '{{\"missing\":true}}'; fi",
        quote_shell(&request.to_string())
    );
    run_ssh_json(input, &command).with_context(|| format!("could not read {section}"))
}

fn read_config(input: &ConfigInput) -> Result<UbusConfigResponse> {
    let request = serde_json::json!({ "config": input.config });
    let command = format!(
        "if [ -e /etc/config/{} ]; then ubus call uci get {}; else printf '%s\\n' '{{\"values\":{{}}}}'; fi",
        input.config,
        quote_shell(&request.to_string())
    );
    run_ssh_json(&input.section_input(&input.sections[0]), &command)
        .with_context(|| format!("could not read config {}", input.config))
}

fn run_ssh_json<T: DeserializeOwned>(input: &SectionInput, command: &str) -> Result<T> {
    let output = ssh(input)
        .arg(command)
        .output()
        .with_context(|| format!("could not run ssh to {}", input.host))?;
    if !output.status.success() {
        bail!("{}", String::from_utf8_lossy(&output.stderr).trim());
    }
    serde_json::from_slice(&output.stdout).context("invalid ubus response")
}

fn apply(input: &SectionInput, sections: &[(SectionInput, Plan)]) -> Result<()> {
    let mut commands = Vec::new();
    for (section_input, plan) in sections {
        if plan.replace_section {
            let section = format!("{}.{}", section_input.config, section_input.name);
            commands.push(format!("touch /etc/config/{}", section_input.config));
            commands.push(format!("uci -q delete {section} || true"));
            commands.push(format!("uci set {section}={}", section_input.section_type));
        }
        if !plan.deletes.is_empty() {
            let request = serde_json::json!({
                "config": section_input.config,
                "section": section_input.name,
                "options": plan.deletes,
            });
            commands.push(format!(
                "ubus call uci delete {} >/dev/null",
                quote_shell(&request.to_string())
            ));
        }
        if !plan.values.is_empty() {
            let request = serde_json::json!({
                "config": section_input.config,
                "section": section_input.name,
                "values": plan.values,
            });
            commands.push(format!(
                "ubus call uci set {} >/dev/null",
                quote_shell(&request.to_string())
            ));
        }
    }
    let commit = serde_json::json!({ "config": input.config });
    commands.push(format!(
        "ubus call uci commit {} >/dev/null",
        quote_shell(&commit.to_string())
    ));
    let script = commands.join("\n") + "\n";
    let mut child = ssh(input)
        .arg("sh -eu")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("could not run ssh to {}", input.host))?;
    child
        .stdin
        .as_mut()
        .context("ssh stdin unavailable")?
        .write_all(script.as_bytes())?;
    let output = child.wait_with_output()?;
    if !output.status.success() {
        bail!(
            "UCI transaction failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(())
}

fn ssh(input: &SectionInput) -> Command {
    let mut command = Command::new("ssh");
    command.args(["-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-p"]);
    command.arg(input.port.to_string());
    if let Some(identity) = &input.identity_file {
        command.args(["-i", identity]);
    }
    command.arg("--");
    command.arg(format!("{}@{}", input.user, input.host));
    command
}

fn validate_config_input(input: &ConfigInput) -> Result<()> {
    if input.sections.is_empty() {
        bail!("sections must not be empty");
    }
    let mut names = BTreeSet::new();
    for declaration in &input.sections {
        if !names.insert(&declaration.name) {
            bail!("duplicate section name {:?}", declaration.name);
        }
        validate_input(&input.section_input(declaration))?;
    }
    Ok(())
}

fn validate_input(input: &SectionInput) -> Result<()> {
    if input.host.is_empty()
        || input.host.starts_with('-')
        || input.host.chars().any(char::is_whitespace)
    {
        bail!("host must be a non-empty SSH hostname or address");
    }
    if input.user.is_empty()
        || input.user.starts_with('-')
        || input
            .user
            .chars()
            .any(|c| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-')))
    {
        bail!("user must contain only ASCII letters, digits, underscores, and hyphens");
    }
    for (label, value) in [
        ("config", input.config.as_str()),
        ("sectionType", input.section_type.as_str()),
        ("name", input.name.as_str()),
    ] {
        if value.is_empty() || !value.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            bail!("{label} must contain only ASCII letters, digits, and underscores");
        }
    }
    if input
        .options
        .keys()
        .any(|key| input.lists.contains_key(key))
    {
        bail!("an option cannot be declared as both a scalar and a list");
    }
    for key in input.options.keys().chain(input.lists.keys()) {
        if key.is_empty() || !key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            bail!("option name {key:?} must contain only ASCII letters, digits, and underscores");
        }
    }
    Ok(())
}

fn quote_shell(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\"'\"'"))
}

fn default_user() -> String {
    "root".into()
}

fn default_port() -> u16 {
    22
}

fn default_true() -> bool {
    true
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

#[cfg(test)]
mod tests {
    use super::*;

    fn input() -> SectionInput {
        SectionInput {
            host: "router".into(),
            user: "root".into(),
            port: 22,
            identity_file: None,
            config: "dhcp".into(),
            section_type: "dhcp".into(),
            name: "lan".into(),
            options: BTreeMap::from([("limit".into(), "150".into())]),
            lists: BTreeMap::from([("dhcp_option".into(), vec!["3,192.0.2.1".into()])]),
            dry_run: true,
        }
    }

    fn config_input() -> ConfigInput {
        ConfigInput {
            host: "router".into(),
            user: "root".into(),
            port: 22,
            identity_file: None,
            config: "dhcp".into(),
            sections: vec![
                SectionDeclaration {
                    section_type: "dhcp".into(),
                    name: "lan".into(),
                    options: BTreeMap::from([("limit".into(), "150".into())]),
                    lists: BTreeMap::default(),
                },
                SectionDeclaration {
                    section_type: "dhcp".into(),
                    name: "wan".into(),
                    options: BTreeMap::from([("ignore".into(), "1".into())]),
                    lists: BTreeMap::default(),
                },
            ],
            dry_run: true,
        }
    }

    #[test]
    fn equal_section_has_no_plan() {
        let current = UbusResponse {
            values: BTreeMap::from([
                (".type".into(), Value::String("dhcp".into())),
                ("limit".into(), Value::String("150".into())),
                ("dhcp_option".into(), serde_json::json!(["3,192.0.2.1"])),
            ]),
            missing: false,
        };
        assert_eq!(plan(&input(), &current).unwrap(), Plan::default());
    }

    #[test]
    fn plan_reconciles_scalars_lists_and_extras() {
        let current = UbusResponse {
            values: BTreeMap::from([
                (".type".into(), Value::String("dhcp".into())),
                ("limit".into(), Value::String("100".into())),
                ("dhcp_option".into(), serde_json::json!(["old"])),
                ("cruft".into(), Value::String("yes".into())),
            ]),
            missing: false,
        };
        assert_eq!(
            plan(&input(), &current).unwrap(),
            Plan {
                replace_section: false,
                deletes: vec!["cruft".into()],
                values: BTreeMap::from([
                    ("dhcp_option".into(), serde_json::json!(["3,192.0.2.1"])),
                    ("limit".into(), Value::String("150".into())),
                ]),
            }
        );
    }

    #[test]
    fn replacing_section_reapplies_all_values() {
        let current = UbusResponse {
            values: BTreeMap::from([
                (".type".into(), Value::String("wrong".into())),
                ("limit".into(), Value::String("150".into())),
                ("dhcp_option".into(), serde_json::json!(["3,192.0.2.1"])),
            ]),
            missing: false,
        };
        let desired = plan(&input(), &current).unwrap();
        assert!(desired.replace_section);
        assert_eq!(desired.values.len(), 2);
    }

    #[test]
    fn empty_list_means_absent() {
        let mut input = input();
        input.lists.insert("empty".into(), vec![]);
        let current = UbusResponse {
            values: BTreeMap::from([
                (".type".into(), Value::String("dhcp".into())),
                ("limit".into(), Value::String("150".into())),
                ("dhcp_option".into(), serde_json::json!(["3,192.0.2.1"])),
                ("empty".into(), serde_json::json!(["old"])),
            ]),
            missing: false,
        };
        let desired = plan(&input, &current).unwrap();
        assert_eq!(desired.deletes, ["empty"]);
        assert!(!desired.values.contains_key("empty"));
    }

    #[test]
    fn summaries_do_not_leak_values() {
        let summaries = Plan {
            values: BTreeMap::from([("password".into(), Value::String("hunter2".into()))]),
            ..Plan::default()
        }
        .summaries(&input());
        assert_eq!(summaries, ["set dhcp.lan.password"]);
        assert!(!summaries.join(" ").contains("hunter2"));
    }

    #[test]
    fn config_plan_contains_only_changed_sections() {
        let current = UbusConfigResponse {
            values: BTreeMap::from([
                (
                    "lan".into(),
                    BTreeMap::from([
                        (".type".into(), Value::String("dhcp".into())),
                        ("limit".into(), Value::String("150".into())),
                    ]),
                ),
                (
                    "wan".into(),
                    BTreeMap::from([
                        (".type".into(), Value::String("dhcp".into())),
                        ("ignore".into(), Value::String("0".into())),
                    ]),
                ),
            ]),
        };
        let desired = plan_config(&config_input(), &current).unwrap();
        assert_eq!(desired.len(), 1);
        assert_eq!(desired[0].0.name, "wan");
        assert_eq!(desired[0].1.values["ignore"], "1");
    }

    #[test]
    fn config_rejects_duplicate_section_names() {
        let mut input = config_input();
        input.sections[1].name = "lan".into();
        assert!(validate_config_input(&input)
            .unwrap_err()
            .to_string()
            .contains("duplicate section name"));
    }

    #[test]
    fn shell_quote_handles_apostrophes() {
        assert_eq!(quote_shell("it's json"), "'it'\"'\"'s json'");
    }
}
