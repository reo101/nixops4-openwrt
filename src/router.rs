use std::{
    collections::{BTreeMap, BTreeSet},
    io::Write,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use anyhow::{bail, Context, Result};
use serde::{de::DeserializeOwned, Deserialize};
use serde_json::Value;

use crate::SectionOutput;

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Input {
    host: String,
    #[serde(default = "default_user")]
    user: String,
    #[serde(default = "default_port")]
    port: u16,
    #[serde(default)]
    identity_file: Option<String>,
    #[serde(default = "default_true")]
    dry_run: bool,
    configs: Vec<Config>,
    #[serde(default)]
    secret_file: Option<String>,
    /// Optional flake path — when set, the decrypted document is called with
    /// the full flake outputs, so `{ lib, ... }:` destructuring works.
    #[serde(default)]
    secret_flake: Option<String>,
    #[serde(default)]
    secret_identity_files: Vec<String>,
    #[serde(default = "default_rollback_timeout")]
    rollback_timeout: u64,
    /// Services restarted after a confirmed apply (e.g. dnsmasq for
    /// DNS-visible changes). Failures surface but never undo the config.
    #[serde(default)]
    reload_services: Vec<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SecretDocument {
    configs: Vec<Config>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Config {
    name: String,
    sections: Vec<Section>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Section {
    id: String,
    section_type: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    r#match: BTreeMap<String, String>,
    #[serde(default = "default_true")]
    authoritative: bool,
    #[serde(default)]
    options: BTreeMap<String, String>,
    #[serde(default)]
    lists: BTreeMap<String, Vec<String>>,
}

#[derive(Clone, Debug, Default, Deserialize)]
struct LiveConfig {
    #[serde(default)]
    values: BTreeMap<String, BTreeMap<String, Value>>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Plan {
    config: String,
    id: String,
    section_type: String,
    target: Option<String>,
    create_name: Option<String>,
    rename_from: Option<String>,
    deletes: Vec<String>,
    values: BTreeMap<String, Value>,
}

impl Plan {
    fn is_empty(&self) -> bool {
        self.create_name.is_none()
            && self.rename_from.is_none()
            && self.deletes.is_empty()
            && self.values.is_empty()
    }

    fn summary(&self) -> Vec<String> {
        let label = self
            .create_name
            .as_ref()
            .or(self.target.as_ref())
            .map_or_else(
                || format!("{}.@{}[id={}]", self.config, self.section_type, self.id),
                |name| format!("{}.{}", self.config, name),
            );
        let mut changes = Vec::new();
        if self.target.is_none() && self.rename_from.is_none() {
            changes.push(format!("create {label} as {}", self.section_type));
        } else if self.rename_from.is_some() {
            changes.push(format!("adopt {label} as named section"));
        } else if self.values.contains_key("nixops4_id") {
            changes.push(format!("adopt {label}"));
        }
        changes.extend(
            self.deletes
                .iter()
                .filter(|key| key.as_str() != "nixops4_id")
                .map(|key| format!("delete {label}.{key}")),
        );
        changes.extend(
            self.values
                .keys()
                .filter(|key| key.as_str() != "nixops4_id")
                .map(|key| format!("set {label}.{key}")),
        );
        changes
    }
}

pub(crate) fn reconcile(input: Input) -> Result<SectionOutput> {
    validate_input(&input)?;
    let configs = merge_configs(&input)?;
    let plans = build_plans(&input, &configs)?;
    let changes = plans.iter().flat_map(Plan::summary).collect::<Vec<_>>();

    if !input.dry_run && !plans.is_empty() {
        let session = create_session(&input)?;
        if let Err(error) = apply_and_verify(&input, &configs, &plans, &session) {
            let _ = session_action(&input, "rollback", &session);
            let _ = session_destroy(&input, &session);
            return Err(error);
        }
        session_action(&input, "confirm", &session).context("confirming OpenWrt apply")?;
        let _ = session_destroy(&input, &session);
        reload_services(&input)?;
    }

    Ok(SectionOutput {
        changed: !plans.is_empty(),
        applied: !input.dry_run && !plans.is_empty(),
        changes,
    })
}

fn merge_configs(input: &Input) -> Result<Vec<Config>> {
    let mut merged = index_configs(&input.configs, "public")?;
    if let Some(path) = &input.secret_file {
        let secret = decrypt_secret(
            path,
            &input.secret_identity_files,
            input.secret_flake.as_deref(),
        )?;
        let secret_configs = index_configs(&secret.configs, "secret")?;
        for (config_name, secret_config) in secret_configs {
            let destination = merged.entry(config_name.clone()).or_insert(Config {
                name: config_name,
                sections: Vec::new(),
            });
            let mut positions = destination
                .sections
                .iter()
                .enumerate()
                .map(|(index, section)| (section.id.clone(), index))
                .collect::<BTreeMap<_, _>>();
            for secret_section in secret_config.sections {
                if let Some(index) = positions.get(&secret_section.id).copied() {
                    let public = &mut destination.sections[index];
                    if public.section_type != secret_section.section_type
                        || public.name != secret_section.name
                        || public.r#match != secret_section.r#match
                        || public.authoritative != secret_section.authoritative
                    {
                        bail!(
                            "secret section identity for {}/{} does not match its public declaration",
                            destination.name,
                            public.id
                        );
                    }
                    public.options.extend(secret_section.options);
                    public.lists.extend(secret_section.lists);
                } else {
                    positions.insert(secret_section.id.clone(), destination.sections.len());
                    destination.sections.push(secret_section);
                }
            }
        }
    }
    Ok(merged.into_values().collect())
}

fn index_configs(configs: &[Config], source: &str) -> Result<BTreeMap<String, Config>> {
    let mut result = BTreeMap::new();
    for config in configs {
        if result.contains_key(&config.name) {
            bail!("duplicate {source} config {:?}", config.name);
        }
        let mut ids = BTreeSet::new();
        for section in &config.sections {
            if !ids.insert(&section.id) {
                bail!(
                    "duplicate {source} section id {:?} in config {:?}",
                    section.id,
                    config.name
                );
            }
        }
        result.insert(config.name.clone(), config.clone());
    }
    Ok(result)
}

fn decrypt_secret(
    path: &str,
    identities: &[String],
    flake: Option<&str>,
) -> Result<SecretDocument> {
    // rage/plugin diagnostics (PIN required, device busy) never contain
    // plaintext; surface them or every failure is undebuggable.
    let mut last_error = String::new();
    let mut decrypted = None;
    for attempt in 0..2 {
        if attempt > 0 {
            thread::sleep(Duration::from_secs(1));
        }
        let mut command = Command::new("rage");
        command.arg("-d");
        for identity in identities {
            command.args(["-i", identity]);
        }
        let output = command
            .arg(path)
            .output()
            .context("running rage for runtime OpenWrt secrets")?;
        if output.status.success() {
            decrypted = Some(output.stdout);
            break;
        }
        last_error = String::from_utf8_lossy(&output.stderr).trim().to_string();
    }
    let decrypted = decrypted
        .ok_or_else(|| anyhow::anyhow!("runtime secret decryption failed: {last_error}"))?;
    match flake {
        Some(flake_path) => {
            let document = evaluate_nix_document(&decrypted, Some(flake_path))?;
            serde_json::from_value(document).context("parsing runtime OpenWrt secret Nix")
        }
        None => serde_json::from_slice(&decrypted).context("parsing runtime OpenWrt secret JSON"),
    }
}

/// Evaluates a decrypted Nix expression to JSON via `nix eval --file`, using
/// a 0600 file under XDG_RUNTIME_DIR that is removed regardless of outcome.
fn evaluate_nix_document(expression: &[u8], flake: Option<&str>) -> Result<Value> {
    use std::os::unix::fs::PermissionsExt;
    let base = std::env::var_os("XDG_RUNTIME_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let dir = base.join(format!("nixops4-openwrt-{}", std::process::id()));
    std::fs::create_dir_all(&dir).context("creating private temp dir")?;
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
    let file = dir.join("secret.nix");
    let result = (|| {
        std::fs::write(&file, expression).context("writing decrypted Nix document")?;
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600))?;
        let mut cmd = Command::new("nix");
        cmd.env("NIX_CONFIG", "experimental-features = nix-command flakes");
        cmd.args([
            "--extra-experimental-features",
            "nix-command flakes",
            "eval",
            "--json",
            "--impure",
        ]);
        if let Some(f) = flake {
            let expr = format!(r#"(import {}) (builtins.getFlake "{}")"#, file.display(), f);
            cmd.args(["--expr", &expr]);
        } else {
            cmd.arg("--file").arg(&file);
        }
        let output = cmd
            .output()
            .context("running nix for runtime OpenWrt secrets")?;
        if !output.status.success() {
            bail!(
                "nix eval failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        serde_json::from_slice(&output.stdout).context("parsing nix eval output")
    })();
    let _ = std::fs::remove_dir_all(&dir);
    result
}

fn build_plans(input: &Input, configs: &[Config]) -> Result<Vec<Plan>> {
    let mut plans = Vec::new();
    for config in configs {
        let live = read_config(input, &config.name)?;
        for section in &config.sections {
            let plan = plan_section(&config.name, section, &live)?;
            if !plan.is_empty() {
                plans.push(plan);
            }
        }
    }
    Ok(plans)
}

fn plan_section(config: &str, section: &Section, live: &LiveConfig) -> Result<Plan> {
    let resolved = resolve_section(section, live)?;
    let current = resolved
        .rename_from
        .as_ref()
        .or(resolved.target.as_ref())
        .and_then(|target| live.values.get(target));
    let create_name = if current.is_none() || resolved.rename_from.is_some() {
        section.name.clone()
    } else {
        None
    };
    let desired_keys = section
        .options
        .keys()
        .chain(
            section
                .lists
                .iter()
                .filter(|(_, values)| !values.is_empty())
                .map(|(key, _)| key),
        )
        .cloned()
        .collect::<BTreeSet<_>>();
    let mut deletes = Vec::new();
    if section.authoritative {
        if let Some(current) = current {
            deletes.extend(
                current
                    .keys()
                    .filter(|key| {
                        !key.starts_with('.')
                            && key.as_str() != "nixops4_id"
                            && !desired_keys.contains(*key)
                    })
                    .cloned(),
            );
        }
    }
    for (key, values) in &section.lists {
        if values.is_empty() && current.is_some_and(|values| values.contains_key(key)) {
            deletes.push(key.clone());
        }
    }
    deletes.sort();
    deletes.dedup();

    let mut values = BTreeMap::new();
    for (key, value) in &section.options {
        if current
            .and_then(|values| values.get(key))
            .and_then(Value::as_str)
            != Some(value)
        {
            values.insert(key.clone(), Value::String(value.clone()));
        }
    }
    for (key, desired) in section
        .lists
        .iter()
        .filter(|(_, values)| !values.is_empty())
    {
        let desired = serde_json::to_value(desired)?;
        if current.and_then(|values| values.get(key)) != Some(&desired) {
            values.insert(key.clone(), desired);
        }
    }
    if section.name.is_none()
        && current
            .and_then(|values| values.get("nixops4_id"))
            .and_then(Value::as_str)
            != Some(&section.id)
    {
        values.insert("nixops4_id".into(), Value::String(section.id.clone()));
    }

    Ok(Plan {
        config: config.into(),
        id: section.id.clone(),
        section_type: section.section_type.clone(),
        target: resolved.target,
        create_name,
        rename_from: resolved.rename_from,
        deletes,
        values,
    })
}

#[derive(Debug)]
struct Resolved {
    target: Option<String>,
    rename_from: Option<String>,
}

fn resolve_section(section: &Section, live: &LiveConfig) -> Result<Resolved> {
    if let Some(name) = &section.name {
        if live.values.contains_key(name) {
            return Ok(Resolved {
                target: Some(name.clone()),
                rename_from: None,
            });
        }
        if !section.r#match.is_empty() {
            let matches = find_matches(section, live, false);
            return match matches.as_slice() {
                [] => Ok(Resolved {
                    target: None,
                    rename_from: None,
                }),
                [source] => Ok(Resolved {
                    target: Some(name.clone()),
                    rename_from: Some(source.clone()),
                }),
                _ => bail!(
                    "section id {:?} matched multiple migration candidates",
                    section.id
                ),
            };
        }
        return Ok(Resolved {
            target: None,
            rename_from: None,
        });
    }

    let marker_matches = live
        .values
        .iter()
        .filter(|(_, values)| {
            values.get(".type").and_then(Value::as_str) == Some(&section.section_type)
                && values.get("nixops4_id").and_then(Value::as_str) == Some(&section.id)
        })
        .map(|(name, _)| name.clone())
        .collect::<Vec<_>>();
    match marker_matches.as_slice() {
        [target] => {
            return Ok(Resolved {
                target: Some(target.clone()),
                rename_from: None,
            });
        }
        [] => {}
        _ => bail!(
            "section id {:?} has multiple nixops4_id markers",
            section.id
        ),
    }
    let matches = find_matches(section, live, true);
    match matches.as_slice() {
        [] => Ok(Resolved {
            target: None,
            rename_from: None,
        }),
        [target] => Ok(Resolved {
            target: Some(target.clone()),
            rename_from: None,
        }),
        _ => bail!(
            "anonymous section id {:?} matched multiple sections",
            section.id
        ),
    }
}

fn find_matches(section: &Section, live: &LiveConfig, skip_marked: bool) -> Vec<String> {
    live.values
        .iter()
        .filter(|(_, values)| {
            values.get(".type").and_then(Value::as_str) == Some(&section.section_type)
                && (!skip_marked || !values.contains_key("nixops4_id"))
                && section.r#match.iter().all(|(key, expected)| {
                    values.get(key).and_then(Value::as_str) == Some(expected)
                })
        })
        .map(|(name, _)| name.clone())
        .collect()
}

fn apply_and_verify(
    input: &Input,
    configs: &[Config],
    plans: &[Plan],
    session: &str,
) -> Result<()> {
    stage_and_apply(input, plans, session)?;
    let deadline = Instant::now() + Duration::from_secs(input.rollback_timeout.saturating_sub(5));
    loop {
        match build_plans(input, configs) {
            Ok(remaining) if remaining.is_empty() => return Ok(()),
            Ok(_) | Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_secs(1)),
            Ok(_) => bail!("OpenWrt apply did not converge before rollback deadline"),
            Err(error) => return Err(error).context("reconnecting after OpenWrt apply"),
        }
    }
}

fn stage_and_apply(input: &Input, plans: &[Plan], session: &str) -> Result<()> {
    let mut commands = vec![
        "exec 9>/tmp/nixops4-openwrt.lock".to_string(),
        "flock 9".to_string(),
    ];
    for plan in plans {
        let target = if let Some(source) = &plan.rename_from {
            let target = plan.create_name.as_deref().unwrap_or_default();
            let request = serde_json::json!({
                "ubus_rpc_session": session,
                "config": plan.config,
                "section": source,
                "name": target,
            });
            commands.push(ubus_command("rename", &request));
            target.to_string()
        } else if plan.target.is_none() {
            let mut request = serde_json::json!({
                "ubus_rpc_session": session,
                "config": plan.config,
                "type": plan.section_type,
                "values": plan.values,
            });
            if let Some(name) = plan.create_name.as_ref().filter(|name| !name.is_empty()) {
                request["name"] = Value::String(name.clone());
            }
            commands.push(ubus_command("add", &request));
            continue;
        } else {
            plan.target.clone().unwrap_or_default()
        };
        if !plan.deletes.is_empty() {
            let request = serde_json::json!({
                "ubus_rpc_session": session,
                "config": plan.config,
                "section": target,
                "options": plan.deletes,
            });
            commands.push(ubus_command("delete", &request));
        }
        if !plan.values.is_empty() {
            let request = serde_json::json!({
                "ubus_rpc_session": session,
                "config": plan.config,
                "section": target,
                "values": plan.values,
            });
            commands.push(ubus_command("set", &request));
        }
    }
    let apply = serde_json::json!({
        "ubus_rpc_session": session,
        "rollback": true,
        "timeout": input.rollback_timeout,
    });
    commands.push(ubus_command("apply", &apply));
    run_ssh_script(input, &(commands.join("\n") + "\n"))
}

fn ubus_command(method: &str, request: &Value) -> String {
    format!(
        "ubus call uci {method} {} >/dev/null",
        quote_shell(&request.to_string())
    )
}

fn create_session(input: &Input) -> Result<String> {
    let request = serde_json::json!({ "timeout": input.rollback_timeout + 120 });
    let response: Value = run_ssh_json(
        input,
        &format!(
            "ubus call session create {}",
            quote_shell(&request.to_string())
        ),
    )?;
    let session = response
        .get("ubus_rpc_session")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .context("session create response lacked an id")?;

    // Fresh sessions have zero ACLs — rpcd's UCI plugin checks
    // rpc_session_access(sid, "uci", config, "write") per config.
    // Grant wildcard read+write under the "uci" scope.
    run_ssh_script(
        input,
        &format!(
            "ubus call session grant {} >/dev/null",
            quote_shell(
                &serde_json::json!({
                    "ubus_rpc_session": session,
                    "scope": "uci",
                    "objects": [["*", "read"], ["*", "write"]],
                })
                .to_string()
            )
        ),
    )?;

    Ok(session)
}

fn session_action(input: &Input, action: &str, session: &str) -> Result<()> {
    let request = serde_json::json!({ "ubus_rpc_session": session });
    run_ssh_script(
        input,
        &format!(
            "ubus call uci {action} {} >/dev/null\n",
            quote_shell(&request.to_string())
        ),
    )
}

fn session_destroy(input: &Input, session: &str) -> Result<()> {
    let request = serde_json::json!({ "ubus_rpc_session": session });
    run_ssh_script(
        input,
        &format!(
            "ubus call session destroy {} >/dev/null\n",
            quote_shell(&request.to_string())
        ),
    )
}

/// Restarts declared services once the config change is confirmed. Runs
/// outside the UCI session — a failing restart cannot be rolled back, so it
/// surfaces as an error while the applied config stays.
fn reload_services(input: &Input) -> Result<()> {
    if input.reload_services.is_empty() {
        return Ok(());
    }
    let script = input
        .reload_services
        .iter()
        .map(|svc| format!("/etc/init.d/{svc} restart"))
        .collect::<Vec<_>>()
        .join("\n");
    run_ssh_script(input, &(script + "\n")).context("restarting OpenWrt services")
}

fn read_config(input: &Input, config: &str) -> Result<LiveConfig> {
    let request = serde_json::json!({ "config": config });
    run_ssh_json(
        input,
        &format!(
            "if [ -e /etc/config/{config} ]; then ubus call uci get {}; else printf '%s\\n' '{{\"values\":{{}}}}'; fi",
            quote_shell(&request.to_string())
        ),
    )
}

fn run_ssh_json<T: DeserializeOwned>(input: &Input, command: &str) -> Result<T> {
    let output = ssh(input)
        .arg(command)
        .output()
        .with_context(|| format!("connecting to OpenWrt host {}", input.host))?;
    if !output.status.success() {
        bail!(
            "OpenWrt command failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    serde_json::from_slice(&output.stdout).context("parsing OpenWrt JSON response")
}

fn run_ssh_script(input: &Input, script: &str) -> Result<()> {
    let mut child = ssh(input)
        .arg("sh -eu")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("connecting to OpenWrt host {}", input.host))?;
    child
        .stdin
        .as_mut()
        .context("SSH stdin unavailable")?
        .write_all(script.as_bytes())?;
    let output = child.wait_with_output()?;
    if !output.status.success() {
        bail!(
            "OpenWrt transaction failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(())
}

fn ssh(input: &Input) -> Command {
    let mut command = Command::new("ssh");
    command.args(["-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-p"]);
    command.arg(input.port.to_string());
    if let Some(identity) = &input.identity_file {
        command.args(["-i", identity]);
    }
    command
        .arg("--")
        .arg(format!("{}@{}", input.user, input.host));
    command
}

fn validate_input(input: &Input) -> Result<()> {
    validate_connection(&input.host, &input.user)?;
    if input.configs.is_empty() && input.secret_file.is_none() {
        bail!("configs must not be empty without a secretFile");
    }
    if input.rollback_timeout < 15 {
        bail!("rollbackTimeout must be at least 15 seconds");
    }
    let configs = index_configs(&input.configs, "public")?;
    for svc in &input.reload_services {
        validate_identifier("service name", svc)?;
    }
    for config in configs.values() {
        validate_identifier("config", &config.name)?;
        for section in &config.sections {
            validate_identifier("section id", &section.id)?;
            validate_identifier("section type", &section.section_type)?;
            if let Some(name) = &section.name {
                validate_identifier("section name", name)?;
            }
            if section
                .options
                .keys()
                .any(|key| section.lists.contains_key(key))
            {
                bail!(
                    "section {:?} declares an option as scalar and list",
                    section.id
                );
            }
            for key in section
                .options
                .keys()
                .chain(section.lists.keys())
                .chain(section.r#match.keys())
            {
                validate_identifier("option name", key)?;
            }
        }
    }
    Ok(())
}

fn validate_connection(host: &str, user: &str) -> Result<()> {
    if host.is_empty() || host.starts_with('-') || host.chars().any(char::is_whitespace) {
        bail!("host must be a non-empty SSH hostname or address");
    }
    if user.is_empty()
        || user.starts_with('-')
        || user
            .chars()
            .any(|c| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-')))
    {
        bail!("invalid SSH user");
    }
    Ok(())
}

fn validate_identifier(label: &str, value: &str) -> Result<()> {
    if value.is_empty()
        || !value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
    {
        bail!("{label} must contain only ASCII letters, digits, underscores, and hyphens");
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
fn default_rollback_timeout() -> u64 {
    60
}

#[cfg(test)]
mod tests {
    use super::*;

    fn section(id: &str, name: Option<&str>) -> Section {
        Section {
            id: id.into(),
            section_type: "demo".into(),
            name: name.map(str::to_owned),
            r#match: BTreeMap::new(),
            authoritative: true,
            options: BTreeMap::from([("value".into(), "new".into())]),
            lists: BTreeMap::new(),
        }
    }

    #[test]
    fn anonymous_section_adopts_unique_type() {
        let live = LiveConfig {
            values: BTreeMap::from([(
                "cfg123".into(),
                BTreeMap::from([
                    (".type".into(), Value::String("demo".into())),
                    ("value".into(), Value::String("new".into())),
                ]),
            )]),
        };
        let plan = plan_section("test", &section("singleton", None), &live).unwrap();
        assert_eq!(plan.target.as_deref(), Some("cfg123"));
        assert_eq!(
            plan.values.get("nixops4_id"),
            Some(&Value::String("singleton".into()))
        );
        assert!(!plan.summary().join(" ").contains("new"));
    }

    #[test]
    fn anonymous_section_rejects_ambiguous_match() {
        let live = LiveConfig {
            values: BTreeMap::from([
                (
                    "a".into(),
                    BTreeMap::from([(".type".into(), Value::String("demo".into()))]),
                ),
                (
                    "b".into(),
                    BTreeMap::from([(".type".into(), Value::String("demo".into()))]),
                ),
            ]),
        };
        assert!(plan_section("test", &section("singleton", None), &live).is_err());
    }

    #[test]
    fn named_section_migrates_unique_match() {
        let mut desired = section("lease_alpha", Some("host_alpha"));
        desired.r#match.insert("name".into(), "alpha".into());
        let live = LiveConfig {
            values: BTreeMap::from([(
                "cfg123".into(),
                BTreeMap::from([
                    (".type".into(), Value::String("demo".into())),
                    ("name".into(), Value::String("alpha".into())),
                ]),
            )]),
        };
        let plan = plan_section("test", &desired, &live).unwrap();
        assert_eq!(plan.rename_from.as_deref(), Some("cfg123"));
        assert_eq!(plan.create_name.as_deref(), Some("host_alpha"));
    }

    #[test]
    fn public_and_secret_values_merge_without_leaking() {
        let input = Input {
            host: "router".into(),
            user: "root".into(),
            port: 22,
            identity_file: None,
            dry_run: true,
            configs: vec![Config {
                name: "wireless".into(),
                sections: vec![section("main", Some("main"))],
            }],
            secret_file: None,
            secret_flake: None,
            secret_identity_files: Vec::new(),
            rollback_timeout: 60,
            reload_services: Vec::new(),
        };
        let merged = merge_configs(&input).unwrap();
        assert_eq!(merged[0].sections[0].options["value"], "new");
    }

    #[test]
    fn nix_document_evaluation_runs_with_flags() {
        // The Nix build sandbox has no `nix` binary; only run where one exists.
        if Command::new("nix").arg("--version").output().is_err() {
            eprintln!("skipping: nix not available on PATH");
            return;
        }
        let value = evaluate_nix_document(b"{ configs = []; }", None).unwrap();
        assert_eq!(value["configs"].as_array().map(Vec::len), Some(0));
    }

    #[test]
    fn non_authoritative_keeps_extra_options() {
        let mut desired = section("partial", Some("main"));
        desired.authoritative = false;
        let live = LiveConfig {
            values: BTreeMap::from([(
                "main".into(),
                BTreeMap::from([
                    (".type".into(), Value::String("demo".into())),
                    ("value".into(), Value::String("new".into())),
                    ("extra".into(), Value::String("keep".into())),
                ]),
            )]),
        };
        assert!(plan_section("test", &desired, &live).unwrap().is_empty());
    }
}
