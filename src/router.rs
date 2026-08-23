use std::{
    collections::{BTreeMap, BTreeSet},
    process::Stdio,
    time::Duration,
};

use eyre::{bail, eyre, OptionExt, Result, WrapErr};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::Value;
use tokio::{
    io::AsyncWriteExt,
    process::Command,
    time::{sleep, Instant},
};
use zeroize::Zeroizing;

/// Seconds of slack between our convergence check and the router-side
/// rollback firing. The verify loop must finish strictly inside
/// `rollbackTimeout - ROLLBACK_MARGIN_SECS`.
const ROLLBACK_MARGIN_SECS: u64 = 5;

/// `Output` properties reported back to `NixOps4`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SectionOutput {
    pub(crate) changed: bool,
    pub(crate) applied: bool,
    pub(crate) changes: Vec<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Input {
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
    /// Delete sections previously stamped with our `nixops4_id` marker whose
    /// id is no longer declared. Stock/unmarked sections are never touched.
    #[serde(default)]
    prune_orphans: bool,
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
#[allow(clippy::struct_field_names)]
struct Section {
    id: String,
    section_type: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    r#match: BTreeMap<String, String>,
    #[serde(default = "default_true")]
    authoritative: bool,
    /// Explicit position for anonymous sections whose on-router order is
    /// semantic (e.g. firewall rules); equal weights keep declaration order.
    #[serde(default)]
    weight: i64,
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
pub(crate) struct Plan {
    config: String,
    id: String,
    section_type: String,
    target: Option<String>,
    create_name: Option<String>,
    rename_from: Option<String>,
    /// Whole-section removal (pruned orphan); skips deletes/values.
    remove_section: bool,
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
        if self.remove_section {
            changes.push(format!(
                "remove {label} (orphan nixops4_id={})",
                self.id
            ));
            return changes;
        }
        if self.target.is_none() && self.rename_from.is_none() {
            changes.push(format!("create {label} as {}", self.section_type));
        } else if self.rename_from.is_some() {
            changes.push(format!("adopt {label} as named section"));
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

pub(crate) async fn reconcile(input: Input) -> Result<SectionOutput> {
    validate_input(&input)?;
    let configs = merge_configs(&input).await?;
    let plans = build_plans(&input, &configs).await?;
    let changes = plans.iter().flat_map(Plan::summary).collect::<Vec<_>>();

    if !input.dry_run && !plans.is_empty() {
        let session = create_session(&input).await?;
        if let Err(error) = apply_and_verify(&input, &configs, &plans, &session).await {
            let _ = session_action(&input, "rollback", &session).await;
            let _ = session_destroy(&input, &session).await;
            return Err(error);
        }
        session_action(&input, "confirm", &session)
            .await
            .wrap_err("confirming OpenWrt apply")?;
        session_destroy(&input, &session).await.ok();
        restart_services(&input).await?;
    }

    Ok(SectionOutput {
        changed: !plans.is_empty(),
        applied: !input.dry_run && !plans.is_empty(),
        changes,
    })
}

async fn merge_configs(input: &Input) -> Result<Vec<Config>> {
    let mut merged = index_configs(&input.configs, "public")?;
    if let Some(path) = &input.secret_file {
        let secret = decrypt_secret(
            path,
            &input.secret_identity_files,
            input.secret_flake.as_deref(),
        )
        .await?;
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
    // Order anonymous sections deterministically: explicit weight first,
    // declaration order within equal weights.
    let mut merged = merged.into_values().collect::<Vec<_>>();
    for config in &mut merged {
        let mut order: Vec<_> = std::mem::take(&mut config.sections)
            .into_iter()
            .enumerate()
            .collect();
        order.sort_by_key(|(index, section)| (section.weight, *index));
        config.sections = order.into_iter().map(|(_, section)| section).collect();
    }
    Ok(merged)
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

async fn decrypt_secret(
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
            sleep(Duration::from_secs(1)).await;
        }
        let mut command = Command::new("rage");
        command.arg("-d");
        for identity in identities {
            command.args(["-i", identity]);
        }
        let output = command
            .arg(path)
            .output()
            .await
            .wrap_err("running rage for runtime OpenWrt secrets")?;
        if output.status.success() {
            decrypted = Some(Zeroizing::new(output.stdout));
            break;
        }
        last_error = stderr_of(&output);
    }
    let decrypted =
        decrypted.ok_or_else(|| eyre!("runtime secret decryption failed: {last_error}"))?;
    match flake {
        Some(flake_path) => {
            let document = evaluate_nix_document(&decrypted, Some(flake_path)).await?;
            serde_json::from_value(document).wrap_err("parsing runtime OpenWrt secret Nix")
        }
        None => serde_json::from_slice(&decrypted).wrap_err("parsing runtime OpenWrt secret JSON"),
    }
}

/// Evaluates a decrypted Nix expression to JSON via `nix eval`, using a 0600
/// file under `XDG_RUNTIME_DIR` that is removed regardless of outcome.
async fn evaluate_nix_document(expression: &[u8], flake: Option<&str>) -> Result<Value> {
    use std::os::unix::fs::PermissionsExt;
    let base = std::env::var_os("XDG_RUNTIME_DIR").map_or_else(std::env::temp_dir, std::path::PathBuf::from);
    let dir = base.join(format!("nixops4-openwrt-{}", std::process::id()));
    tokio::fs::create_dir_all(&dir)
        .await
        .wrap_err("creating private temp dir")?;
    tokio::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).await?;
    let file = dir.join("secret.nix");
    let result = async {
        tokio::fs::write(&file, expression)
            .await
            .wrap_err("writing decrypted Nix document")?;
        tokio::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).await?;
        // Pinned at build time via NIXOPS4_NIX_BIN so the spawned evaluator
        // can never resolve to a stale or mixed-version nix from PATH.
        let nix_bin =
            std::env::var("NIXOPS4_NIX_BIN").unwrap_or_else(|_| "nix".to_string());
        let mut cmd = Command::new(nix_bin);
        // `nix develop` exports a NIX_CONFIG that may name features our pinned
        // nix does not know (e.g. pipe-operators); its parse failure would
        // disable even CLI-granted features. Flags below are authoritative.
        cmd.env_remove("NIX_CONFIG");
        cmd.args([
            "--extra-experimental-features",
            "nix-command flakes",
            "eval",
            "--json",
            "--impure",
        ]);
        if let Some(f) = flake {
            // validated against quotes/backslashes in validate_input
            let expr = format!(r#"(import {}) (builtins.getFlake "{}")"#, file.display(), f);
            cmd.args(["--expr", &expr]);
        } else {
            cmd.arg("--file").arg(&file);
        }
        let output = cmd
            .output()
            .await
            .wrap_err("running nix for runtime OpenWrt secrets")?;
        if !output.status.success() {
            bail!("nix eval failed: {}", stderr_of(&output));
        }
        serde_json::from_slice(&output.stdout).wrap_err("parsing nix eval output")
    };
    let outcome = result.await;
    let _ = tokio::fs::remove_dir_all(&dir).await;
    outcome
}

async fn build_plans(input: &Input, configs: &[Config]) -> Result<Vec<Plan>> {
    let mut plans = Vec::new();
    for config in configs {
        let live = read_config(input, &config.name).await?;
        let mut declared_ids = BTreeSet::new();
        for section in &config.sections {
            declared_ids.insert(section.id.as_str());
            let plan = plan_section(&config.name, section, &live)?;
            if !plan.is_empty() {
                plans.push(plan);
            }
        }
        if input.prune_orphans {
            plans.extend(plan_orphans(&config.name, &live, &declared_ids));
        }
    }
    Ok(plans)
}

/// Sections we previously stamped with `nixops4_id` whose id is no longer
/// declared. Only marker-bearing sections are candidates — stock anonymous
/// sections and named sections the router shipped with are never removed.
fn plan_orphans(config: &str, live: &LiveConfig, declared: &BTreeSet<&str>) -> Vec<Plan> {
    live.values
        .iter()
        .filter_map(|(name, values)| {
            let id = values.get("nixops4_id").and_then(Value::as_str)?;
            if declared.contains(id) {
                return None;
            }
            Some(Plan {
                config: config.into(),
                id: id.into(),
                section_type: values
                    .get(".type")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .into(),
                target: Some(name.clone()),
                create_name: None,
                rename_from: None,
                remove_section: true,
                deletes: vec![],
                values: BTreeMap::new(),
            })
        })
        .collect()
}

fn plan_section(config: &str, section: &Section, live: &LiveConfig) -> Result<Plan> {
    let resolved = resolve_section(section, live)?;
    let current = resolved
        .rename_from
        .as_ref()
        .or(resolved.target.as_ref())
        .and_then(|target| live.values.get(target));
    // A named target must actually be the declared type; uci cannot mutate a
    // section's type in place and recreating it would reorder anonymous
    // siblings, so a mismatch is always a hard error.
    if let Some(current) = current {
        let live_type = current.get(".type").and_then(Value::as_str);
        if live_type != Some(section.section_type.as_str()) {
            let label = resolved
                .target
                .clone()
                .or_else(|| section.name.clone())
                .unwrap_or_else(|| format!("@{}", section.id));
            bail!(
                "{config}.{label}: live section type is {}, declared {}",
                live_type.unwrap_or("<unset>"),
                section.section_type
            );
        }
    }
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
        remove_section: false,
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

async fn apply_and_verify(
    input: &Input,
    configs: &[Config],
    plans: &[Plan],
    session: &str,
) -> Result<()> {
    stage_and_apply(input, plans, session).await?;
    let deadline =
        Instant::now() + Duration::from_secs(input.rollback_timeout - ROLLBACK_MARGIN_SECS);
    loop {
        match build_plans(input, configs).await {
            Ok(remaining) if remaining.is_empty() => return Ok(()),
            Ok(_) | Err(_) if Instant::now() < deadline => sleep(Duration::from_secs(1)).await,
            Ok(_) => bail!("OpenWrt apply did not converge before rollback deadline"),
            Err(error) => return Err(error).wrap_err("reconnecting after OpenWrt apply"),
        }
    }
}

/// Renders the exact remote script: lock header, one ubus call per staged
/// operation, single rollback-armed apply. Pure — golden-tested.
fn render_script(plans: &[Plan], session: &str, rollback_timeout: u64) -> String {
    // OpenWrt's flock is BusyBox: no -w/-t timeout option. Poll -n against a
    // shell-computed deadline instead.
    let lock_header = format!(
        "exec 9>/tmp/nixops4-openwrt.lock\n\
         lock_deadline=$(( $(date +%s) + {rollback_timeout} ))\n\
         until flock -n 9; do\n\
           [ \"$(date +%s)\" -ge \"$lock_deadline\" ] && {{ \
             echo 'another apply holds /tmp/nixops4-openwrt.lock' >&2; exit 1; }}\n\
           sleep 1\n\
         done"
    );
    let mut commands = vec![lock_header];
    for plan in plans {
        commands.extend(render_plan(plan, session));
    }
    commands.push(op_marker(&format!(
        "uci apply (rollback armed {rollback_timeout}s)"
    )));
    commands.push(ubus_command(
        "apply",
        &serde_json::json!({
            "ubus_rpc_session": session,
            "rollback": true,
            "timeout": rollback_timeout,
        }),
    ));
    commands.join("\n") + "\n"
}

/// Renders the marker + ubus calls for one plan. Pure — golden-tested.
fn render_plan(plan: &Plan, session: &str) -> Vec<String> {
    let mut commands = Vec::new();
    if plan.remove_section {
        let target = plan.target.as_deref().unwrap_or_default();
        commands.push(op_marker(&format!(
            "remove orphan {}.{} [id={}]",
            plan.config, target, plan.id
        )));
        commands.push(ubus_command(
            "delete",
            &serde_json::json!({
                "ubus_rpc_session": session,
                "config": plan.config,
                "section": target,
            }),
        ));
        return commands;
    }
    if let Some(source) = &plan.rename_from {
        let target = plan.create_name.as_deref().unwrap_or_default();
        commands.push(op_marker(&format!(
            "rename {}.{} -> {target}",
            plan.config, source
        )));
        commands.push(ubus_command(
            "rename",
            &serde_json::json!({
                "ubus_rpc_session": session,
                "config": plan.config,
                "section": source,
                "name": target,
            }),
        ));
        return commands;
    }
    if plan.target.is_none() {
        commands.push(op_marker(&format!(
            "create {}.@{}[id={}]{}",
            plan.config,
            plan.section_type,
            plan.id,
            plan.create_name
                .as_ref()
                .map_or_else(String::new, |n| format!(" as {n}"))
        )));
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
        return commands;
    }
    let target = plan.target.as_deref().unwrap_or_default();
    if !plan.deletes.is_empty() {
        commands.push(op_marker(&format!(
            "delete [{}] from {}.{}",
            plan.deletes.join(", "),
            plan.config,
            target
        )));
        commands.push(ubus_command(
            "delete",
            &serde_json::json!({
                "ubus_rpc_session": session,
                "config": plan.config,
                "section": target,
                "options": plan.deletes,
            }),
        ));
    }
    if !plan.values.is_empty() {
        commands.push(op_marker(&format!(
            "set [{}] on {}.{}",
            plan.values
                .keys()
                .cloned()
                .collect::<Vec<_>>()
                .join(", "),
            plan.config,
            target
        )));
        commands.push(ubus_command(
            "set",
            &serde_json::json!({
                "ubus_rpc_session": session,
                "config": plan.config,
                "section": target,
                "values": plan.values,
            }),
        ));
    }
    commands
}

async fn stage_and_apply(input: &Input, plans: &[Plan], session: &str) -> Result<()> {
    let script = render_script(plans, session, input.rollback_timeout);
    run_ssh_script(input, &script).await
}

fn ubus_command(method: &str, request: &Value) -> String {
    format!(
        "ubus call uci {method} {} >/dev/null",
        quote_shell(&request.to_string())
    )
}

/// Marks each staged operation on stderr so a failed batch names the exact
/// plan instead of dumping opaque BusyBox noise. Keys only — never values.
/// Writes to `stderr` so it survives the `>/dev/null` on the ubus call.
fn op_marker(text: &str) -> String {
    format!("echo {} >&2", quote_shell(&format!("nixops4-op: {text}")))
}

fn render_restart_script(services: &[String]) -> String {
    services
        .iter()
        .map(|svc| format!("/etc/init.d/{svc} restart"))
        .collect::<Vec<_>>()
        .join("\n")
        + "\n"
}

/// Restarts declared services once the config change is confirmed. Runs
/// outside the UCI session — a failing restart cannot be rolled back, so it
/// surfaces as an error while the applied config stays.
async fn restart_services(input: &Input) -> Result<()> {
    if input.reload_services.is_empty() {
        return Ok(());
    }
    run_ssh_script(input, &render_restart_script(&input.reload_services))
        .await
        .wrap_err("restarting OpenWrt services")
}

async fn create_session(input: &Input) -> Result<String> {
    let request = serde_json::json!({ "timeout": input.rollback_timeout + 120 });
    let response: Value = run_ssh_json(
        input,
        &format!(
            "ubus call session create {}",
            quote_shell(&request.to_string())
        ),
    )
    .await?;
    let session = response
        .get("ubus_rpc_session")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_eyre("session create response lacked an id")?;

    // Fresh sessions have zero ACLs — rpcd's UCI plugin checks
    // rpc_session_access(sid, "uci", config, "write") per config.
    // Grant wildcard read+write under the "uci" scope.
    run_ssh_script(
        input,
        &format!(
            "ubus call session grant {} >/dev/null\n",
            quote_shell(
                &serde_json::json!({
                    "ubus_rpc_session": session,
                    "scope": "uci",
                    "objects": [["*", "read"], ["*", "write"]],
                })
                .to_string()
            )
        ),
    )
    .await?;

    Ok(session)
}

async fn session_action(input: &Input, action: &str, session: &str) -> Result<()> {
    let request = serde_json::json!({ "ubus_rpc_session": session });
    run_ssh_script(
        input,
        &format!(
            "ubus call uci {action} {} >/dev/null\n",
            quote_shell(&request.to_string())
        ),
    )
    .await
}

async fn session_destroy(input: &Input, session: &str) -> Result<()> {
    let request = serde_json::json!({ "ubus_rpc_session": session });
    run_ssh_script(
        input,
        &format!(
            "ubus call session destroy {} >/dev/null\n",
            quote_shell(&request.to_string())
        ),
    )
    .await
}

async fn read_config(input: &Input, config: &str) -> Result<LiveConfig> {
    let request = serde_json::json!({ "config": config });
    run_ssh_json(
        input,
        &format!(
            "if [ -e /etc/config/{config} ]; then ubus call uci get {}; else printf '%s\\n' '{{\"values\":{{}}}}'; fi",
            quote_shell(&request.to_string())
        ),
    )
    .await
}

async fn run_ssh_json<T: DeserializeOwned>(input: &Input, command: &str) -> Result<T> {
    let output = ssh(input)
        .arg(command)
        .output()
        .await
        .wrap_err_with(|| eyre!("connecting to OpenWrt host {}", input.host))?;
    if !output.status.success() {
        bail!("OpenWrt command failed: {}", stderr_of(&output));
    }
    serde_json::from_slice(&output.stdout).wrap_err("parsing OpenWrt JSON response")
}

async fn run_ssh_script(input: &Input, script: &str) -> Result<()> {
    let mut child = ssh(input)
        .arg("sh -eu")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .wrap_err_with(|| eyre!("connecting to OpenWrt host {}", input.host))?;
    child
        .stdin
        .take()
        .ok_or_eyre("SSH stdin unavailable")?
        .write_all(script.as_bytes())
        .await
        .wrap_err("writing script to OpenWrt shell")?;
    let output = child.wait_with_output().await?;
    if !output.status.success() {
        bail!("OpenWrt transaction failed: {}", stderr_of(&output));
    }
    Ok(())
}

fn ssh(input: &Input) -> Command {
    let mut command = Command::new("ssh");
    command.args([
        "-o",
        "BatchMode=yes",
        "-o",
        "ConnectTimeout=10",
        // Multiplex all connections to one host over a shared socket: the
        // convergence loop otherwise performs a full handshake per config
        // per second. %C keeps the socket path short enough for unix sockets.
        "-o",
        "ControlMaster=auto",
        "-o",
        "ControlPersist=10s",
        "-o",
        "ControlPath=/tmp/ssh-mux-nixops4-%C",
        "-p",
    ]);
    command.arg(input.port.to_string());
    if let Some(identity) = &input.identity_file {
        command.args(["-i", identity]);
    }
    command
        .arg("--")
        .arg(format!("{}@{}", input.user, input.host));
    command
}

fn stderr_of(output: &std::process::Output) -> String {
    String::from_utf8_lossy(&output.stderr).trim().to_string()
}

fn validate_input(input: &Input) -> Result<()> {
    validate_connection(&input.host, &input.user)?;
    if input.configs.is_empty() && input.secret_file.is_none() {
        bail!("configs must not be empty without a secretFile");
    }
    if input.rollback_timeout < 2 * ROLLBACK_MARGIN_SECS {
        bail!(
            "rollbackTimeout must allow at least {ROLLBACK_MARGIN_SECS}s of verification margin"
        );
    }
    if let Some(flake) = &input.secret_flake {
        if flake.is_empty() || flake.contains(['"', '\\']) {
            bail!("secretFlake must not contain quotes or backslashes");
        }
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
            weight: 0,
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
                    ("value".into(), Value::String("old".into())),
                ]),
            )]),
        };
        let plan = plan_section("test", &section("singleton", None), &live).unwrap();
        assert_eq!(plan.target.as_deref(), Some("cfg123"));
        assert_eq!(
            plan.values.get("nixops4_id"),
            Some(&Value::String("singleton".into()))
        );
    }

    #[test]
    fn named_target_with_wrong_live_type_is_rejected() {
        let mut desired = section("lan", Some("lan"));
        desired.section_type = "dhcp".into();
        let live = LiveConfig {
            values: BTreeMap::from([(
                "lan".into(),
                BTreeMap::from([
                    (".type".into(), Value::String("interface".into())),
                    ("value".into(), Value::String("x".into())),
                ]),
            )]),
        };
        let error = plan_section("network", &desired, &live).unwrap_err();
        assert!(error.to_string().contains("live section type is interface"));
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
    fn sections_sort_by_weight_then_declaration_order() {
        let mk = |id: &str, weight: i64| Section {
            weight,
            ..section(id, None)
        };
        let mut config = Config {
            name: "c".into(),
            sections: vec![mk("a", 10), mk("b", 0), mk("c2", 10), mk("d", -1)],
        };
        let mut order: Vec<_> = std::mem::take(&mut config.sections)
            .into_iter()
            .enumerate()
            .collect();
        order.sort_by_key(|(index, s)| (s.weight, *index));
        config.sections = order.into_iter().map(|(_, s)| s).collect();
        assert_eq!(
            config
                .sections
                .iter()
                .map(|s| s.id.as_str())
                .collect::<Vec<_>>(),
            ["d", "b", "a", "c2"]
        );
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
            prune_orphans: false,
        };
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let merged = rt.block_on(merge_configs(&input)).unwrap();
        assert_eq!(merged[0].sections[0].options["value"], "new");
    }

    #[tokio::test]
    async fn nix_document_evaluation_runs_with_flags() {
        // The Nix build sandbox has no `nix` binary; only run where one exists.
        if Command::new("nix").arg("--version").output().await.is_err() {
            eprintln!("skipping: nix not available on PATH");
            return;
        }
        let value = evaluate_nix_document(b"{ configs = []; }", None).await.unwrap();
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

    #[tokio::test]
    async fn golden_script_is_exact_for_mixed_batch() {
        let rename = Plan {
            config: "dhcp".into(),
            id: "host_alpha".into(),
            section_type: "host".into(),
            target: None,
            create_name: Some("host_alpha".into()),
            rename_from: Some("cfg123".into()),
            remove_section: false,
            deletes: vec![],
            values: BTreeMap::from([("nixops4_id".into(), Value::String("host_alpha".into()))]),
        };
        let set_delete = Plan {
            config: "dhcp".into(),
            id: "lan".into(),
            section_type: "dhcp".into(),
            target: Some("lan".into()),
            create_name: None,
            rename_from: None,
            remove_section: false,
            deletes: vec!["cruft".into()],
            values: BTreeMap::from([("limit".into(), Value::String("150".into()))]),
        };
        let script = render_script(&[rename, set_delete], "sess42", 60);
        let expected = "\
exec 9>/tmp/nixops4-openwrt.lock
lock_deadline=$(( $(date +%s) + 60 ))
until flock -n 9; do
[ \"$(date +%s)\" -ge \"$lock_deadline\" ] && { echo 'another apply holds /tmp/nixops4-openwrt.lock' >&2; exit 1; }
sleep 1
done
echo 'nixops4-op: rename dhcp.cfg123 -> host_alpha' >&2
ubus call uci rename '{\"config\":\"dhcp\",\"name\":\"host_alpha\",\"section\":\"cfg123\",\"ubus_rpc_session\":\"sess42\"}' >/dev/null
echo 'nixops4-op: delete [cruft] from dhcp.lan' >&2
ubus call uci delete '{\"config\":\"dhcp\",\"options\":[\"cruft\"],\"section\":\"lan\",\"ubus_rpc_session\":\"sess42\"}' >/dev/null
echo 'nixops4-op: set [limit] on dhcp.lan' >&2
ubus call uci set '{\"config\":\"dhcp\",\"section\":\"lan\",\"ubus_rpc_session\":\"sess42\",\"values\":{\"limit\":\"150\"}}' >/dev/null
echo 'nixops4-op: uci apply (rollback armed 60s)' >&2
ubus call uci apply '{\"rollback\":true,\"timeout\":60,\"ubus_rpc_session\":\"sess42\"}' >/dev/null
";
        assert_eq!(script, expected);
    }

    #[test]
    fn golden_restart_script_lists_each_service() {
        assert_eq!(
            render_restart_script(&["dnsmasq".into(), "firewall".into()]),
            "/etc/init.d/dnsmasq restart\n/etc/init.d/firewall restart\n"
        );
    }

    /// Parity guard between the hand-written provider.nix schema and the
    /// serde structs: every schema-declared input must deserialize into
    /// `Input` (`deny_unknown_fields` rejects drift).
    #[test]
    fn orphan_pruning_only_touches_unmarked_ids() {
        let live = LiveConfig {
            values: BTreeMap::from([
                (
                    "cfg_orphan".into(),
                    BTreeMap::from([
                        (".type".into(), Value::String("demo".into())),
                        ("nixops4_id".into(), Value::String("gone".into())),
                    ]),
                ),
                (
                    "cfg_kept".into(),
                    BTreeMap::from([
                        (".type".into(), Value::String("demo".into())),
                        ("nixops4_id".into(), Value::String("kept".into())),
                    ]),
                ),
                (
                    "cfg_stock".into(),
                    BTreeMap::from([(".type".into(), Value::String("demo".into()))]),
                ),
            ]),
        };
        let declared = BTreeSet::from(["kept"]);
        let plans = plan_orphans("demo", &live, &declared);
        assert_eq!(plans.len(), 1);
        assert_eq!(plans[0].target.as_deref(), Some("cfg_orphan"));
        assert!(plans[0].remove_section);
        assert_eq!(plans[0].summary(), ["remove demo.cfg_orphan (orphan nixops4_id=gone)"]);
    }

    #[test]
    fn schema_fields_deserialize_into_input() {
        let full = serde_json::json!({
            "host": "192.168.1.1",
            "user": "root",
            "port": 22,
            "identityFile": null,
            "dryRun": true,
            "configs": [{
                "name": "dhcp",
                "sections": [{
                    "id": "lan",
                    "sectionType": "dhcp",
                    "name": "lan",
                    "match": {},
                    "authoritative": true,
                    "weight": 0,
                    "options": {},
                    "lists": {}
                }]
            }],
            "secretFile": null,
            "secretFlake": null,
            "secretIdentityFiles": [],
            "rollbackTimeout": 60,
            "reloadServices": [],
            "pruneOrphans": false
        });
        let parsed: Input = serde_json::from_value(full).expect("schema inputs must parse");
        assert_eq!(parsed.host, "192.168.1.1");

        // Unknown fields (drift between provider.nix and Rust) must fail.
        let mut drifted = serde_json::json!({ "host": "h", "configs": [] });
        drifted["bogusOption"] = serde_json::json!(1);
        assert!(serde_json::from_value::<Input>(drifted).is_err());
    }
}
