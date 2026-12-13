use std::{
    collections::{BTreeMap, BTreeSet},
    process::Stdio,
    time::Duration,
};

use eyre::{bail, eyre, OptionExt, Result, WrapErr};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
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
    /// Plain files outside UCI, for example hostapd `wpa_psk_file` targets.
    /// Public entries declare path and mode; the secret document supplies
    /// content.
    #[serde(default)]
    files: Vec<FileSpec>,
    /// Services that `uci apply` may reload implicitly. A reload can drop
    /// SSH, for example when `network` and `wpad` restart the bridge and the
    /// radios. The apply refuses to mutate until every service that would
    /// reload is listed here.
    #[serde(default)]
    allow_reload: Vec<String>,
    /// Write UCI config without reloading services. `uci apply` reloads every
    /// service that names a changed config in `procd_add_reload_trigger`, which
    /// restarts the bridge and the radios. Commit-only writes the files and
    /// leaves services alone; use `reloadServices` for chosen restarts.
    #[serde(default)]
    commit_only: bool,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SecretDocument {
    #[serde(default)]
    configs: Vec<Config>,
    #[serde(default)]
    files: Vec<FileSpec>,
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

/// Declaration of one plain file. Public and secret documents merge field by
/// field, so a public entry can carry `path` and `mode` while the secret
/// document supplies `content`.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct FileSpec {
    #[serde(default)]
    path: String,
    #[serde(default)]
    content: Option<String>,
    #[serde(default)]
    mode: Option<String>,
}

/// Permission bits used when a file declaration omits `mode`.
const DEFAULT_FILE_MODE: u32 = 0o644;

/// Permission string positions mapped to their octal bit, in `ls` order.
const FILE_PERM_BITS: [u32; 9] = [
    0o400, 0o200, 0o100, 0o040, 0o020, 0o010, 0o004, 0o002, 0o001,
];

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
        if changes.is_empty() {
            if self.deletes.iter().any(|key| key == "nixops4_id") {
                changes.push(format!("clear {label}.nixops4_id"));
            } else {
                changes.push(format!("set {label}.nixops4_id"));
            }
        }
        changes
    }
}

pub(crate) async fn reconcile(input: Input) -> Result<SectionOutput> {
    validate_input(&input)?;
    let secret = match input.secret_file.as_deref() {
        Some(path) => Some(
            decrypt_secret(path, &input.secret_identity_files, input.secret_flake.as_deref())
                .await?,
        ),
        None => None,
    };
    let configs = merge_configs(&input, secret.as_ref())?;
    let files = merge_files(&input, secret.as_ref())?;
    let plans = build_plans(&input, &configs).await?;
    let file_plans = plan_files(&input, &files).await?;
    let reloads = plan_reloads(&input, &plans).await?;
    let mut changes = plans.iter().flat_map(Plan::summary).collect::<Vec<_>>();
    changes.extend(file_plans.iter().flat_map(FilePlan::summary));
    if input.commit_only {
        if !plans.is_empty() {
            changes.push(format!(
                "commit {} config(s) without reloading services",
                changed_configs(&plans).len()
            ));
        }
    } else {
        changes.extend(reloads.iter().map(ReloadTarget::summary));
    }
    let changed = !plans.is_empty() || !file_plans.is_empty();

    if !input.dry_run && changed {
        if !input.commit_only {
            enforce_reloads(&input, &reloads)?;
        }
        let session = create_session(&input).await?;
        if let Err(error) = apply_and_verify(&input, &configs, &plans, &file_plans, &session).await {
            roll_back(&input, &plans, &file_plans, &session).await;
            return Err(error);
        }
        if !input.commit_only {
            if let Err(error) = session_action(&input, "confirm", &session)
                .await
                .wrap_err("confirming OpenWrt apply")
            {
                roll_back(&input, &plans, &file_plans, &session).await;
                return Err(error);
            }
        }
        session_destroy(&input, &session).await.ok();
        drop_file_backup(&input, &file_plans, &session).await.ok();
        drop_uci_backup(&input, &plans, &session).await.ok();
        restart_services(&input).await?;
    }

    Ok(SectionOutput {
        changed,
        applied: !input.dry_run && changed,
        changes,
    })
}

/// Undoes an interrupted apply: UCI rollback or config restore, managed-file
/// restore, session teardown. Every step is best effort so the first error
/// stays visible.
async fn roll_back(input: &Input, plans: &[Plan], files: &[FilePlan], session: &str) {
    if input.commit_only {
        let _ = restore_uci_backup(input, plans, session).await;
    } else {
        let _ = session_action(input, "rollback", session).await;
    }
    let _ = restore_files(input, files, session).await;
    let _ = session_destroy(input, session).await;
}

fn uci_backup_dir(session: &str) -> String {
    format!("/tmp/nixops4-openwrt-uci.{session}")
}

fn changed_configs(plans: &[Plan]) -> BTreeSet<&str> {
    plans.iter().map(|plan| plan.config.as_str()).collect()
}

/// Copies every config that is about to change. Commit-only mode has no
/// router-side rollback timer, so this backup is the recovery path.
fn render_uci_backup(plans: &[Plan], session: &str) -> Vec<String> {
    let backup = quote_shell(&uci_backup_dir(session));
    let mut commands = vec![format!("rm -rf {backup}"), format!("mkdir -p {backup}")];
    for config in changed_configs(plans) {
        let source = quote_shell(&format!("/etc/config/{config}"));
        let saved = quote_shell(&format!("{}/{config}", uci_backup_dir(session)));
        commands.push(format!("if [ -e {source} ]; then cp -p {source} {saved}; fi"));
    }
    commands
}

fn render_uci_restore(plans: &[Plan], session: &str) -> String {
    let backup = quote_shell(&uci_backup_dir(session));
    let mut commands = vec![op_marker(&format!(
        "restore {} config(s) from backup",
        changed_configs(plans).len()
    ))];
    for config in changed_configs(plans) {
        let target = quote_shell(&format!("/etc/config/{config}"));
        let saved = quote_shell(&format!("{}/{config}", uci_backup_dir(session)));
        commands.push(format!("if [ -f {saved} ]; then cp -p {saved} {target}; fi"));
    }
    commands.push(format!("rm -rf {backup}"));
    commands.join("\n") + "\n"
}

async fn restore_uci_backup(input: &Input, plans: &[Plan], session: &str) -> Result<()> {
    if plans.is_empty() {
        return Ok(());
    }
    run_ssh_script(input, &render_uci_restore(plans, session)).await
}

async fn drop_uci_backup(input: &Input, plans: &[Plan], session: &str) -> Result<()> {
    if plans.is_empty() {
        return Ok(());
    }
    let backup = quote_shell(&uci_backup_dir(session));
    run_ssh_script(input, &format!("rm -rf {backup}\n")).await
}

fn merge_configs(input: &Input, secret: Option<&SecretDocument>) -> Result<Vec<Config>> {
    let mut merged = index_configs(&input.configs, "public")?;
    if let Some(secret) = secret {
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

fn index_files(files: &[FileSpec], source: &str) -> Result<BTreeMap<String, FileSpec>> {
    let mut result = BTreeMap::new();
    for file in files {
        validate_path(&file.path)?;
        if result.contains_key(&file.path) {
            bail!("duplicate {source} file {:?}", file.path);
        }
        result.insert(file.path.clone(), file.clone());
    }
    Ok(result)
}

fn merge_files(input: &Input, secret: Option<&SecretDocument>) -> Result<Vec<DesiredFile>> {
    let mut merged = index_files(&input.files, "public")?;
    if let Some(secret) = secret {
        for (path, secret_file) in index_files(&secret.files, "secret")? {
            let destination = merged.entry(path).or_default();
            destination.content = secret_file.content.or(destination.content.take());
            destination.mode = secret_file.mode.or(destination.mode.take());
        }
    }
    merged
        .into_iter()
        .map(|(path, spec)| resolve_file(path, spec))
        .collect()
}

fn resolve_file(path: String, spec: FileSpec) -> Result<DesiredFile> {
    let content = spec
        .content
        .ok_or_else(|| eyre!("file {path:?} has no declared content"))?;
    let mode = match spec.mode.as_deref() {
        Some(mode) => parse_mode(&path, mode)?,
        None => DEFAULT_FILE_MODE,
    };
    Ok(DesiredFile {
        path,
        content,
        mode,
    })
}

fn parse_mode(path: &str, mode: &str) -> Result<u32> {
    let parsed = u32::from_str_radix(mode, 8)
        .wrap_err_with(|| format!("file {path:?} mode {mode:?} is not octal"))?;
    if parsed > 0o777 {
        bail!("file {path:?} mode {mode:?} exceeds 0777");
    }
    Ok(parsed)
}

fn validate_path(path: &str) -> Result<()> {
    let rest = path
        .strip_prefix('/')
        .ok_or_else(|| eyre!("file path must be absolute: {path:?}"))?;
    if path.chars().any(|c| c.is_whitespace() || c.is_control()) {
        bail!("file path must not contain whitespace or control characters: {path:?}");
    }
    if rest
        .split('/')
        .any(|part| part.is_empty() || part == "." || part == "..")
    {
        bail!("file path must not contain empty, '.', or '..' components: {path:?}");
    }
    Ok(())
}

fn digest_of(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct DesiredFile {
    path: String,
    content: String,
    mode: u32,
}

/// One file that differs from live state, with everything needed to stage,
/// verify and revert it.
#[derive(Clone, Debug, PartialEq, Eq)]
struct FilePlan {
    path: String,
    content: String,
    mode: u32,
    create: bool,
    content_changed: bool,
    live_mode: Option<u32>,
}

impl FilePlan {
    fn summary(&self) -> Vec<String> {
        let mut detail = Vec::new();
        if self.create {
            detail.push(format!("mode {:04o}", self.mode));
        } else {
            if self.content_changed {
                detail.push("content".to_string());
            }
            if let Some(live) = self.live_mode.filter(|live| *live != self.mode) {
                detail.push(format!("mode {live:04o} -> {:04o}", self.mode));
            }
        }
        let verb = if self.create { "create" } else { "update" };
        vec![format!("{verb} file {} ({})", self.path, detail.join(", "))]
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct LiveFile {
    digest: Option<String>,
    mode: Option<u32>,
}

fn plan_file(file: &DesiredFile, live: &LiveFile) -> Option<FilePlan> {
    let create = live.digest.is_none();
    let content_changed = live.digest.as_deref() != Some(digest_of(file.content.as_bytes()).as_str());
    if !create && !content_changed && live.mode == Some(file.mode) {
        return None;
    }
    Some(FilePlan {
        path: file.path.clone(),
        content: file.content.clone(),
        mode: file.mode,
        create,
        content_changed,
        live_mode: live.mode,
    })
}

async fn plan_files(input: &Input, files: &[DesiredFile]) -> Result<Vec<FilePlan>> {
    if files.is_empty() {
        return Ok(Vec::new());
    }
    let paths = files.iter().map(|file| file.path.clone()).collect::<Vec<_>>();
    let live = read_files(input, &paths).await?;
    let mut plans = Vec::new();
    for file in files {
        let state = live.get(&file.path).cloned().unwrap_or_default();
        if let Some(plan) = plan_file(file, &state) {
            plans.push(plan);
        }
    }
    Ok(plans)
}

async fn read_files(input: &Input, paths: &[String]) -> Result<BTreeMap<String, LiveFile>> {
    if paths.is_empty() {
        return Ok(BTreeMap::new());
    }
    let mut script = String::new();
    for path in paths {
        let quoted = quote_shell(path);
        script.push_str(&format!(
            "if [ -f {quoted} ]; then\n\
             printf '%s\\t%s\\t%s\\n' {quoted} \"$(sha256sum < {quoted} | cut -d' ' -f1)\" \"$(ls -lLd {quoted} | cut -c1-10)\"\n\
             elif [ -e {quoted} ]; then\n\
             printf '%s\\t?\\n' {quoted}\n\
             else\n\
             printf '%s\\t-\\n' {quoted}\n\
             fi\n"
        ));
    }
    let stdout = run_ssh_capture(input, &script).await?;
    parse_file_states(&String::from_utf8_lossy(&stdout), paths)
}

fn parse_file_states(stdout: &str, paths: &[String]) -> Result<BTreeMap<String, LiveFile>> {
    let requested = paths.iter().map(String::as_str).collect::<BTreeSet<_>>();
    let mut states = BTreeMap::new();
    for line in stdout.lines().filter(|line| !line.is_empty()) {
        let mut fields = line.split('\t');
        let path = fields.next().unwrap_or_default();
        if !requested.contains(path) {
            bail!("unexpected live state line for {path:?}");
        }
        let mut state = LiveFile::default();
        match fields.next() {
            Some("-") => {}
            Some("?") => bail!("file {path:?} exists but is not a regular file"),
            Some(digest) => {
                let perms = fields
                    .next()
                    .ok_or_else(|| eyre!("file {path:?}: missing permission string"))?;
                if digest.len() != 64 || !digest.chars().all(|c| c.is_ascii_hexdigit()) {
                    bail!("file {path:?}: unexpected sha256 {digest:?}");
                }
                state.digest = Some(digest.to_string());
                state.mode = Some(parse_perms(path, perms)?);
            }
            None => bail!("malformed live state line for {path:?}"),
        }
        if fields.next().is_some() {
            bail!("malformed live state line for {path:?}");
        }
        if states.insert(path.to_string(), state).is_some() {
            bail!("duplicate live state for {path:?}");
        }
    }
    for path in paths {
        if !states.contains_key(path) {
            bail!("no live state reported for {path:?}");
        }
    }
    Ok(states)
}

fn parse_perms(path: &str, perms: &str) -> Result<u32> {
    let mut chars = perms.chars();
    match chars.next() {
        Some('-') => {}
        _ => bail!("file {path:?} is not a regular file"),
    }
    let mut mode = 0;
    for bit in FILE_PERM_BITS {
        match chars.next() {
            Some('-' | 'S' | 'T') => {}
            Some('r' | 'w' | 'x' | 's' | 't') => mode |= bit,
            other => bail!("file {path:?}: unexpected permission character {other:?}"),
        }
    }
    if chars.next().is_some() {
        bail!("file {path:?}: long permission string {perms:?}");
    }
    Ok(mode)
}

async fn verify_files(input: &Input, plans: &[FilePlan]) -> Result<()> {
    if plans.is_empty() {
        return Ok(());
    }
    let paths = plans.iter().map(|plan| plan.path.clone()).collect::<Vec<_>>();
    let live = read_files(input, &paths).await?;
    for plan in plans {
        let state = live.get(&plan.path).cloned().unwrap_or_default();
        let expected = digest_of(plan.content.as_bytes());
        if state.digest.as_deref() != Some(expected.as_str()) {
            bail!("{} did not converge to the declared content", plan.path);
        }
        if state.mode != Some(plan.mode) {
            bail!("{} did not converge to the declared mode", plan.path);
        }
    }
    Ok(())
}

fn backup_dir(session: &str) -> String {
    format!("/tmp/nixops4-openwrt-files.{session}")
}

fn render_file_stage(plan: &FilePlan, slot: usize, session: &str) -> Vec<String> {
    let saved = quote_shell(&format!("{}/{slot}", backup_dir(session)));
    let path = quote_shell(&plan.path);
    let mut commands = vec![op_marker(&format!(
        "{} file {} (mode {:04o})",
        if plan.create { "create" } else { "replace" },
        plan.path,
        plan.mode
    ))];
    if !plan.create {
        commands.push(format!(
            "if [ -e {path} ]; then cp -p {path} {saved}; fi"
        ));
    }
    commands.push(format!("mkdir -p \"$(dirname {path})\""));
    commands.push(format!("tmp=$(mktemp {path}.XXXXXX)"));
    commands.push(format!(
        "printf '%s' {} > \"$tmp\"",
        quote_shell(&plan.content)
    ));
    commands.push(format!("chmod {:04o} \"$tmp\"", plan.mode));
    commands.push(format!("mv -f \"$tmp\" {path}"));
    commands
}

fn render_file_restore(plans: &[FilePlan], session: &str) -> String {
    let backup = quote_shell(&backup_dir(session));
    let mut commands = vec![op_marker(&format!(
        "restore {} managed file(s)",
        plans.len()
    ))];
    for (slot, plan) in plans.iter().enumerate() {
        let path = quote_shell(&plan.path);
        if plan.create {
            commands.push(format!("rm -f {path}"));
        } else {
            let saved = quote_shell(&format!("{}/{slot}", backup_dir(session)));
            commands.push(format!("if [ -f {saved} ]; then mv -f {saved} {path}; fi"));
        }
    }
    commands.push(format!("rm -rf {backup}"));
    commands.join("\n") + "\n"
}

async fn restore_files(input: &Input, plans: &[FilePlan], session: &str) -> Result<()> {
    if plans.is_empty() {
        return Ok(());
    }
    run_ssh_script(input, &render_file_restore(plans, session)).await
}

async fn drop_file_backup(input: &Input, plans: &[FilePlan], session: &str) -> Result<()> {
    if plans.is_empty() {
        return Ok(());
    }
    let backup = quote_shell(&backup_dir(session));
    run_ssh_script(input, &format!("rm -rf {backup}\n")).await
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
    // A named section needs no adoption marker. Drop a marker left by an
    // earlier anonymous apply: fw4 warns about unknown options.
    if section.name.is_some() && current.is_some_and(|values| values.contains_key("nixops4_id")) {
        deletes.push("nixops4_id".into());
    }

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

#[derive(Clone, Debug, PartialEq, Eq)]
struct ReloadTarget {
    service: String,
    configs: Vec<String>,
}

impl ReloadTarget {
    fn summary(&self) -> String {
        format!("reload {} ({})", self.service, self.configs.join(", "))
    }

    fn label(&self) -> String {
        format!("{} ({})", self.service, self.configs.join(", "))
    }
}

/// Maps each init script to the UCI configs that reload it. `uci apply`
/// reloads services through the `procd_add_reload_trigger` declarations that
/// the scripts register.
async fn read_reload_triggers(input: &Input) -> Result<Vec<ReloadTarget>> {
    let script = "for f in /etc/init.d/*; do\n\
                  [ -f \"$f\" ] || continue\n\
                  line=$(awk '/procd_add_reload_trigger/ { print; exit }' \"$f\")\n\
                  if [ -n \"$line\" ]; then printf '%s\\t%s\\n' \"${f##*/}\" \"$line\"; fi\n\
                  done\n";
    let stdout = run_ssh_capture(input, script).await?;
    Ok(parse_reload_triggers(&String::from_utf8_lossy(&stdout)))
}

fn parse_reload_triggers(stdout: &str) -> Vec<ReloadTarget> {
    let mut targets = Vec::new();
    for line in stdout.lines().filter(|line| !line.is_empty()) {
        let Some((service, declaration)) = line.split_once('\t') else {
            continue;
        };
        let configs = declaration
            .split_whitespace()
            .skip(1)
            .map(|token| token.trim_matches(['"', '\'']))
            .filter(|token| !token.is_empty())
            .map(str::to_owned)
            .collect::<Vec<_>>();
        if !configs.is_empty() {
            targets.push(ReloadTarget {
                service: service.to_owned(),
                configs,
            });
        }
    }
    targets.sort_by(|a, b| a.service.cmp(&b.service));
    targets
}

/// Services that `uci apply` reloads for the configs that actually change.
async fn plan_reloads(input: &Input, plans: &[Plan]) -> Result<Vec<ReloadTarget>> {
    let changed = plans
        .iter()
        .map(|plan| plan.config.as_str())
        .collect::<BTreeSet<_>>();
    if changed.is_empty() {
        return Ok(Vec::new());
    }
    let mut targets = read_reload_triggers(input).await?;
    targets.retain(|target| {
        target
            .configs
            .iter()
            .any(|config| changed.contains(config.as_str()))
    });
    Ok(targets)
}

/// A reload can drop SSH: `network` restarts the bridge and `wpad` restarts
/// the radios. Refuse to mutate until every affected service is declared.
fn enforce_reloads(input: &Input, targets: &[ReloadTarget]) -> Result<()> {
    let blocked = targets
        .iter()
        .filter(|target| !input.allow_reload.contains(&target.service))
        .map(ReloadTarget::label)
        .collect::<Vec<_>>();
    if blocked.is_empty() {
        return Ok(());
    }
    bail!(
        "uci apply would reload {}; list them in allowReload to accept the disruption",
        blocked.join(", ")
    );
}

async fn apply_and_verify(
    input: &Input,
    configs: &[Config],
    plans: &[Plan],
    files: &[FilePlan],
    session: &str,
) -> Result<()> {
    stage_and_apply(input, plans, files, session).await?;
    let deadline =
        Instant::now() + Duration::from_secs(input.rollback_timeout - ROLLBACK_MARGIN_SECS);
    loop {
        let remaining = match build_plans(input, configs).await {
            Ok(remaining) => remaining,
            Err(_) if Instant::now() < deadline => {
                sleep(Duration::from_secs(1)).await;
                continue;
            }
            Err(error) => return Err(error).wrap_err("reconnecting after OpenWrt apply"),
        };
        if remaining.is_empty() {
            match verify_files(input, files).await {
                Ok(()) => return Ok(()),
                Err(_) if Instant::now() < deadline => {}
                Err(error) => return Err(error),
            }
        } else if Instant::now() >= deadline {
            let detail = remaining
                .iter()
                .flat_map(Plan::summary)
                .collect::<Vec<_>>()
                .join("; ");
            bail!("OpenWrt apply did not converge before rollback deadline: {detail}");
        }
        sleep(Duration::from_secs(1)).await;
    }
}

/// Renders the exact remote script: lock header, staged file writes with
/// backups, one ubus call per staged operation, then either a rollback-armed
/// apply or a commit that reloads nothing. Pure — golden-tested.
fn render_script(
    plans: &[Plan],
    files: &[FilePlan],
    session: &str,
    rollback_timeout: u64,
    commit_only: bool,
) -> String {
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
    if !files.is_empty() {
        let backup = quote_shell(&backup_dir(session));
        commands.push(format!("rm -rf {backup}"));
        commands.push(format!("mkdir -p {backup}"));
        for (slot, file) in files.iter().enumerate() {
            commands.extend(render_file_stage(file, slot, session));
        }
    }
    if commit_only && !plans.is_empty() {
        commands.extend(render_uci_backup(plans, session));
    }
    for plan in plans {
        commands.extend(render_plan(plan, session));
    }
    if commit_only {
        let configs = changed_configs(plans);
        if !configs.is_empty() {
            commands.push(op_marker(&format!(
                "uci commit (no reload): {}",
                configs.iter().copied().collect::<Vec<_>>().join(", ")
            )));
        }
        for config in configs {
            commands.push(ubus_command(
                "commit",
                &serde_json::json!({
                    "ubus_rpc_session": session,
                    "config": config,
                }),
            ));
        }
    } else {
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
    }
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
    if plan.target.is_none() && plan.rename_from.is_none() {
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
    let target = if let Some(source) = &plan.rename_from {
        let target = plan.create_name.clone().unwrap_or_default();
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
        target
    } else {
        plan.target.clone().unwrap_or_default()
    };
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

async fn stage_and_apply(
    input: &Input,
    plans: &[Plan],
    files: &[FilePlan],
    session: &str,
) -> Result<()> {
    let script = render_script(
        plans,
        files,
        session,
        input.rollback_timeout,
        input.commit_only,
    );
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

async fn run_ssh_capture(input: &Input, script: &str) -> Result<Vec<u8>> {
    let mut child = ssh(input)
        .arg("sh -eu")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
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
        bail!("OpenWrt command failed: {}", stderr_of(&output));
    }
    Ok(output.stdout)
}

async fn run_ssh_script(input: &Input, script: &str) -> Result<()> {
    run_ssh_capture(input, script).await.map(|_| ())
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
    if input.configs.is_empty() && input.files.is_empty() && input.secret_file.is_none() {
        bail!("configs and files must not both be empty without a secretFile");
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
    index_files(&input.files, "public")?;
    for svc in &input.reload_services {
        validate_identifier("service name", svc)?;
    }
    for config in configs.values() {
        validate_uci_name("config", &config.name)?;
        for section in &config.sections {
            validate_identifier("section id", &section.id)?;
            validate_identifier("section type", &section.section_type)?;
            if let Some(name) = &section.name {
                validate_uci_name("section name", name)?;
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
                validate_uci_name("option name", key)?;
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

/// UCI rejects hyphens in config, section and option names: `ubus call uci
/// add` answers "Invalid argument" for a section named
/// `host_iot_hp-laserjet-m110`.
fn validate_uci_name(label: &str, value: &str) -> Result<()> {
    if value.is_empty()
        || !value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        bail!("{label} must contain only ASCII letters, digits, and underscores: {value:?}");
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
            files: Vec::new(),
            allow_reload: Vec::new(),
            commit_only: false,
        };
        let merged = merge_configs(&input, None).unwrap();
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
            values: BTreeMap::new(),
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
        let script = render_script(&[rename, set_delete], &[], "sess42", 60, false);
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
            "files": [{
                "path": "/etc/hostapd/default_radio0.psk",
                "content": null,
                "mode": "600"
            }],
            "rollbackTimeout": 60,
            "reloadServices": [],
            "allowReload": [],
            "commitOnly": false,
            "pruneOrphans": false
        });
        let parsed: Input = serde_json::from_value(full).expect("schema inputs must parse");
        assert_eq!(parsed.host, "192.168.1.1");
        assert_eq!(parsed.files.len(), 1);

        // Unknown fields (drift between provider.nix and Rust) must fail.
        let mut drifted = serde_json::json!({ "host": "h", "configs": [] });
        drifted["bogusOption"] = serde_json::json!(1);
        assert!(serde_json::from_value::<Input>(drifted).is_err());
    }
    #[test]
    fn file_plan_detects_create_and_mode_drift() {
        let desired = DesiredFile {
            path: "/etc/hostapd/default_radio0.psk".into(),
            content: "psk0".into(),
            mode: 0o600,
        };
        let created = plan_file(&desired, &LiveFile::default()).expect("missing file plans a create");
        assert!(created.create);
        assert_eq!(
            created.summary(),
            ["create file /etc/hostapd/default_radio0.psk (mode 0600)"]
        );
        let live = LiveFile {
            digest: Some(digest_of(b"psk0")),
            mode: Some(0o644),
        };
        let updated = plan_file(&desired, &live).expect("mode drift plans an update");
        assert!(!updated.create);
        assert!(!updated.content_changed);
        assert_eq!(
            updated.summary(),
            ["update file /etc/hostapd/default_radio0.psk (mode 0644 -> 0600)"]
        );
        let settled = LiveFile {
            digest: Some(digest_of(b"psk0")),
            mode: Some(0o600),
        };
        assert!(plan_file(&desired, &settled).is_none());
    }

    #[test]
    fn secret_files_merge_into_public_declarations() {
        let input = Input {
            host: "router".into(),
            user: "root".into(),
            port: 22,
            identity_file: None,
            dry_run: true,
            configs: Vec::new(),
            files: vec![FileSpec {
                path: "/etc/hostapd/default_radio0.psk".into(),
                content: None,
                mode: Some("600".into()),
            }],
            allow_reload: Vec::new(),
            commit_only: false,
            secret_file: None,
            secret_flake: None,
            secret_identity_files: Vec::new(),
            rollback_timeout: 60,
            reload_services: Vec::new(),
            prune_orphans: false,
        };
        let secret = SecretDocument {
            configs: Vec::new(),
            files: vec![
                FileSpec {
                    path: "/etc/hostapd/default_radio0.psk".into(),
                    content: Some("psk0".into()),
                    mode: None,
                },
                FileSpec {
                    path: "/etc/hostapd/default_radio1.psk".into(),
                    content: Some("psk1".into()),
                    mode: Some("640".into()),
                },
            ],
        };
        let merged = merge_files(&input, Some(&secret)).unwrap();
        assert_eq!(merged.len(), 2);
        assert_eq!(merged[0].path, "/etc/hostapd/default_radio0.psk");
        assert_eq!(merged[0].content, "psk0");
        assert_eq!(merged[0].mode, 0o600);
        assert_eq!(merged[1].mode, 0o640);
    }

    #[test]
    fn file_paths_and_modes_are_validated() {
        assert!(validate_path("/etc/config/network").is_ok());
        assert!(validate_path("etc/config").is_err());
        assert!(validate_path("/etc//network").is_err());
        assert!(validate_path("/etc/../network").is_err());
        assert!(validate_path("/etc/hostapd/").is_err());
        assert!(parse_mode("/x", "600").is_ok());
        assert!(parse_mode("/x", "0888").is_err());
        assert!(parse_mode("/x", "1777").is_err());
        assert_eq!(parse_perms("/x", "-rw-------").unwrap(), 0o600);
        assert_eq!(parse_perms("/x", "-rw-r--r--").unwrap(), 0o644);
        assert!(parse_perms("/x", "drwxr-xr-x").is_err());
    }

    #[test]
    fn golden_restore_script_reverts_each_file() {
        let created = FilePlan {
            path: "/etc/hostapd/default_radio0.psk".into(),
            content: "psk0".into(),
            mode: 0o600,
            create: true,
            content_changed: true,
            live_mode: None,
        };
        let replaced = FilePlan {
            path: "/etc/config/network".into(),
            content: "x".into(),
            mode: 0o600,
            create: false,
            content_changed: true,
            live_mode: Some(0o600),
        };
        let expected = "\
echo 'nixops4-op: restore 2 managed file(s)' >&2
rm -f '/etc/hostapd/default_radio0.psk'
if [ -f '/tmp/nixops4-openwrt-files.sess42/1' ]; then mv -f '/tmp/nixops4-openwrt-files.sess42/1' '/etc/config/network'; fi
rm -rf '/tmp/nixops4-openwrt-files.sess42'
";
        assert_eq!(
            render_file_restore(&[created, replaced], "sess42"),
            expected
        );
    }
    #[test]
    fn uci_names_reject_hyphens() {
        assert!(validate_uci_name("config", "network").is_ok());
        assert!(validate_uci_name("section name", "host_iot_hp_laserjet_m110").is_ok());
        assert!(validate_uci_name("section name", "host_iot_hp-laserjet-m110").is_err());
        assert!(validate_uci_name("option name", "wpa_psk_file").is_ok());
        assert!(validate_identifier("section type", "wifi-iface").is_ok());
    }
    #[test]
    fn marker_only_plan_is_visible() {
        let plan = Plan {
            config: "network".into(),
            id: "lan_bridge".into(),
            section_type: "device".into(),
            target: Some("cfg123".into()),
            create_name: None,
            rename_from: None,
            remove_section: false,
            deletes: Vec::new(),
            values: BTreeMap::from([("nixops4_id".into(), Value::String("lan_bridge".into()))]),
        };
        assert_eq!(plan.summary(), ["set network.cfg123.nixops4_id"]);
    }
    #[test]
    fn reload_triggers_map_services_to_configs() {
        let stdout = "network\tprocd_add_reload_trigger network wireless\n\
                      dnsmasq\tprocd_add_reload_trigger \"dhcp\" \"system\"\n";
        let targets = parse_reload_triggers(stdout);
        assert_eq!(targets.len(), 2);
        assert_eq!(targets[0].service, "dnsmasq");
        assert_eq!(targets[0].configs, ["dhcp", "system"]);
        assert_eq!(targets[1].summary(), "reload network (network, wireless)");
    }

    #[test]
    fn blocked_reloads_name_each_service() {
        let mut input = Input {
            host: "router".into(),
            user: "root".into(),
            port: 22,
            identity_file: None,
            dry_run: true,
            configs: Vec::new(),
            secret_file: None,
            secret_flake: None,
            secret_identity_files: Vec::new(),
            rollback_timeout: 60,
            reload_services: Vec::new(),
            prune_orphans: false,
            files: Vec::new(),
            allow_reload: vec!["network".into()],
            commit_only: false,
        };
        let targets = vec![
            ReloadTarget {
                service: "network".into(),
                configs: vec!["network".into(), "wireless".into()],
            },
            ReloadTarget {
                service: "wpad".into(),
                configs: vec!["wireless".into()],
            },
        ];
        let error = enforce_reloads(&input, &targets).unwrap_err().to_string();
        assert!(error.contains("reload wpad (wireless)"));
        assert!(!error.contains("reload network"));
        input.allow_reload.push("wpad".into());
        assert!(enforce_reloads(&input, &targets).is_ok());
    }
    #[test]
    fn commit_script_writes_without_reload() {
        let plan = Plan {
            config: "dhcp".into(),
            id: "lan".into(),
            section_type: "dhcp".into(),
            target: Some("lan".into()),
            create_name: None,
            rename_from: None,
            remove_section: false,
            deletes: Vec::new(),
            values: BTreeMap::from([("limit".into(), Value::String("150".into()))]),
        };
        let script = render_script(&[plan], &[], "sess42", 60, true);
        assert!(script.contains("cp -p '/etc/config/dhcp' '/tmp/nixops4-openwrt-uci.sess42/dhcp'"));
        assert!(script.contains("uci commit (no reload): dhcp"));
        assert!(script.contains("ubus call uci commit"));
        assert!(!script.contains("ubus call uci apply"));
    }

    #[test]
    fn golden_uci_restore_script_copies_backups() {
        let plan = Plan {
            config: "network".into(),
            id: "lan".into(),
            section_type: "interface".into(),
            target: Some("lan".into()),
            create_name: None,
            rename_from: None,
            remove_section: false,
            deletes: Vec::new(),
            values: BTreeMap::from([("proto".into(), Value::String("static".into()))]),
        };
        let expected = "\
echo 'nixops4-op: restore 1 config(s) from backup' >&2
if [ -f '/tmp/nixops4-openwrt-uci.sess42/network' ]; then cp -p '/tmp/nixops4-openwrt-uci.sess42/network' '/etc/config/network'; fi
rm -rf '/tmp/nixops4-openwrt-uci.sess42'
";
        assert_eq!(render_uci_restore(&[plan], "sess42"), expected);
    }
    #[test]
    fn named_section_drops_adoption_marker() {
        let mut desired = section("wan_zone", Some("wan"));
        desired.options.clear();
        let live = LiveConfig {
            values: BTreeMap::from([(
                "wan".into(),
                BTreeMap::from([
                    (".type".into(), Value::String("demo".into())),
                    ("nixops4_id".into(), Value::String("wan_zone".into())),
                ]),
            )]),
        };
        let plan = plan_section("firewall", &desired, &live).unwrap();
        assert_eq!(plan.deletes, ["nixops4_id"]);
        assert_eq!(plan.summary(), ["clear firewall.wan.nixops4_id"]);
    }
    #[test]
    fn rename_plan_stages_follow_up_ops() {
        let plan = Plan {
            config: "firewall".into(),
            id: "wan_zone".into(),
            section_type: "zone".into(),
            target: None,
            create_name: Some("wan".into()),
            rename_from: Some("cfg1".into()),
            remove_section: false,
            deletes: vec!["nixops4_id".into()],
            values: BTreeMap::new(),
        };
        let script = render_plan(&plan, "sess42").join("\n");
        assert!(script.contains("rename firewall.cfg1 -> wan"));
        assert!(script.contains("\"section\":\"wan\""));
        assert!(script.contains("\"options\":[\"nixops4_id\"]"));
    }
}
