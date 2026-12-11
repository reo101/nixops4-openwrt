# nixops4-openwrt

A NixOps4 resource provider for declaratively managing whole OpenWrt routers
over SSH.

The `uci_router` resource reconciles an entire router in one transaction:
public configuration from Nix merges with a runtime-decrypted secret document,
anonymous sections are adopted via stable identity markers, and every apply is
rollback-armed — the change is only confirmed after re-reading converged live
state.

## Status

- `dryRun` defaults to `true`: `nixops4 apply` decrypts secrets, reads the live
  router, and reports semantic changes without writing them.
- Why a provider-level flag at all: NixOps4's wire protocol (v0) has no plan
  or read operation — providers are only ever asked to create or update, and
  its preview phase evaluates Nix without contacting providers. A terraform-
  style `plan` therefore cannot exist yet; see
  [nixops4#161](https://github.com/nixops4/nixops4/issues/161) for the planned
  `check` command. Until then, `dryRun = false` is the explicit opt-in to
  mutation, and this input is the plan.
- `dryRun = false` stages all operations into one rpcd session, arms a
  rollback window (`rollbackTimeout`, default 60s), then confirms only after
  the re-read plan converges to empty.
- The resource is stateless so every apply checks live state. NixOps4's own
  general drift detection is not implemented yet (upstream issue #161); this
  provider re-reads and re-plans on every run by design.
- Sections with `authoritative = true` delete undeclared options; sections with
  `authoritative = false` (inherited base sections like `dnsmasq`) keep them.
- Anonymous sections are adopted via a `nixops4_id` UCI marker option or a
  unique type/`match`; ambiguous matches are hard errors. Named adoption of
  stock anonymous sections happens via `uci rename`.
- Secrets never enter Nix evaluation: `secretFile` is age-encrypted, decrypted
  by the provider at apply time (YubiKey-friendly), and optionally evaluated as
  a Nix function receiving the full flake (`secretFlake`).
- `files` manages plain files outside UCI (for example hostapd
  `wpa_psk_file` targets): atomic write as root:root, declared mode,
  digest re-read verification, and restore from a pre-apply backup when a
  later step fails. Public entries carry `path` and `mode`; the secret
  document supplies `content`.
- `reloadServices` restarts services (e.g. `dnsmasq`) after a confirmed apply;
  restart failures surface but never undo committed config.

## Use

Add the flake and provider module, then declare resources:

```nix
{
  inputs.nixops4.url = "github:nixops4/nixops4";
  inputs.nixops4-openwrt.url = "github:reo101/nixops4-openwrt";

  outputs = inputs@{ flake-parts, ... }:
    flake-parts.lib.mkFlake { inherit inputs; } {
      imports = [ inputs.nixops4.modules.flake.default ];

      nixops4 = { providers, ... }: {
        providers.openwrt = inputs.nixops4-openwrt.modules.nixops4Provider.openwrt;
        imports = [ ./deployment.nix ];
      };
    };
}
```

See [`example/deployment.nix`](example/deployment.nix) for a whole-router
resource with public sections and runtime secrets.

## Managed files

`files` entries merge by path between the public input and the decrypted
secret document, so permissions stay reviewable in Nix while the content
stays encrypted:

```nix
{
  inputs.files = [
    { path = "/etc/hostapd/default_radio0.psk"; mode = "600"; }
    { path = "/etc/hostapd/default_radio1.psk"; mode = "600"; }
  ];
}
```

The matching secret document supplies the content:

```nix
{ lib, ... }: {
  files = [
    { path = "/etc/hostapd/default_radio0.psk"; content = "guest-psk-0\n"; }
    { path = "/etc/hostapd/default_radio1.psk"; content = "guest-psk-1\n"; }
  ];
}
```

Writes go through `mktemp` in the target directory, then `chmod` and
`mv -f`, so a reader never sees a partial file. Every managed file is
re-read and compared by SHA-256 and mode after apply; a mismatch restores
the previous file (or removes a created one) and rolls the UCI session
back.
