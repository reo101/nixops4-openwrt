thisFlake@{ withSystem }:
{
  lib,
  resourceProviderSystem,
  ...
}:
let
  inherit (lib) mkOption types;
in
{
  name = "OpenWrt Provider";
  description = "Manages OpenWrt UCI resources over SSH.";
  sourceBaseUrl = "https://github.com/reo101/nixops4-openwrt";
  sourceName = "nixops4-openwrt";
  executable = thisFlake.withSystem resourceProviderSystem (
    { config, ... }: "${config.packages.nixops4-openwrt}/bin/nixops4-openwrt"
  );

  resourceTypes = {
    uci_router = {
      description = "Safely reconciles a whole OpenWrt router, with runtime-encrypted secrets and rollback.";
      requireState = false;
      inputs.options = {
        host = mkOption { type = types.str; };
        user = mkOption { type = types.str; default = "root"; };
        port = mkOption { type = types.port; default = 22; };
        identityFile = mkOption { type = types.nullOr types.str; default = null; };
        dryRun = mkOption {
          type = types.bool;
          default = true;
          description = ''
            Report semantic changes without writing them. NixOps4 has no plan
            phase (providers are only asked to mutate), so this input IS the
            plan: it decrypts secrets, reads live state, and returns `changes`.
            Set to false to opt in to mutation.
          '';
        };
        secretFile = mkOption { type = types.nullOr types.str; default = null; };
        secretFlake = mkOption {
          type = types.nullOr types.str;
          default = null;
          description = "Flake path — when set, the decrypted document is called with the full flake outputs.";
        };
        secretIdentityFiles = mkOption { type = types.listOf types.str; default = [ ]; };
        rollbackTimeout = mkOption { type = types.ints.positive; default = 60; };
        reloadServices = mkOption {
          type = types.listOf types.str;
          default = [ ];
          description = "Services restarted after a confirmed apply (e.g. dnsmasq).";
        };
        pruneOrphans = mkOption {
          type = types.bool;
          default = false;
          description = ''
            Delete sections previously stamped with our nixops4_id marker whose
            id is no longer declared. Stock/unmarked sections are never touched.
          '';
        };
        configs = mkOption {
          type = types.listOf (types.submodule {
            options = {
              name = mkOption { type = types.str; };
              sections = mkOption {
                type = types.listOf (types.submodule {
                  options = {
                    id = mkOption { type = types.str; };
                    sectionType = mkOption { type = types.str; };
                    name = mkOption { type = types.nullOr types.str; default = null; };
                    match = mkOption { type = types.attrsOf types.str; default = { }; };
                    authoritative = mkOption { type = types.bool; default = true; };
                    weight = mkOption {
                      type = types.int;
                      default = 0;
                      description = "Position for anonymous sections whose on-router order matters; equal weights keep declaration order.";
                    };
                    options = mkOption { type = types.attrsOf types.str; default = { }; };
                    lists = mkOption { type = types.attrsOf (types.listOf types.str); default = { }; };
                  };
                });
              };
            };
          });
          default = [ ];
        };
      };
      outputs.options = {
        changed = mkOption { type = types.bool; };
        applied = mkOption { type = types.bool; };
        changes = mkOption { type = types.listOf types.str; };
      };
    };
  };
}
