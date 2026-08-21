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
    uci_section = {
      description = "Declaratively manages one named OpenWrt UCI section.";
      requireState = false;
      inputs.options = {
        host = mkOption { type = types.str; };
        user = mkOption { type = types.str; default = "root"; };
        port = mkOption { type = types.port; default = 22; };
        identityFile = mkOption { type = types.nullOr types.str; default = null; };
        config = mkOption { type = types.str; };
        sectionType = mkOption { type = types.str; };
        name = mkOption { type = types.str; };
        options = mkOption { type = types.attrsOf types.str; default = { }; };
        lists = mkOption { type = types.attrsOf (types.listOf types.str); default = { }; };
        dryRun = mkOption {
          type = types.bool;
          default = true;
          description = "Report semantic changes without writing them to OpenWrt.";
        };
      };
      outputs.options = {
        changed = mkOption { type = types.bool; };
        applied = mkOption { type = types.bool; };
        changes = mkOption { type = types.listOf types.str; };
      };
    };

    uci_router = {
      description = "Safely reconciles a whole OpenWrt router, with runtime-encrypted secrets and rollback.";
      requireState = false;
      inputs.options = {
        host = mkOption { type = types.str; };
        user = mkOption { type = types.str; default = "root"; };
        port = mkOption { type = types.port; default = 22; };
        identityFile = mkOption { type = types.nullOr types.str; default = null; };
        dryRun = mkOption { type = types.bool; default = true; };
        secretFile = mkOption { type = types.nullOr types.str; default = null; };
        secretFlake = mkOption {
          type = types.nullOr types.str;
          default = null;
          description = "Flake path — when set, the decrypted document is called with the full flake outputs.";
        };
        secretIdentityFiles = mkOption { type = types.listOf types.str; default = [ ]; };
        rollbackTimeout = mkOption { type = types.ints.positive; default = 60; };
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

    uci_config = {
      description = "Atomically manages named sections in one OpenWrt UCI config.";
      requireState = false;
      inputs.options = {
        host = mkOption { type = types.str; };
        user = mkOption { type = types.str; default = "root"; };
        port = mkOption { type = types.port; default = 22; };
        identityFile = mkOption { type = types.nullOr types.str; default = null; };
        config = mkOption { type = types.str; };
        sections = mkOption {
          type = types.listOf (types.submodule {
            options = {
              sectionType = mkOption { type = types.str; };
              name = mkOption { type = types.str; };
              options = mkOption { type = types.attrsOf types.str; default = { }; };
              lists = mkOption { type = types.attrsOf (types.listOf types.str); default = { }; };
            };
          });
        };
        dryRun = mkOption {
          type = types.bool;
          default = true;
          description = "Report semantic changes without writing them to OpenWrt.";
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
