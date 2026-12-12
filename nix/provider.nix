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
        user = mkOption {
          type = types.str;
          default = "root";
        };
        port = mkOption {
          type = types.port;
          default = 22;
        };
        identityFile = mkOption {
          type = types.nullOr types.str;
          default = null;
        };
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
        secretFile = mkOption {
          type = types.nullOr types.str;
          default = null;
        };
        secretFlake = mkOption {
          type = types.nullOr types.str;
          default = null;
          description = "Flake path — when set, the decrypted document is called with the full flake outputs.";
        };
        secretIdentityFiles = mkOption {
          type = types.listOf types.str;
          default = [ ];
        };
        rollbackTimeout = mkOption {
          type = types.ints.positive;
          default = 60;
        };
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
        allowReload = mkOption {
          type = types.listOf types.str;
          default = [ ];
          description = ''
            Services that `uci apply` may reload implicitly. A reload can drop
            SSH: `network` restarts the bridge and `wpad` restarts the radios.
            The apply refuses to mutate until every service that would reload
            is listed here.
          '';
        };
        commitOnly = mkOption {
          type = types.bool;
          default = false;
          description = ''
            Write UCI config without reloading services. `uci apply` reloads
            every service that names a changed config in
            `procd_add_reload_trigger`, which restarts the bridge and the
            radios. Commit-only writes the files, keeps services running and
            restores the previous config files if the change fails. Use
            `reloadServices` to restart chosen services after the commit.
          '';
        };
        files = mkOption {
          type = types.listOf (
            types.submodule {
              options = {
                path = mkOption {
                  type = types.strMatching "/[^[:space:]]+";
                  description = "Absolute path on the router.";
                };
                content = mkOption {
                  type = types.nullOr types.str;
                  default = null;
                  description = ''
                    Full file content. Leave null in public configuration and
                    declare the content in the secret document.
                  '';
                };
                mode = mkOption {
                  type = types.nullOr (types.strMatching "[0-7]{3}");
                  default = null;
                  description = "Octal permission bits, for example \"600\". Defaults to 644.";
                };
              };
            }
          );
          default = [ ];
          description = ''
            Plain files outside UCI, written atomically as root:root. Public
            and secret entries merge by path, and secret fields win. Use this
            for hostapd wpa_psk_file targets such as
            /etc/hostapd/default_radio0.psk.
          '';
        };
        configs = mkOption {
          type = types.listOf (
            types.submodule {
              options = {
                name = mkOption { type = types.str; };
                sections = mkOption {
                  type = types.listOf (
                    types.submodule {
                      options = {
                        id = mkOption { type = types.str; };
                        sectionType = mkOption { type = types.str; };
                        name = mkOption {
                          type = types.nullOr types.str;
                          default = null;
                        };
                        match = mkOption {
                          type = types.attrsOf types.str;
                          default = { };
                        };
                        authoritative = mkOption {
                          type = types.bool;
                          default = true;
                        };
                        weight = mkOption {
                          type = types.int;
                          default = 0;
                          description = "Position for anonymous sections whose on-router order matters; equal weights keep declaration order.";
                        };
                        options = mkOption {
                          type = types.attrsOf types.str;
                          default = { };
                        };
                        lists = mkOption {
                          type = types.attrsOf (types.listOf types.str);
                          default = { };
                        };
                      };
                    }
                  );
                };
              };
            }
          );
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
