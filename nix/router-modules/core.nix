{ lib, config, ... }:
let
  inherit (lib) mkOption types;

  uciScalar = types.coercedTo (types.either types.int types.port) builtins.toString types.str;

  sectionOptions =
    {
      defaultId ? null,
      allowNullConfig ? false,
    }:
    {
      id = mkOption {
        type = types.str;
        ${if defaultId != null then "default" else null} = defaultId;
        description = "Stable section identifier (also used as nixops4_id for anonymous sections).";
      };
      config = mkOption {
        type = if allowNullConfig then types.nullOr types.str else types.str;
        ${if allowNullConfig then "default" else null} = null;
        description = "UCI config file name (e.g. \"network\", \"wireless\", \"dhcp\", \"firewall\").";
      };
      sectionType = mkOption {
        type = types.str;
        description = "UCI section type (e.g. \"interface\", \"device\", \"wifi-iface\", \"zone\").";
      };
      name = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "Explicit UCI section name. Null for anonymous sections.";
      };
      match = mkOption {
        type = types.attrsOf uciScalar;
        default = { };
        description = "Option key/value pairs used to adopt an existing anonymous section.";
      };
      authoritative = mkOption {
        type = types.bool;
        default = true;
        description = "Delete undeclared options on this section when true.";
      };
      weight = mkOption {
        type = types.int;
        default = 0;
        description = "Position for anonymous sections whose on-router order matters; equal weights keep declaration order.";
      };
      options = mkOption {
        type = types.attrsOf uciScalar;
        default = { };
        description = "UCI scalar options.";
      };
      lists = mkOption {
        type = types.attrsOf (types.listOf uciScalar);
        default = { };
        description = "UCI list options.";
      };
    };

  listSectionType = types.submodule {
    options = sectionOptions { };
  };

  configSectionType = types.submodule (
    { name, ... }:
    {
      options = sectionOptions {
        defaultId = name;
        allowNullConfig = true;
      };
    }
  );

  fileSubmodule = types.submodule (
    { name, ... }:
    {
      options = {
        path = mkOption {
          type = types.strMatching "/[^[:space:]]+";
          default = name;
          description = "Absolute path on the router.";
        };
        content = mkOption {
          type = types.nullOr types.str;
          default = null;
          description = "Full file content. Leave null when supplied by the secret document.";
        };
        mode = mkOption {
          type = types.nullOr (types.strMatching "[0-7]{3}");
          default = null;
          description = "Octal permission bits, for example \"600\". Defaults to 644.";
        };
      };
    }
  );

  allSections =
    config.uci.sections
    ++ lib.concatLists (
      lib.mapAttrsToList (
        configName: sectionsById:
        map (
          section:
          section
          // {
            config = if section.config != null then section.config else configName;
          }
        ) (lib.attrValues sectionsById)
      ) config.uci.configs
    );

  renderSection = section: {
    inherit (section)
      id
      sectionType
      name
      match
      authoritative
      weight
      options
      lists
      ;
  };

  groupedConfigs = lib.mapAttrsToList (configName: secs: {
    name = configName;
    sections = map renderSection secs;
  }) (lib.groupBy (s: s.config) allSections);

  renderedFiles = map (file: {
    inherit (file) path content mode;
  }) (lib.attrValues config.files);
in
{
  options = {
    connection = {
      host = mkOption {
        type = types.str;
        description = "SSH hostname or address for the OpenWrt router.";
      };
      user = mkOption {
        type = types.str;
        default = "root";
        description = "SSH user.";
      };
      port = mkOption {
        type = types.port;
        default = 22;
        description = "SSH port.";
      };
      identityFile = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "Optional SSH private key path.";
      };
    };

    apply = {
      dryRun = mkOption {
        type = types.bool;
        default = true;
        description = "Report semantic changes without writing them.";
      };
      rollbackTimeout = mkOption {
        type = types.ints.positive;
        default = 60;
        description = "Rollback window in seconds for uci apply.";
      };
      reloadServices = mkOption {
        type = types.listOf types.str;
        default = [ ];
        description = "Services restarted after a confirmed apply.";
      };
      allowReload = mkOption {
        type = types.listOf types.str;
        default = [ ];
        description = "Services that uci apply may reload implicitly.";
      };
      commitOnly = mkOption {
        type = types.bool;
        default = false;
        description = "Write UCI config with uci commit instead of uci apply.";
      };
      pruneOrphans = mkOption {
        type = types.bool;
        default = false;
        description = "Delete sections stamped with nixops4_id whose id is no longer declared.";
      };
    };

    secrets = {
      file = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "Path to the age-encrypted secret document.";
      };
      flake = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "Flake path passed when evaluating a Nix secret document.";
      };
      identityFiles = mkOption {
        type = types.listOf types.str;
        default = [ ];
        description = "Age identity files used to decrypt secrets.file.";
      };
    };

    uci = {
      sections = mkOption {
        type = types.listOf listSectionType;
        default = [ ];
        description = "Flat list of UCI sections across configs.";
      };
      configs = mkOption {
        type = types.attrsOf (types.attrsOf configSectionType);
        default = { };
        description = "UCI sections grouped by config name and section id.";
      };
      bootstrapLines = mkOption {
        type = types.listOf types.str;
        default = [ ];
        description = "UCI batch lines for first-boot imagebuilder defaults.";
      };
    };

    files = mkOption {
      type = types.attrsOf fileSubmodule;
      default = { };
      description = "Plain files outside UCI, keyed by router path.";
    };

    nixops4Inputs = mkOption {
      type = types.attrsOf types.unspecified;
      readOnly = true;
      description = "Rendered input attrset for providers.openwrt.uci_router.";
    };
  };

  config = {
    uci.configs = lib.mkOptionDefault { };

    nixops4Inputs = {
      inherit (config.connection)
        host
        user
        port
        identityFile
        ;
      inherit (config.apply)
        dryRun
        rollbackTimeout
        reloadServices
        allowReload
        commitOnly
        pruneOrphans
        ;
      secretFile = config.secrets.file;
      secretFlake = config.secrets.flake;
      secretIdentityFiles = config.secrets.identityFiles;
      configs = groupedConfigs;
      files = renderedFiles;
    };
  };
}
