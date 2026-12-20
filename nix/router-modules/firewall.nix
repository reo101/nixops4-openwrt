{ lib, config, ... }:
let
  inherit (lib) mkOption types;

  policyType = types.enum [
    "ACCEPT"
    "REJECT"
    "DROP"
  ];

  uciScalar = types.coercedTo (types.either types.int types.port) builtins.toString types.str;

  zoneSubmodule = types.submodule (
    { name, ... }:
    {
      options = {
        id = mkOption {
          type = types.str;
          default = "${name}_zone";
          description = "Stable section identifier.";
        };
        name = mkOption {
          type = types.str;
          default = name;
          description = "UCI and fw4 zone name.";
        };
        network = mkOption {
          type = types.listOf types.str;
          default = [ ];
          description = "UCI network interfaces belonging to this zone.";
        };
        input = mkOption {
          type = policyType;
          default = "REJECT";
        };
        output = mkOption {
          type = policyType;
          default = "ACCEPT";
        };
        forward = mkOption {
          type = policyType;
          default = "REJECT";
        };
        authoritative = mkOption {
          type = types.bool;
          default = true;
        };
        extraOptions = mkOption {
          type = types.attrsOf uciScalar;
          default = { };
        };
      };
    }
  );

  forwardingSubmodule = types.submodule (
    { name, ... }:
    {
      options = {
        id = mkOption {
          type = types.str;
          default = name;
        };
        name = mkOption {
          type = types.nullOr types.str;
          default = name;
        };
        src = mkOption {
          type = types.str;
        };
        dest = mkOption {
          type = types.str;
        };
        authoritative = mkOption {
          type = types.bool;
          default = true;
        };
      };
    }
  );

  ruleSubmodule = types.submodule (
    { name, ... }:
    {
      options = {
        id = mkOption {
          type = types.str;
          default = name;
        };
        sectionName = mkOption {
          type = types.nullOr types.str;
          default = name;
          description = "Explicit UCI section name. Null for anonymous sections.";
        };
        display = mkOption {
          type = types.str;
          description = "Human-readable firewall rule name (UCI option name).";
        };
        src = mkOption {
          type = types.str;
        };
        dest = mkOption {
          type = types.nullOr types.str;
          default = null;
        };
        proto = mkOption {
          type = types.listOf types.str;
          default = [ ];
        };
        destPort = mkOption {
          type = types.nullOr types.port;
          default = null;
        };
        target = mkOption {
          type = types.str;
          default = "ACCEPT";
        };
        authoritative = mkOption {
          type = types.bool;
          default = true;
        };
        extraOptions = mkOption {
          type = types.attrsOf uciScalar;
          default = { };
        };
      };
    }
  );

  redirectSubmodule = types.submodule (
    { name, ... }:
    {
      options = {
        id = mkOption {
          type = types.str;
          default = name;
        };
        sectionName = mkOption {
          type = types.nullOr types.str;
          default = name;
          description = "Explicit UCI section name. Null for anonymous sections.";
        };
        display = mkOption {
          type = types.str;
          description = "Human-readable redirect name (UCI option name).";
        };
        src = mkOption {
          type = types.str;
          default = "wan";
        };
        dest = mkOption {
          type = types.str;
          default = "lan";
        };
        destIp = mkOption {
          type = types.str;
        };
        srcDport = mkOption {
          type = types.port;
        };
        destPort = mkOption {
          type = types.port;
        };
        proto = mkOption {
          type = types.nullOr types.str;
          default = null;
        };
        family = mkOption {
          type = types.nullOr types.str;
          default = null;
        };
        enabled = mkOption {
          type = types.nullOr uciScalar;
          default = null;
        };
        match = mkOption {
          type = types.bool;
          default = false;
          description = "Include full field set in match to adopt stock anonymous redirects.";
        };
        authoritative = mkOption {
          type = types.bool;
          default = true;
        };
        extraOptions = mkOption {
          type = types.attrsOf uciScalar;
          default = { };
        };
      };
    }
  );

  cfg = config.firewall;

  zoneSections = lib.mapAttrsToList (_k: z: {
    inherit (z) id name authoritative;
    config = "firewall";
    sectionType = "zone";
    match = {
      inherit (z) name;
    };
    options = {
      inherit (z)
        name
        input
        output
        forward
        ;
    }
    // z.extraOptions;
    lists.network = z.network;
  }) cfg.zones;

  forwardingSections = lib.mapAttrsToList (_k: f: {
    inherit (f) id name authoritative;
    config = "firewall";
    sectionType = "forwarding";
    match = {
      inherit (f) src dest;
    };
    options = {
      inherit (f) src dest;
    };
    lists = { };
  }) cfg.forwardings;

  ruleSections = lib.mapAttrsToList (_k: r: {
    inherit (r) id authoritative;
    config = "firewall";
    sectionType = "rule";
    name = r.sectionName;
    match = {
      name = r.display;
      inherit (r) src;
    };
    options = {
      name = r.display;
      inherit (r) src target;
    }
    // lib.optionalAttrs (r.dest != null) { inherit (r) dest; }
    // lib.optionalAttrs (r.destPort != null) { dest_port = builtins.toString r.destPort; }
    // r.extraOptions;
    lists = lib.optionalAttrs (r.proto != [ ]) { inherit (r) proto; };
  }) cfg.rules;

  redirectSections = lib.mapAttrsToList (
    _k: r:
    let
      baseFields = {
        name = r.display;
        inherit (r) src dest;
        dest_ip = r.destIp;
        src_dport = builtins.toString r.srcDport;
        dest_port = builtins.toString r.destPort;
        target = "DNAT";
      };
      extra = lib.optionalAttrs (r.enabled != null) { enabled = builtins.toString r.enabled; };
      optionFields =
        baseFields
        // extra
        // lib.optionalAttrs (r.family != null) { inherit (r) family; }
        // lib.optionalAttrs (r.proto != null) { inherit (r) proto; }
        // r.extraOptions;
    in
    {
      inherit (r) id authoritative;
      config = "firewall";
      sectionType = "redirect";
      name = r.sectionName;
      match = if r.match then baseFields // extra else { };
      options = optionFields;
    }
  ) cfg.redirects;
in
{
  options.firewall = {
    zones = mkOption {
      type = types.attrsOf zoneSubmodule;
      default = { };
      description = "OpenWrt firewall zones.";
    };
    forwardings = mkOption {
      type = types.attrsOf forwardingSubmodule;
      default = { };
      description = "OpenWrt firewall zone forwardings.";
    };
    rules = mkOption {
      type = types.attrsOf ruleSubmodule;
      default = { };
      description = "OpenWrt firewall traffic rules.";
    };
    redirects = mkOption {
      type = types.attrsOf redirectSubmodule;
      default = { };
      description = "OpenWrt firewall port forwards (DNAT redirects).";
    };
  };

  config.uci.sections = zoneSections ++ forwardingSections ++ ruleSections ++ redirectSections;
}
