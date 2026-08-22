{ providers, ... }:
{
  members.router = {
    type = providers.openwrt.uci_router;
    inputs = {
      host = "192.168.1.1";
      dryRun = true;
      rollbackTimeout = 60;
      reloadServices = [ "dnsmasq" ];

      secretFile = ./router-config.nix.age;
      secretFlake = toString inputs.self.outPath;
      secretIdentityFiles = [ /path/to/age-identity ];

      configs = [
        {
          name = "network";
          sections = [
            {
              id = "lan_bridge";
              sectionType = "device";
              match.name = "br-lan";
              authoritative = false;
              lists.ports = [ "lan1" "lan2" "lan3" "lan4" ];
            }
            {
              id = "lan";
              sectionType = "interface";
              name = "lan";
              options.device = "br-lan";
            }
          ];
        }
      ];
    };
  };
}
