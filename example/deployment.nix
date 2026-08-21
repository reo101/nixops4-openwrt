{ providers, ... }:
{
  members.dhcpLan = {
    type = providers.openwrt.uci_section;
    inputs = {
      host = "192.168.1.1";
      config = "dhcp";
      sectionType = "dhcp";
      name = "lan";
      options = {
        interface = "lan";
        start = "100";
        limit = "150";
        leasetime = "12h";
        dhcpv4 = "server";
        dhcpv6 = "server";
        ra = "server";
      };
      lists = {
        ra_flags = [
          "managed-config"
          "other-config"
        ];
        dhcp_option = [ "6,192.168.1.1" ];
      };
      dryRun = true;
    };
  };
}
