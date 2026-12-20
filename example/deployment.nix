# Example `uci_router` deployment. Sketch — the marked parts reference files
# and bindings that only exist in a real repository, so this file does not
# evaluate on its own.
#
# Wire it into a flake-parts module:
#   nixops4 = { providers, ... }: {
#     providers.openwrt = inputs.nixops4-openwrt.modules.nixops4Provider.openwrt;
#     imports = [ ./deployment.nix ];
#   };
{ providers, ... }:
{
  members.router = {
    type = providers.openwrt.uci_router;
    inputs = {
      host = "192.168.1.1";
      dryRun = true;
      rollbackTimeout = 60;
      reloadServices = [ "dnsmasq" ];

      # FIXME: pseudocode — point at your actual age-encrypted secret document
      # (a `{ lib, ... }:` or JSON attrset of `configs`, never committed in
      # plaintext). The provider decrypts it at apply time.
      secretFile = ./router-config.nix.age;
      # FIXME: pseudocode — `inputs` is not in scope here; pass the flake
      # itself from the enclosing module (e.g. via module args) so the
      # decrypted document can be called with full flake outputs.
      secretFlake = toString inputs.self.outPath;
      # TODO: replace with your real age identity files (e.g. from
      # agenix-rekey's `masterIdentities`).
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
              lists.ports = [
                "lan1"
                "lan2"
                "lan3"
                "lan4"
              ];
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

      # FIXME: pseudocode — public half of a managed plain file. The secret
      # document supplies `content` for the same path.
      files = [
        {
          path = "/etc/hostapd/default_radio0.psk";
          mode = "600";
        }
      ];
    };
  };
}
