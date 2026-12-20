{ defaultLib }:
let
  core = ./core.nix;
  firewall = ./firewall.nix;
  default = {
    imports = [
      core
      firewall
    ];
  };
in
{
  inherit core firewall default;

  eval =
    {
      lib ? defaultLib,
      modules ? [ ],
      specialArgs ? { },
    }:
    lib.evalModules {
      specialArgs = {
        inherit lib;
      }
      // specialArgs;
      modules = [ default ] ++ modules;
    };
}
