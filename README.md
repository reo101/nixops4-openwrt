# nixops4-openwrt

A NixOps4 resource provider for declaratively managing OpenWrt over SSH.

The preferred `uci_config` resource manages multiple **named** sections in one
UCI config with one remote read and one commit. `uci_section` remains available
for compatibility. Both compare scalar options and lists semantically through
`ubus`; file formatting and option order do not matter.

## Status

- `dryRun` defaults to `true`: `nixops4 apply` reads the live router and reports
  semantic changes without writing them.
- `dryRun = false` applies the same plan, commits the UCI config, then reads it
  back and verifies convergence.
- The resource is stateless so every apply checks live state. NixOps4's own
  general drift detection is not implemented yet.
- Declared options/lists are authoritative. Undeclared non-metadata options are
  deleted.
- `uci_config` leaves undeclared sections untouched, including anonymous
  sections, while reconciling all declared named sections in one transaction.
- Anonymous UCI sections are intentionally unsupported for now; they need a
  persistent resource-to-UCI identity instead of fragile `@type[index]`
  addressing.
- Committing UCI does not reload services. Reload orchestration belongs in a
  separate resource once section management is stable.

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

See [`example/deployment.nix`](example/deployment.nix) for a named section with
scalar and list options.
