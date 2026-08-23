inputs:
inputs.flake-parts.lib.mkFlake { inherit inputs; } (
  {
    withSystem,
    flake-parts-lib,
    lib,
    config,
    ...
  }:
  {
    systems = import inputs.systems.outPath;

    imports = [
      inputs.flake-file.flakeModules.default
      inputs.nixops4.modules.flake.default
    ];

    flake-file = {
      nixConfig = {
        commit-lockfile-summary = "chore(flake): update `flake.lock`";
        extra-experimental-features = [
          "pipe-operators"
        ];
      };

      inputs = {
        systems = {
          url = "github:nix-systems/default-linux";
        };

        nixpkgs = {
          url = "github:nixos/nixpkgs/nixos-unstable";
        };

        flake-file = {
          url = "github:vic/flake-file";
        };

        flake-parts = {
          url = "github:hercules-ci/flake-parts";
          inputs.nixpkgs-lib.follows = "nixpkgs";
        };

        nixops4 = {
          url = "github:nixops4/nixops4";
          inputs.flake-parts.follows = "flake-parts";
          inputs.nixpkgs.follows = "nixpkgs";
        };
      };
    };

    debug = true;

    perSystem =
      {
        pkgs,
        system,
        inputs',
        self',
        ...
      }:
      {
        packages.default = self'.packages.nixops4-openwrt;
        packages.nixops4-openwrt = pkgs.rustPlatform.buildRustPackage {
          pname = "nixops4-openwrt";
          version = "0.1.0";
          src = lib.fileset.toSource {
            root = ./.;
            fileset = lib.fileset.unions [
              ./Cargo.lock
              ./Cargo.toml
              ./src
            ];
          };
          cargoLock = {
            lockFile = ./Cargo.lock;
            outputHashes."nixops4-resource-0.1.0" = "sha256-EcKzUUAgB9C7IVLbLVOp1ADDx4m/ivUdB3D6S4Hvt3g=";
          };
          nativeBuildInputs = [
            pkgs.makeWrapper
            pkgs.pinentry-curses
            pkgs.pinentry-qt
          ];
          postInstall = ''
            # age-plugin-yubikey spawns `pinentry` from PATH. Choose the
            # backend by what the caller's environment can actually display:
            # Qt when a graphical session is reachable, curses otherwise.
            # This keeps prompts working whether the provider is launched
            # from a terminal, a TUI, or a scrubbed spawn environment.
            mkdir -p $out/bin
            cat > $out/bin/pinentry <<'CHOOSER'
            #!/bin/sh
            if [ -n "$WAYLAND_DISPLAY" ] || [ -n "$DISPLAY" ]; then
              exec @qt@/bin/pinentry-qt "$@"
            else
              exec @curses@/bin/pinentry-curses "$@"
            fi
            CHOOSER
            substituteInPlace $out/bin/pinentry \
              --replace @qt@ ${pkgs.pinentry-qt} \
              --replace @curses@ ${pkgs.pinentry-curses}
            chmod +x $out/bin/pinentry
            wrapProgram $out/bin/nixops4-openwrt \
              --prefix PATH : "$out/bin:${lib.makeBinPath [
                pkgs.age-plugin-yubikey
                pkgs.openssh
                pkgs.rage
              ]}" \
              --set NIXOPS4_NIX_BIN ${pkgs.nix}/bin/nix
          '';
        };

        devShells.default = pkgs.mkShell {
          packages = [
            pkgs.cargo
            pkgs.clippy
            pkgs.rustc
            pkgs.rustfmt
            self'.packages.nixops4-openwrt
            inputs'.nixops4.packages.default
          ];
        };
      };

    flake.modules.nixops4Provider.openwrt = flake-parts-lib.importApply ./nix/provider.nix {
      inherit withSystem;
    };
  }
)
