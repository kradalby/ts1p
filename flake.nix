{
  description = "ts1p — a setec-wire-compatible secrets server backed by 1Password";

  # Inputs are tack pins (.tack/pins.toml); `tack update` moves them. These
  # placeholders only let a plain flake `follows` them (manic-systems/tack#260).
  inputs = {
    empty = {
      url = "file+https://raw.githubusercontent.com/NixOS/nixpkgs/619c39f6eac5d1ed6b8f073a9414baf7034b2356/nixos/tests/empty-file";
      flake = false;
    };
    nixpkgs.follows = "empty";
    go.follows = "empty";
    flake-utils.follows = "empty";
  };

  outputs =
    { self, ... }@args:
    let
      inputs = (import ./.tack) {
        overrides = args.tackOverrides or { };
        flakeInputs = args;
      };
      inherit (inputs) nixpkgs flake-utils kranix;
      kn = kranix.lib;
      callApp = pkgs: kn.callGoApp pkgs inputs.go ./package.nix { };
      common = pkgs: {
        inherit pkgs;
        root = ./.;
        pname = "ts1p";
        inherit (callApp pkgs) vendorHash;
        # go.dev's newest Go; nixpkgs lags it.
        goSource = inputs.go;
        package = callApp pkgs;
      };
    in
    {
      overlays.default = final: _prev: { ts1p = callApp final; };
      nixosModules.default = import ./module.nix callApp;

      # The alert rules for one fleet: a rules file for services.prometheus.ruleFiles.
      # job is the fleet's scrape job for ts1p; every selector carries it.
      lib.prometheusRules =
        { pkgs, job }:
        pkgs.runCommand "ts1p.rules.yaml" { } ''
          ${
            self.packages.${pkgs.stdenv.hostPlatform.system}.dashboard
          }/bin/dashboard -alerts ${pkgs.lib.escapeShellArg job} > $out
        '';
    }
    # eachDefaultSystem still lists x86_64-darwin, which nixpkgs 26.11 dropped:
    # evaluating any output for it throws.
    // flake-utils.lib.eachSystem [ "x86_64-linux" "aarch64-linux" "aarch64-darwin" ] (
      system:
      let
        pkgs = nixpkgs.legacyPackages.${system};
        # Scoped unfree import for the one unfree tool in the dev shell (op),
        # so the shell evaluates purely — locally and on garnix — without a
        # blanket NIXPKGS_ALLOW_UNFREE.
        pkgsUnfree = import nixpkgs {
          inherit system;
          config.allowUnfreePredicate = p: (nixpkgs.lib.getName p) == "1password-cli";
        };
        common' = common pkgs;
        tools = kn.goDevTools common';
        # The dashboard generator is a separate binary (cmd/dashboard) so the
        # Grafana Foundation SDK's dependencies stay out of the ts1p server build.
        # It emits the ts1p Grafana dashboard as a bare JSON model on stdout.
        dashboard = common'.package.overrideAttrs (o: {
          pname = "ts1p-dashboard";
          subPackages = [ "cmd/dashboard" ];
          meta = o.meta // {
            mainProgram = "dashboard";
          };
        });

        # Runs the generator and captures only the dashboard JSON, so a Nix
        # consumer can provision it directly. Build() schema-validates, so a
        # broken dashboard fails this build rather than shipping broken JSON.
        grafanaDashboards = pkgs.runCommand "ts1p-grafana-dashboards" { } ''
          mkdir -p $out
          ${dashboard}/bin/dashboard > $out/ts1p.json
        '';
      in
      {
        packages = {
          default = common'.package;
          inherit dashboard grafanaDashboards;
        };
        formatter = kn.formatter common';
        devShells.default = pkgs.mkShell {
          packages = [
            tools.go
            tools.gopls
            tools.golangci-lint
            tools.gofumpt
            # The treefmt wrapper, configured identically to the formatting check
            # (gofumpt + goimports -local + nixfmt). Run `treefmt` or `nix fmt`.
            (kn.formatter common')
            pkgs.prek
            # Not a flake check: it fetches the live vulnerability database.
            tools.govulncheck
            pkgs.gnumake
            pkgsUnfree._1password-cli
          ];
          shellHook = ''
            # Never fetch a toolchain: a go.mod ahead of the pinned Go must be a
            # loud error, not a silent download from go.dev outside the store.
            export GOTOOLCHAIN=local
          '';
        };
        checks = {
          build = common'.package;
          gotest = kn.goTest (common' // { goRace = true; });
          golangci-lint = kn.goLint common';
          formatting = kn.goFormat common';
          # promtool check + test, and no alert without a test.
          prometheus-rules = kn.prometheusRules {
            inherit pkgs;
            name = "ts1p";
            src = pkgs.runCommand "ts1p-alerts" { } ''
              mkdir $out
              cp ${
                self.lib.prometheusRules {
                  inherit pkgs;
                  job = "ts1p";
                }
              } $out/ts1p.rules.yaml
              cp ${./cmd/dashboard/alerts.test.yaml} $out/tests.yaml
            '';
          };
          # Generating the dashboard JSON is its own validation (Build() fails on
          # a bad panel), so building it in CI keeps the artifact honest.
          inherit grafanaDashboards;
        }
        # NixOS evaluation and the full-stack VM test need a Linux system (and,
        # for the VM, KVM).
        // pkgs.lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
          module-eval = import ./module-eval.nix {
            inherit
              pkgs
              self
              nixpkgs
              system
              ;
          };
          e2e = import ./e2e.nix {
            inherit pkgs self;
            inherit (inputs) headscale;
          };
        };
      }
    );
}
