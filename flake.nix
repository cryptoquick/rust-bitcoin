{
  description = "Rust Bitcoin (p2mr) development shell and bitcoin crate build";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    crane.url = "github:ipetkov/crane";
  };

  outputs =
    {
      self,
      nixpkgs,
      rust-overlay,
      crane,
    }:
    if builtins.compareVersions builtins.nixVersion "2.36" < 0 then
      throw "This flake requires Nix 2.36 or newer (found ${builtins.nixVersion})."
    else
      let
        inherit (nixpkgs) lib;
        systems = [
          "x86_64-linux"
          "aarch64-linux"
          "aarch64-darwin"
          "x86_64-darwin"
        ];
        bitcoinToml = builtins.fromTOML (builtins.readFile ./bitcoin/Cargo.toml);
        perSystem = lib.genAttrs systems (
          system:
          let
            pkgs = import nixpkgs {
              inherit system;
              overlays = [ rust-overlay.overlays.default ];
            };
            rustToolchain = pkgs.rust-bin.stable."1.100.1".default.override {
              extensions = [
                "rust-src"
                "clippy"
                "rustfmt"
                "rust-analyzer"
              ];
            };
            craneLib = (crane.mkLib pkgs).overrideToolchain rustToolchain;
            src = lib.cleanSourceWith {
              src = ./.;
              filter =
                path: type:
                lib.cleanSourceFilter path type
                && !(lib.hasInfix "/target/" (toString path));
            };
            commonArgs = {
              inherit src;
              pname = bitcoinToml.package.name;
              version = bitcoinToml.package.version;
              strictDeps = true;
              nativeBuildInputs = [ pkgs.pkg-config ];
              buildInputs = lib.optionals pkgs.stdenv.hostPlatform.isDarwin [ pkgs.libiconv ];
              # This repo does not commit Cargo.lock; crane vendors from the recent lock.
              cargoLock = ./Cargo-recent.lock;
              postPatch = ''
                ln -sfn Cargo-recent.lock Cargo.lock
              '';
            };
            cargoArtifacts = craneLib.buildDepsOnly (
              commonArgs
              // {
                cargoExtraArgs = "--workspace --exclude bitcoin-fuzz";
              }
            );
          in
          {
            packages.default = craneLib.buildPackage (
              commonArgs
              // {
                inherit cargoArtifacts;
                cargoExtraArgs = "-p bitcoin-p2mr-pqc --offline";
                doCheck = false;
              }
            );
            checks.clippy = craneLib.cargoClippy (
              commonArgs
              // {
                inherit cargoArtifacts;
                cargoExtraArgs = "--workspace --exclude bitcoin-fuzz --offline";
                cargoClippyExtraArgs = "--all-targets";
              }
            );
            checks.test = craneLib.cargoTest (
              commonArgs
              // {
                inherit cargoArtifacts;
                cargoExtraArgs = "--workspace --exclude bitcoin-fuzz --offline";
              }
            );
            devShells.default = pkgs.mkShell {
              packages = [
                rustToolchain
                pkgs.just
                pkgs.pkg-config
                pkgs.stdenv.cc
              ];
            };
            formatter = pkgs.nixfmt-rfc-style;
          }
        );
      in
      {
        packages = lib.genAttrs systems (system: {
          default = perSystem.${system}.packages.default;
        });
        checks = lib.genAttrs systems (system: {
          clippy = perSystem.${system}.checks.clippy;
          test = perSystem.${system}.checks.test;
        });
        devShells = lib.genAttrs systems (system: {
          default = perSystem.${system}.devShells.default;
        });
        formatter = lib.genAttrs systems (system: perSystem.${system}.formatter);
      };
}
