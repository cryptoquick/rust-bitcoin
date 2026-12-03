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
        workspaceToml = builtins.fromTOML (builtins.readFile ./Cargo.toml);
        rbmtNightly = lib.attrByPath [
          "workspace"
          "metadata"
          "rbmt"
          "toolchains"
          "nightly"
        ] "nightly-2026-11-07" workspaceToml;
        nightlyDate = lib.removePrefix "nightly-" rbmtNightly;
        rustTargets = [
          "i686-unknown-linux-gnu"
          "aarch64-unknown-linux-gnu"
          "s390x-unknown-linux-gnu"
          "thumbv7m-none-eabi"
        ];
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
            ciRustToolchain = pkgs.rust-bin.stable."1.100.1".default.override {
              extensions = [
                "rust-src"
                "clippy"
                "rustfmt"
                "rust-analyzer"
              ];
              targets = rustTargets;
            };
            nightlyChannel = pkgs.rust-bin.nightly.${nightlyDate} or null;
            nightlyToolchain =
              if nightlyChannel == null then
                null
              else
                nightlyChannel.default.override {
                  extensions = [
                    "rust-src"
                    "clippy"
                    "rustfmt"
                  ];
                  targets = [
                    "thumbv7m-none-eabi"
                    "x86_64-unknown-linux-gnu"
                  ];
                };
            msrvChannel = pkgs.rust-bin.stable."1.74.0" or null;
            msrvToolchain = if msrvChannel == null then null else msrvChannel.default;
            isLinux = pkgs.stdenv.hostPlatform.isLinux;
            aarch64Cc =
              if isLinux && pkgs.pkgsCross ? aarch64-multiplatform then
                pkgs.pkgsCross.aarch64-multiplatform.stdenv.cc
              else
                null;
            s390xCc = if isLinux && pkgs.pkgsCross ? s390x then pkgs.pkgsCross.s390x.stdenv.cc else null;
            i686Cc = if isLinux && pkgs.pkgsCross ? gnu32 then pkgs.pkgsCross.gnu32.stdenv.cc else null;
            i686LinuxCc =
              if isLinux && pkgs.stdenv.hostPlatform.isx86_64 && pkgs ? pkgsi686Linux then
                pkgs.pkgsi686Linux.stdenv.cc
              else
                null;
            ccLinker = cc: "${cc}/bin/${cc.targetPrefix}gcc";
            cxxLinker = cc: "${cc}/bin/${cc.targetPrefix}g++";
            arFor = cc: "${cc}/bin/${cc.targetPrefix}ar";
            cargoRbmtShim =
              if pkgs ? rustup then
                pkgs.writeShellScriptBin "cargo-rbmt" ''
                  set -euo pipefail
                  # rustup cargo understands +nightly; overlay cargo does not.
                  export PATH="${pkgs.rustup}/bin:$PATH"
                  if [ ! -x "$HOME/.cargo/bin/cargo-rbmt" ]; then
                    echo "cargo-rbmt missing under $HOME/.cargo/bin; cargo install --locked cargo-rbmt@0.5.5" >&2
                    exit 1
                  fi
                  exec "$HOME/.cargo/bin/cargo-rbmt" "$@"
                ''
              else
                null;
            # nixpkgs has no kani. Install into the user cargo home, never scratch.
            kaniShim = pkgs.writeShellScriptBin "kani" ''
              set -euo pipefail
              dest="$HOME/.cargo"
              export CARGO_HOME="$dest"
              export PATH="${ciRustToolchain}/bin:${
                lib.optionalString (pkgs ? rustup) "${pkgs.rustup}/bin:"
              }$dest/bin:$PATH"
              if [ ! -x "$dest/bin/kani" ]; then
                echo "kani missing under $dest/bin; cargo install --locked kani-verifier --root $dest" >&2
                cargo install --locked kani-verifier --root "$dest"
                cargo kani setup
              fi
              if [ ! -x "$dest/bin/kani" ]; then
                echo "kani is still missing after cargo install --locked kani-verifier and cargo kani setup" >&2
                exit 1
              fi
              exec "$dest/bin/kani" "$@"
            '';
            craneLib = (crane.mkLib pkgs).overrideToolchain rustToolchain;
            src = lib.cleanSourceWith {
              src = ./.;
              filter = path: type: lib.cleanSourceFilter path type && !(lib.hasInfix "/target/" (toString path));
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
            ciPackages = [
              ciRustToolchain
              pkgs.just
              pkgs.pkg-config
              pkgs.stdenv.cc
              pkgs.git
              pkgs.jq
            ]
            ++ lib.optional (cargoRbmtShim != null) cargoRbmtShim
            ++ lib.optional (pkgs ? rustup) pkgs.rustup
            ++ lib.optional (pkgs ? cargo-mutants) pkgs.cargo-mutants
            ++ lib.optional (pkgs ? kani) pkgs.kani
            ++ lib.optional (!(pkgs ? kani)) kaniShim
            ++ lib.optional (pkgs ? kani-verifier) pkgs.kani-verifier
            ++ lib.optional (pkgs ? clang) pkgs.clang
            ++ lib.optional (pkgs ? llvmPackages && pkgs.llvmPackages ? llvm) pkgs.llvmPackages.llvm
            ++ lib.optionals isLinux (
              lib.optional (pkgs ? qemu) pkgs.qemu
              ++ lib.optional (pkgs ? qemu-user) pkgs.qemu-user
              ++ lib.optional (pkgs ? gcc-arm-embedded) pkgs.gcc-arm-embedded
              ++ lib.optional (aarch64Cc != null) aarch64Cc
              ++ lib.optional (s390xCc != null) s390xCc
              ++ lib.optional (i686Cc != null) i686Cc
              ++ lib.optional (i686LinuxCc != null) i686LinuxCc
            );
            ciShellHook = ''
              export PATH="${
                lib.optionalString (cargoRbmtShim != null) "${cargoRbmtShim}/bin:"
              }${ciRustToolchain}/bin:$HOME/.cargo/bin:$PATH"
            ''
            +
              lib.optionalString
                (
                  isLinux
                  && pkgs.stdenv.hostPlatform.isx86_64
                  && pkgs ? pkgsi686Linux
                  && pkgs.pkgsi686Linux ? glibc
                  && pkgs.pkgsi686Linux.glibc ? dev
                )
                ''
                  export P2MR_I686_GLIBC_DEV=${pkgs.pkgsi686Linux.glibc.dev}
                ''
            + lib.optionalString (nightlyToolchain != null) ''
              export P2MR_NIGHTLY_TOOLCHAIN=${nightlyToolchain}
              export PATH="${nightlyToolchain}/lib/rustlib/${pkgs.stdenv.hostPlatform.config}/bin:$PATH"
              export CARGO_TARGET_THUMBV7M_NONE_EABI_LINKER=rust-lld
            ''
            + lib.optionalString isLinux ''
              export P2MR_HOST_LIBS=${
                lib.makeLibraryPath (
                  lib.optional (pkgs.stdenv.cc.cc ? lib) pkgs.stdenv.cc.cc.lib
                  ++ lib.optional (pkgs ? libgcc) pkgs.libgcc
                )
              }
            ''
            + lib.optionalString (msrvToolchain != null) ''
              export P2MR_MSRV_TOOLCHAIN=${msrvToolchain}
            ''
            + lib.optionalString (aarch64Cc != null) ''
              export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=${ccLinker aarch64Cc}
              export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUNNER=qemu-aarch64
              export CC_aarch64_unknown_linux_gnu=${ccLinker aarch64Cc}
              export CXX_aarch64_unknown_linux_gnu=${cxxLinker aarch64Cc}
              export AR_aarch64_unknown_linux_gnu=${arFor aarch64Cc}
            ''
            + lib.optionalString (s390xCc != null) ''
              export CARGO_TARGET_S390X_UNKNOWN_LINUX_GNU_LINKER=${ccLinker s390xCc}
              export CARGO_TARGET_S390X_UNKNOWN_LINUX_GNU_RUNNER=qemu-s390x
              export CC_s390x_unknown_linux_gnu=${ccLinker s390xCc}
              export CXX_s390x_unknown_linux_gnu=${cxxLinker s390xCc}
              export AR_s390x_unknown_linux_gnu=${arFor s390xCc}
            ''
            + lib.optionalString (i686Cc != null) ''
              export CARGO_TARGET_I686_UNKNOWN_LINUX_GNU_LINKER=${ccLinker i686Cc}
              export CARGO_TARGET_I686_UNKNOWN_LINUX_GNU_RUNNER=qemu-i386
              export CC_i686_unknown_linux_gnu=${ccLinker i686Cc}
              export CXX_i686_unknown_linux_gnu=${cxxLinker i686Cc}
              export AR_i686_unknown_linux_gnu=${arFor i686Cc}
            ''
            + lib.optionalString (isLinux && pkgs ? gcc-arm-embedded) ''
              export CC_thumbv7m_none_eabi=arm-none-eabi-gcc
            ''
            + ''
              if command -v rustup >/dev/null 2>&1; then
                rustup toolchain link 1.100.1 "${ciRustToolchain}" >/dev/null 2>&1 || true
            ''
            + lib.optionalString (nightlyToolchain != null) ''
              rustup toolchain link nightly-${nightlyDate} "${nightlyToolchain}" >/dev/null 2>&1 || true
            ''
            + lib.optionalString (msrvToolchain != null) ''
              rustup toolchain link 1.74.0 "${msrvToolchain}" >/dev/null 2>&1 || true
            ''
            + ''
              fi
            '';
            ciShell = pkgs.mkShell {
              packages = ciPackages;
              shellHook = ciShellHook;
            };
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
            devShells.default = ciShell;
            devShells.ci = ciShell;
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
          ci = perSystem.${system}.devShells.ci;
        });
        formatter = lib.genAttrs systems (system: perSystem.${system}.formatter);
      };
}
