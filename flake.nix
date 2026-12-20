{
  description = "slip21-ng";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs =
    inputs@{
      self,
      nixpkgs,
      rust-overlay,
      flake-utils,
    }:
    let
      overlays = [
        (import rust-overlay)
        # (import ./nix/overlays/unstable.nix { inherit inputs; })
      ];
      mkPkgs = (
        system:
        import nixpkgs {
          inherit system overlays;
        }
      );
    in
    flake-utils.lib.eachDefaultSystem (
      system:
      let
        pkgs = mkPkgs system;
        inherit (pkgs) lib;

        rustToolchain = pkgs.rust-bin.fromRustupToolchainFile ./rust-toolchain.toml;
        rustPlatform = pkgs.makeRustPlatform { inherit (rustToolchain) cargo rustc; };
      in
      {
        devShells.default = pkgs.mkShell rec {
          buildInputs = with pkgs; [
            rustToolchain
            # rustPlatform.bindgenHook
            git
            nixfmt
            taplo
            cargo-deny
          ];
          shellHook = "";
        };
        formatter = pkgs.nixfmt-tree;
      }
    );
}
