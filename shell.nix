{ pkgs ? import <nixpkgs> { } }:

let
  crorust-unwrapped = pkgs.callPackage ./nix/package.nix { };
in
pkgs.mkShell {
  # Pull native build inputs (pkg-config, zstd, xz) from crorust-unwrapped without compiling crorust.
  inputsFrom = [ crorust-unwrapped ];
  packages = [
    pkgs.cargo
    pkgs.rustc
    pkgs.rustfmt
    pkgs.clippy
    pkgs.llvmPackages.clang
    pkgs.llvmPackages.lld
    pkgs.llvmPackages.llvm
    pkgs.jdk17
    pkgs.kotlin
  ]
  ++ pkgs.lib.optional (pkgs.lib.meta.availableOn pkgs.stdenv.hostPlatform pkgs.android-tools) pkgs.android-tools
  ++ pkgs.lib.optional (
    pkgs.stdenv.hostPlatform.isLinux
    && pkgs.lib.meta.availableOn pkgs.stdenv.hostPlatform pkgs.squashfsTools
  ) pkgs.squashfsTools;
}
