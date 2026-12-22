# Nixpkgs Upstream Package Derivation
# Target path in nixpkgs: pkgs/by-name/cr/crorust/package.nix
#
# When submitting to github.com/NixOS/nixpkgs:
# 1. Place this file in pkgs/by-name/cr/crorust/package.nix
# 2. Update version, rev, and compute hash using:
#    nix-prefetch-url --unpack https://github.com/adi1ahmad/crorust/archive/v<version>.tar.gz
# 3. Compute cargoHash with:
#    nix-build -A crorust (nix will output the expected cargoHash upon failure)
# 4. Add maintainer entry to maintainers/maintainer-list.nix if not already registered

{ lib
, stdenv
, rustPlatform
, fetchFromGitHub
, pkg-config
, makeWrapper
, zstd
, xz
, cargo
, rustc
, llvmPackages
, squashfsTools
, jdk17
, kotlin
, gradle ? null
, withGradle ? false
, android-tools ? null
}:

rustPlatform.buildRustPackage rec {
  pname = "crorust";
  version = "0.0.3";

  src = fetchFromGitHub {
    owner = "adi1ahmad";
    repo = "crorust";
    rev = "v${version}";
    hash = "sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="; # Update with release hash
  };

  cargoHash = "sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="; # Update with vendor hash

  cargoBuildFlags = [ "-p" "crorust" ];

  # Ensure artifacts are emitted to standard target/ for Nixpkgs cargo-install-hook
  CARGO_TARGET_DIR = "target";

  # Explicitly test all 8 workspace crates (do NOT omit cargoTestFlags, because nixpkgs
  # cargoCheckHook otherwise inherits cargoBuildFlags = [ "-p" "crorust" ]).
  cargoTestFlags = [ "--workspace" ];

  nativeBuildInputs = [
    pkg-config
    makeWrapper
  ];

  nativeCheckInputs = lib.optional (
    android-tools != null && lib.meta.availableOn stdenv.hostPlatform android-tools
  ) android-tools;

  preCheck = ''
    export HOME=$TMPDIR
  '';

  buildInputs = [
    zstd
    xz
  ];

  postInstall = ''
    wrapProgram $out/bin/crorust \
      --suffix PATH : ${lib.makeBinPath ([
        cargo
        rustc
        llvmPackages.clang
        llvmPackages.lld
        llvmPackages.llvm
        jdk17
        kotlin
      ] ++ lib.optional (android-tools != null && lib.meta.availableOn stdenv.hostPlatform android-tools) android-tools
        ++ lib.optional (withGradle && gradle != null) gradle
        ++ lib.optional (!stdenv.hostPlatform.isDarwin) squashfsTools)} \
      --set-default JAVA_HOME ${jdk17.home}
  '';

  meta = with lib; {
    description = "Builds rust mobile and desktop projects without heavyweight external toolchains";
    homepage = "https://crorust.com";
    changelog = "https://github.com/adi1ahmad/crorust/releases/tag/v${version}";
    license = with licenses; [ agpl3Only ];
    mainProgram = "crorust";
    platforms = platforms.unix;
    maintainers = with maintainers; [ ];
  };
}
