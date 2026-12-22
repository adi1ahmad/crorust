{ lib
, stdenv
, rustPlatform
, pkg-config
, zstd
, xz
, android-tools ? null
}:

rustPlatform.buildRustPackage rec {
  pname = "crorust";
  version = "0.0.3";

  src = lib.cleanSourceWith {
    src = ../.;
    filter = path: type:
      let
        baseName = baseNameOf (toString path);
      in
        # Exclude build targets, git directories, local caches, CI logs, and staged binaries.
        # Retains templates/minimal/ and templates/crorust.ruxt/manifest.toml
        # so config_tests.rs validates both manifests inside nix build.
        ! (type == "directory" && (
            baseName == "target" ||
            baseName == ".git" ||
            baseName == ".direnv" ||
            baseName == ".cache" ||
            baseName == ".ci-logs" ||
            baseName == "bin" ||
            baseName == "staged_artifacts" ||
            baseName == "downloaded_artifacts" ||
            lib.hasPrefix "result" baseName
          ))
        && ! (type == "regular" && (
            lib.hasSuffix ".log" baseName ||
            lib.hasSuffix ".part" baseName
          ));
  };

  cargoLock = {
    lockFile = ../Cargo.lock;
  };

  # Build the main CLI binary 'crorust' from the crorust workspace package
  cargoBuildFlags = [ "-p" "crorust" ];

  # In .cargo/config.toml, target-dir is redirected to .cache/target for local developer convenience.
  # However, Nixpkgs' buildRustPackage setup hooks (cargoInstallPostBuildHook and cargoInstallHook)
  # strictly expect artifacts in the standard target/ directory.
  # Setting CARGO_TARGET_DIR here overrides the file config inside the isolated Nix build sandbox.
  CARGO_TARGET_DIR = "target";

  # Explicitly test all 8 workspace crates (do NOT omit cargoTestFlags, because nixpkgs
  # cargoCheckHook otherwise inherits cargoBuildFlags = [ "-p" "crorust" ]).
  cargoTestFlags = [ "--workspace" ];

  nativeBuildInputs = [
    pkg-config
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

  meta = with lib; {
    description = "Builds rust mobile and desktop projects without heavyweight external toolchains (crorust.com)";
    homepage = "https://crorust.com";
    changelog = "https://github.com/adi1ahmad/crorust/releases/tag/v${version}";
    license = with licenses; [ agpl3Only ];
    mainProgram = "crorust";
    platforms = platforms.unix;
    maintainers = with maintainers; [ ];
  };
}
