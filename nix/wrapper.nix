{ lib
, symlinkJoin
, makeWrapper
, crorust-unwrapped
, cargo
, rustc
, llvmPackages
, squashfsTools ? null
, jdk17 ? null
, kotlin ? null
, gradle ? null
, enableGradle ? false
, android-tools ? null
, stdenv
}:

let
  hasJdk = jdk17 != null && lib.meta.availableOn stdenv.hostPlatform jdk17;
  runtimeDeps = [
    cargo
    rustc
    llvmPackages.clang
    llvmPackages.lld
    llvmPackages.llvm
  ]
  ++ lib.optional hasJdk jdk17
  ++ lib.optional (kotlin != null && lib.meta.availableOn stdenv.hostPlatform kotlin) kotlin
  ++ lib.optional (enableGradle && gradle != null && lib.meta.availableOn stdenv.hostPlatform gradle) gradle
  ++ lib.optional (android-tools != null && lib.meta.availableOn stdenv.hostPlatform android-tools) android-tools
  # squashfsTools is included on Linux as an optional multi-threaded performance accelerator,
  # but is optional because crorust-linux includes a pure-Rust fallback.
  ++ lib.optional (
    stdenv.hostPlatform.isLinux
    && squashfsTools != null
    && lib.meta.availableOn stdenv.hostPlatform squashfsTools
  ) squashfsTools;
in
symlinkJoin {
  name = "crorust-${crorust-unwrapped.version}";
  paths = [ crorust-unwrapped ];
  nativeBuildInputs = [ makeWrapper ];
  postBuild = ''
    wrapProgram $out/bin/crorust \
      --suffix PATH : ${lib.makeBinPath runtimeDeps} \
      ${lib.optionalString hasJdk "--set-default JAVA_HOME ${jdk17.home}"}
  '';
  meta = crorust-unwrapped.meta;
}
