# Target Devices & Interactive Debugging

## 1. Device Discovery Architecture

`crorust` connects your development workstation directly to target hardware, simulators, and local execution environments. Running `crorust devices` enumerates all available destinations:

```sh
crorust devices
crorust devices --json    # machine-readable JSON for IDE extensions & scripts
```

Example output:
```text
DEVICE ID                                     NAME                 PLATFORM / ARCH        DETAILS
---------------------------------------------------------------------------------------------------------
host                                          Windows Host         windows (x64)          Microsoft Windows
adb:16ee50bc                                  FP4                  android (arm64)        Android 15 (API 35)

Device Discovery Backends:
  ✓ Android (ADB)     ready (managed cache: ...\platform-tools\35.0.0\adb.exe) — 1 device connected
  – iOS (USB)         optional: idevice_id not found — install libimobiledevice to deploy to physical iOS devices
  – iOS Simulator     macOS only (requires Xcode simctl)
```

`crorust devices` automatically resolves `adb` from system `PATH`, `crorust`'s managed global and project caches, `ANDROID_HOME`/`ANDROID_SDK_ROOT`, and standard OS Android SDK directories, and surfaces actionable warnings for `unauthorized`, `offline`, or `no permissions` phones.

### Discovery Protocols Under the Hood

```mermaid
flowchart TD
    %% Styling Classes (Dark Mode & Dual-Theme High Contrast)
    classDef host fill:#1f3354,stroke:#388bfd,stroke-width:1.5px,color:#e6edf3
    classDef bridge fill:#3d2e14,stroke:#d29922,stroke-width:1.5px,color:#e6edf3
    classDef target fill:#163824,stroke:#3fb950,stroke-width:1.5px,color:#e6edf3

    subgraph HostWorkstation["Host Workstation"]
        CLI["crorust devices"]
    end

    subgraph Bridges["Discovery Bridges & Protocols"]
        B_Adb["Android ADB<br/><i>adb devices -l</i>"]
        B_Imd["Apple usbmuxd / libimobiledevice<br/><i>idevice_id -l</i>"]
        B_Sim["Apple Simulator simctl<br/><i>xcrun simctl list devices</i>"]
        B_Host["Local Host Engine<br/><i>uname / OS kernel query</i>"]
    end

    subgraph Targets["Target Devices"]
        D_And["Android Phones & Emulators"]
        D_iOS["Physical iPhones & iPads"]
        D_Sim["iOS Simulators (macOS only)"]
        D_Loc["Workstation Desktop"]
    end

    CLI --> B_Adb & B_Imd & B_Sim & B_Host
    B_Adb --> D_And
    B_Imd --> D_iOS
    B_Sim --> D_Sim
    B_Host --> D_Loc

    %% Subgraph Styling
    style HostWorkstation fill:none,stroke:#388bfd,stroke-width:1.5px,stroke-dasharray:4 4,color:#e6edf3
    style Bridges fill:none,stroke:#d29922,stroke-width:1.5px,stroke-dasharray:4 4,color:#e6edf3
    style Targets fill:none,stroke:#3fb950,stroke-width:1.5px,stroke-dasharray:4 4,color:#e6edf3

    %% Class Assignments
    class CLI host
    class B_Adb,B_Imd,B_Sim,B_Host bridge
    class D_And,D_iOS,D_Sim,D_Loc target
```

1. **Android Physical Hardware & Emulators (`adb:<id>`)**:
   `AndroidDebugBridgeController` queries `adb devices -l`, parsing product identifiers, models, and CPU architectures (`ro.product.cpu.abi`).
2. **Apple Physical Hardware (`imd:<udid>`)**:
   Communicates over USB via `usbmuxd` (the multiplexed daemon running on port 27015). Works on Linux, macOS, and Windows.
3. **Apple iOS Simulator (`sim:<uuid>`)**:
   Queries `xcrun simctl` on macOS hosts to find booted or available iOS simulator runtimes.
4. **Local Host (`host`)**:
   Detects current host operating system and CPU architecture for instant desktop execution.

---

## 2. Deploy & Run Workflow (`crorust run`)

Passing `--device <id>` tells `crorust` to automatically infer the target platform and architecture:

```sh
# Deploy and stream logs from an Android phone
crorust run --device adb:16ee50bc

# Deploy to an iOS Simulator
crorust run --device sim:D9A01B2E-3184-4C2E-8A55-9B04D12FE3A1
```

### Execution Steps
1. **Target Architecture Inference**: Queries the device to determine whether it is 64-bit ARM (`arm64`) or x86_64 (`x64`).
2. **Build & Package**: Triggers Cargo compilation and format bundling (`.apk`, `.app`).
3. **Installation**: Transfers the package over the bridge protocol (`adb install -r` or `ideviceinstaller`).
4. **Activity Launch**: Triggers the entry point activity (`am start -n <package>/<activity>`).
5. **Log Streaming**: Attaches to `logcat` (filtering on the application's process ID) or stdout, streaming clean output to your terminal with automatic process cleanup on `Ctrl+C`.

---

## 3. Interactive Remote LLDB Debugging (`crorust debug`)

When diagnosing memory corruption, segfaults, or panic backtraces, printf-style debugging is inefficient. `crorust debug` provisions an interactive LLDB debugging session for Android devices, physical iOS devices, and host targets. It builds the debug package, then connects a host LLDB client through the device transport:

```mermaid
sequenceDiagram
    autonumber
    actor Dev as Developer Terminal
    participant CLI as crorust debug --device <id>
    participant Bridge as ADB / usbmuxd Tunnel
    participant Device as Target Device
    participant Server as lldb-server / debugserver
    participant LLDB as Host LLDB Client

    Dev->>CLI: crorust debug --device adb:16ee50bc
    CLI->>Device: Build debug artifact and push lldb-server to /data/local/tmp
    CLI->>Device: Start lldb-server platform --listen 127.0.0.1:10086 --server
    CLI->>Bridge: adb forward tcp:0 tcp:10086
    Bridge-->>CLI: Ephemeral localhost port
    CLI->>LLDB: Launch host LLDB with target symbols
    LLDB->>Bridge: Connect to connect://127.0.0.1:<ephemeral-port>
    Bridge->>Server: Forward to device TCP port 10086
    Server-->>LLDB: gdb-remote handshake and attach
    CLI->>Dev: Interactive LLDB REPL (breakpoints, backtraces, memory inspection)
```

### Android Debugging Mechanics
1. `crorust debug` first builds the debug artifacts. It resolves `lldb-server` from the staged Android NDK under `usr/lib/<android-ndk-triple>/lldb-server`.
2. It pushes `lldb-server` to `/data/local/tmp/` with `adb push --sync`, then sets execute permissions (`chmod 755`).
3. It launches `lldb-server platform --listen 127.0.0.1:10086 --server` on the device, binding strictly to loopback TCP port `10086` rather than exposing an unauthenticated listener on all interfaces.
4. After a short startup delay, it runs `adb forward tcp:0 tcp:10086`. Passing `tcp:0` makes ADB choose an ephemeral free host port, which is read back from ADB's output and mapped to device port `10086`.
5. It starts host `lldb` with `platform select remote-android`, `platform connect connect://127.0.0.1:<ephemeral-port>`, and the unstripped target executable for symbols.
6. When the session ends, `crorust` terminates the local ADB child, removes the port forward, and cleans up the remote `lldb-server` process.

> [!NOTE]
> The debug command builds the package and attaches LLDB; it does not install or automatically launch the Android application. Use `crorust run -p android` (or install and start the APK manually) before attaching, or launch/attach to the process from inside the LLDB session.

### iOS Debugging Mechanics
1. On physical iPhones, `crorust` mounts the Apple Developer Disk Image (`DDI`) over USB.
2. It installs the application bundle and queries its on-device path with `libimobiledevice`.
3. It starts host `idevicedebugserverproxy --udid <UDID> --lldb <port>` on an ephemeral local port; the proxy reaches the device's `debugserver` through `usbmuxd`.
4. It writes an LLDB command script plus the `crorust_lldb.py` helper and launches host LLDB, giving developers on Linux and macOS interactive debugging capabilities.

> [!WARNING]
> **iOS Simulator: run only; LLDB not yet supported.** `crorust run -p ios --simulator` installs and launches the simulator `.app` through `xcrun simctl`, but `crorust debug` for a `sim:` device fails with an unsupported error. Use Xcode's debugger for Simulator sessions. Windows and Web targets also do not support `crorust debug`.
