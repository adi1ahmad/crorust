# Crate: `crorust-linux` (Linux AppDir, AppImage & SquashFS)

## 1. Overview & Architectural Role

`crorust-linux` packages Linux executables into standalone, portable distribution formats. Unlike traditional Linux packaging tools (`appimagetool`, `mksquashfs`), `crorust-linux` runs in pure Rust without requiring Linux host tools, root permissions, or FUSE kernel modules.

```mermaid
flowchart TB
    subgraph Inputs["Compiler & Asset Inputs"]
        Bin["Linux ELF Binary (x86_64 / aarch64)"]
        Icon["PNG Application Icon"]
        Man["manifest.toml [linux]"]
    end

    subgraph AppDir["AppDir Filesystem Construction"]
        Layout["appimage::AppImageContainerBuilder"]
        AppRun["AppRun launcher script"]
        Desktop[".desktop Freedesktop entry"]
        DirIcon[".DirIcon thumbnail"]
        Bin & Icon --> Layout --> AppRun & Desktop & DirIcon
    end

    subgraph SquashFS["SquashFS v4 Compression"]
        Backhand["appimage::pipeline<br/><i>Pure-Rust backhand (gzip / xz)</i>"]
        AppRun & Desktop & DirIcon --> Backhand
    end

    subgraph Composite["Composite AppImage Assembly"]
        Stub["Pure-Rust ELF Runtime Stub<br/><i>crorust-runtime-stub (x86_64 / aarch64)</i>"]
        Stub --> BinaryConcat["Byte Concatenation"]
        Backhand --> BinaryConcat
        BinaryConcat --> Out["Production Type 2 .AppImage"]
    end

    style Inputs fill:#1a2332,stroke:#388bfd,stroke-width:1.5px,color:#e6edf3
    style AppDir fill:#3d2e14,stroke:#d29922,stroke-width:1.5px,color:#e6edf3
    style SquashFS fill:#421d22,stroke:#f85149,stroke-width:1.5px,color:#e6edf3
    style Composite fill:#163824,stroke:#3fb950,stroke-width:1.5px,color:#e6edf3
```

---

## 2. Type 2 AppImage Composite Binary Specification

A Type 2 AppImage is an ELF executable that embeds its own compressed SquashFS filesystem:

```text
┌────────────────────────────────────────────────────────┐
│ Byte 0..7: ELF Magic (\x7fELF...)                      │
│ Byte 8..10: AppImage Magic Bytes (\x41\x49\x02 = "AI\x02")│
│ Byte 11..<ELF end>: Pure-Rust ELF Runtime Stub         │
├────────────────────────────────────────────────────────┤
│ Byte <ELF end>+: SquashFS v4 Filesystem Image          │
│ Superblock Magic: 'hsqs' (\x68\x73\x71\x73)            │
│ Compression: gzip (fastest launch) or xz (smallest)   │
│ Inodes:                                                │
│   ├── AppRun (0o755 executable permissions)            │
│   ├── MyApp.desktop                                    │
│   ├── .DirIcon                                         │
│   └── MyApp (Compiled Rust binary, 0o755)              │
└────────────────────────────────────────────────────────┘
```

### How the Runtime Stub Extracts and Runs the Payload
When a user launches `MyApp.AppImage`:
1. The pure-Rust `crorust-runtime-stub` executable starts.
2. It parses its own ELF64 section/program headers dynamically to find the exact byte offset where the ELF stub ends and verifies the SquashFS superblock (`hsqs`) at that offset.
3. Without requiring FUSE kernel modules, it extracts the embedded SquashFS payload via pure-Rust `backhand` into a temporary directory (`/tmp/.mount_<pid>_<timestamp>`).
4. It sets environment variables (`APPDIR`, `OWD`, `PATH`), forwards `SIGINT`/`SIGTERM`, and executes `AppRun`.
5. When the application exits, the RAII guard removes the temporary directory cleanly.

---

## 3. Pure-Rust SquashFS via `backhand`

Traditional packaging runs `mksquashfs`, which requires external C tools and fails on Windows or macOS workstations.

`crorust-linux` uses the pure-Rust `backhand` library:
- Writes SquashFS v4 filesystems directly to memory buffers or disk sinks.
- Preserves Unix file permissions (`0o755` for executables, `0o644` for icons/desktops).
- Supports both gzip and xz compression algorithms.

---

## 4. Dynamic Glibc vs Portable Static Musl

In `manifest.toml`, developers can choose between two libc runtime variants:

```toml
[linux]
# "gnu": Links dynamically against host glibc (supports GTK, WebKit, OpenGL)
# "musl": Statically links against musl libc (runs on Alpine, Debian, RHEL, NixOS)
libc = "gnu"
```

For applications without dynamic C library dependencies, building with `crorust build -p linux --musl` produces an ultra-portable static binary that executes across every Linux kernel version from 3.10 to modern 6.x.
