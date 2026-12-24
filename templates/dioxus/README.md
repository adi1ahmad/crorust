# Dioxus Starter Template

Cross-platform Dioxus template configured for Desktop, Android, iOS, and Web via `crorust`.

## Linux Desktop Prerequisites

When targeting your **Linux host** (`crorust run`), `dioxus-desktop` links against native GTK, WebKitGTK, and `libxdo` libraries:

- **Arch Linux / Omarchy:**
  ```bash
  sudo pacman -S xdotool webkit2gtk-4.1 gtk3 libsoup3
  ```
- **Debian / Ubuntu:**
  ```bash
  sudo apt-get install libxdo-dev libwebkit2gtk-4.1-dev libgtk-3-dev libsoup-3.0-dev
  ```
- **Fedora / RHEL:**
  ```bash
  sudo dnf install xdotool-devel webkit2gtk4.1-devel gtk3-devel libsoup3-devel
  ```

Or let `crorust` detect and install missing project libraries automatically:

```bash
crorust i --fix --system
```
