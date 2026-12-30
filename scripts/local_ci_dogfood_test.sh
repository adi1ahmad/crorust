#!/usr/bin/env bash
# ==============================================================================
# crorust: Local CI & Multi-Platform Matrix Dogfood Test Runner
#
# Faithfully mimics GitHub Actions CI (.github/workflows/ci.yml and
# .github/actions/dogfood-build) on the local workstation host.
# Note: Local --tier 1..4 CLI flags remain backward compatible (1=lint/tests,
# 2=release CLI staging -> CI Tier 1; 3=template smoke, 4=dogfood -> CI Tier 2).
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORKSPACE_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

# ANSI Color Codes
if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
    C_RESET="\033[0m"
    C_BOLD="\033[1m"
    C_DIM="\033[2m"
    C_RED="\033[31m"
    C_GREEN="\033[32m"
    C_YELLOW="\033[33m"
    C_BLUE="\033[34m"
    C_CYAN="\033[36m"
else
    C_RESET=""
    C_BOLD=""
    C_DIM=""
    C_RED=""
    C_GREEN=""
    C_YELLOW=""
    C_BLUE=""
    C_CYAN=""
fi

# Default Configuration
DEFAULT_CACHE_DIR="${WORKSPACE_ROOT}/.cache/crorust-tools"
CACHE_DIR="${CRORUST_CACHE_DIR:-$DEFAULT_CACHE_DIR}"
STAGE_DIR=""
LOG_BASE_DIR="${WORKSPACE_ROOT}/.ci-logs/local"
RUN_TIMESTAMP="$(date +'%Y%m%d-%H%M%S')"
RUN_LOG_DIR="${LOG_BASE_DIR}/run-${RUN_TIMESTAMP}"
FAIL_FAST=true
VERBOSE=false
DOCTOR_MODE=false
FIX_DEPS=false
CLEAN_FIRST=false

# Tier Selection Defaults
RUN_TIER1=true
RUN_TIER2=true
RUN_TIER3=true
RUN_TIER4=true
CUSTOM_TIERS=false

# Tier 1 Granular Flags
SKIP_FMT=false
SKIP_CLIPPY=false
SKIP_TESTS=false

# Tier 4 Platform Filters (empty means all supported platforms for host)
SELECTED_PLATFORMS=()

# Tracking & Scorecard
SCORECARD_ENTRIES=() # Tuple format: TIER|PHASE_NAME|STATUS|DURATION|DETAILS
STEP_COUNTER=0
OVERALL_SUCCESS=true
START_TIME_TOTAL=$(date +%s)
CLEANUP_DIRS=()

CLEANUP_DONE=false
cleanup() {
    local exit_code=$?
    if [ "$CLEANUP_DONE" = "true" ]; then
        return 0
    fi
    CLEANUP_DONE=true
    for dir in "${CLEANUP_DIRS[@]:-}"; do
        if [ -n "$dir" ] && [ -d "$dir" ]; then
            rm -rf "$dir" 2>/dev/null || true
        fi
    done
    if [ "$DOCTOR_MODE" = "false" ] && [ ${#SCORECARD_ENTRIES[@]} -gt 0 ]; then
        render_tier5_scorecard
    fi
    return $exit_code
}
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM
trap cleanup EXIT

log_info() {
    echo -e "${C_BLUE}${C_BOLD}[INFO]${C_RESET} $*"
}

log_pass() {
    echo -e "${C_GREEN}${C_BOLD}[PASS]${C_RESET} $*"
}

log_warn() {
    echo -e "${C_YELLOW}${C_BOLD}[WARN]${C_RESET} $*"
}

log_error() {
    echo -e "${C_RED}${C_BOLD}[ERROR]${C_RESET} $*" >&2
}

register_cleanup_dir() {
    CLEANUP_DIRS+=("$1")
}

# ------------------------------------------------------------------------------
# Usage & Help
# ------------------------------------------------------------------------------
print_usage() {
    cat << EOF
crorust Local CI Dogfood Test Runner

Usage: $(basename "$0") [OPTIONS]

Options:
  --doctor            Inspect host capabilities, pinned nightly, and exit
  --fix-deps          Attempt to auto-install missing nightly targets or trunk
  --all               Run full CI pipeline (Tiers 1, 2, 3, and 4) [default]
  --tier <1|2|3|4>    Execute only the specified tier (repeatable)
  --platform <name>   In Tier 4, build only specified platform (linux, android,
                      windows, web, macos, ios) (repeatable or comma-separated)
  --skip-tier1        Skip Tier 1 (formatting, clippy, unit tests)
  --skip-fmt          Skip 'cargo fmt --check' in Tier 1
  --skip-clippy       Skip 'cargo clippy' in Tier 1
  --skip-tests        Skip 'cargo test' in Tier 1
  --cache-dir <DIR>   Toolchain cache directory (default: .cache/crorust-tools)
  --cold-cache        Use a fresh temporary toolchain cache dir to test cold acquisition
  --stage-dir <DIR>   Stage compiled dogfood artifacts into DIR (like CI)
  --clean             Clean target and intermediate caches before starting
  --keep-going        Continue subsequent legs even if one fails (default: fail-fast)
  --fail-fast         Halt on the first step failure [default]
  --log-dir <DIR>     Directory to write detailed step logs (default: .ci-logs/local/)
  -v, --verbose       Print all command outputs to terminal in addition to log files
  -h, --help          Show this help message

Examples:
  $(basename "$0") --doctor
  $(basename "$0") --tier 4 --platform web,android
  $(basename "$0") --skip-tier1
  $(basename "$0") --all
EOF
}

# ------------------------------------------------------------------------------
# Host & Toolchain Introspection
# ------------------------------------------------------------------------------
detect_host() {
    HOST_OS_RAW="$(uname -s)"
    HOST_ARCH_RAW="$(uname -m)"

    case "$HOST_OS_RAW" in
        Linux*)
            HOST_OS="linux"
            CLI_EXE_NAME="crorust"
            ;;
        Darwin*)
            HOST_OS="macos"
            CLI_EXE_NAME="crorust"
            ;;
        MINGW*|MSYS*|CYGWIN*)
            HOST_OS="windows"
            CLI_EXE_NAME="crorust.exe"
            ;;
        *)
            HOST_OS="unknown"
            CLI_EXE_NAME="crorust"
            ;;
    esac

    case "$HOST_ARCH_RAW" in
        x86_64|amd64) HOST_ARCH="x64" ;;
        aarch64|arm64) HOST_ARCH="arm64" ;;
        *) HOST_ARCH="$HOST_ARCH_RAW" ;;
    esac

    # Determine default host dogfood matrix legs (matches .github/workflows/ci.yml)
    # Target format: platform:arch:rust_target
    HOST_LEGS=()
    case "$HOST_OS" in
        linux)
            HOST_LEGS=(
                "linux:x64:x86_64-unknown-linux-gnu"
                "android:arm64:aarch64-linux-android"
                "windows:x64:x86_64-pc-windows-msvc"
                "web:x64:wasm32-unknown-unknown"
                "macos:arm64:aarch64-apple-darwin"
                "ios:arm64:aarch64-apple-ios"
            )
            ;;
        macos)
            HOST_LEGS=(
                "macos:arm64:aarch64-apple-darwin"
                "ios:arm64:aarch64-apple-ios"
                "android:arm64:aarch64-linux-android"
                "web:x64:wasm32-unknown-unknown"
                "linux:x64:x86_64-unknown-linux-gnu"
                "windows:x64:x86_64-pc-windows-msvc"
            )
            ;;
        windows)
            HOST_LEGS=(
                "windows:x64:x86_64-pc-windows-msvc"
                "android:arm64:aarch64-linux-android"
                "web:x64:wasm32-unknown-unknown"
                "linux:x64:x86_64-unknown-linux-gnu"
                "macos:arm64:aarch64-apple-darwin"
                "ios:arm64:aarch64-apple-ios"
            )
            ;;
        *)
            HOST_LEGS=()
            ;;
    esac
}

parse_template_toolchain() {
    local tc_file="${WORKSPACE_ROOT}/templates/crorust.ruxt/rust-toolchain.toml"
    if [ ! -f "$tc_file" ]; then
        log_error "Missing template toolchain file at $tc_file"
        exit 1
    fi

    PINNED_NIGHTLY="$(grep -E '^\s*channel\s*=' "$tc_file" | sed -E 's/.*"([^"]+)".*/\1/')"
    if [ -z "$PINNED_NIGHTLY" ]; then
        PINNED_NIGHTLY="nightly"
    fi

    # Extract targets array from rust-toolchain.toml
    REQUIRED_TARGETS=($(awk '/targets\s*=\s*\[/,/\]/' "$tc_file" | grep -o '"[^"]*"' | tr -d '"'))
}

check_single_tool() {
    local name="$1"
    local cmd="$2"
    local req="$3"
    local version=""
    if command -v "$cmd" >/dev/null 2>&1; then
        version="$("$cmd" --version 2>&1 | head -n 1 || true)"
        echo -e "  [${C_GREEN}PASS${C_RESET}] ${name} (${cmd}): ${C_DIM}${version}${C_RESET}"
        return 0
    else
        if [ "$req" = "true" ]; then
            echo -e "  [${C_RED}FAIL${C_RESET}] ${name} (${cmd}): NOT FOUND (Required)"
            return 1
        else
            echo -e "  [${C_YELLOW}WARN${C_RESET}] ${name} (${cmd}): NOT FOUND (Optional / Recommended)"
            return 0
        fi
    fi
}

run_doctor() {
    echo -e "${C_BOLD}================================================================================${C_RESET}"
    echo -e "${C_CYAN}${C_BOLD}CRORUST LOCAL CI PRE-FLIGHT DOCTOR${C_RESET}"
    echo -e "${C_BOLD}================================================================================${C_RESET}"
    echo -e "Host Workstation : ${C_BOLD}${HOST_OS} (${HOST_ARCH})${C_RESET}"
    echo -e "Workspace Root   : ${WORKSPACE_ROOT}"
    echo -e "Toolchain Cache  : ${CACHE_DIR}"
    echo -e "Pinned Nightly   : ${C_BOLD}${PINNED_NIGHTLY}${C_RESET} (from templates/crorust.ruxt/rust-toolchain.toml)"
    echo -e "--------------------------------------------------------------------------------"
    echo -e "${C_BOLD}Host Tools & Compilers:${C_RESET}"

    local all_good=true

    check_single_tool "Rustup Manager" "rustup" "true" || all_good=false
    check_single_tool "Cargo Package Manager" "cargo" "true" || all_good=false
    check_single_tool "Rust Compiler (Default)" "rustc" "true" || all_good=false
    check_single_tool "Clang C Compiler" "clang" "true" || all_good=false
    check_single_tool "LLD Linker" "lld" "true" || all_good=false
    check_single_tool "File Utility" "file" "true" || all_good=false
    check_single_tool "Unzip Archive Tool" "unzip" "true" || all_good=false
    check_single_tool "Trunk (Web Bundler)" "trunk" "false" || true
    check_single_tool "cargo-deny (Supply-Chain Check)" "cargo-deny" "false" || true
    check_single_tool "cargo-audit (RustSec Audit)" "cargo-audit" "false" || true
    check_single_tool "actionlint (Workflow Linter)" "actionlint" "false" || true
    if [ "$HOST_OS" = "linux" ]; then
        check_single_tool "Xvfb Headless Display" "xvfb-run" "false" || true
    fi

    # Python plistlib
    echo -n "  "
    if python3 -c "import plistlib" >/dev/null 2>&1; then
        echo -e "[${C_GREEN}PASS${C_RESET}] Python 3 plistlib module: Available"
    elif python -c "import plistlib" >/dev/null 2>&1; then
        echo -e "[${C_GREEN}PASS${C_RESET}] Python plistlib module: Available"
    else
        echo -e "[${C_YELLOW}WARN${C_RESET}] Python plistlib: NOT FOUND (Needed for macOS/iOS Info.plist checks)"
    fi

    echo -e "--------------------------------------------------------------------------------"
    echo -e "${C_BOLD}Pinned Toolchain & Target Cross Triples (${PINNED_NIGHTLY}):${C_RESET}"

    if command -v rustup >/dev/null 2>&1; then
        if rustup toolchain list | grep -F "$PINNED_NIGHTLY" >/dev/null 2>&1; then
            echo -e "  [${C_GREEN}PASS${C_RESET}] Pinned toolchain ${PINNED_NIGHTLY} is installed"
            local installed_targets
            installed_targets="$(rustup target list --toolchain "$PINNED_NIGHTLY" | grep '(installed)' | awk '{print $1}')"

            for target in "${REQUIRED_TARGETS[@]}"; do
                if echo "$installed_targets" | grep -F -x "$target" >/dev/null 2>&1; then
                    echo -e "    [${C_GREEN}OK${C_RESET}] Target: ${target}"
                else
                    echo -e "    [${C_RED}MISSING${C_RESET}] Target: ${target}"
                    all_good=false
                fi
            done
        else
            echo -e "  [${C_RED}FAIL${C_RESET}] Pinned toolchain ${PINNED_NIGHTLY} is NOT installed."
            all_good=false
        fi
    fi

    echo -e "--------------------------------------------------------------------------------"
    if [ "$all_good" = "true" ]; then
        echo -e "${C_GREEN}${C_BOLD}Doctor Verdict: System is ready for full CI Dogfood testing!${C_RESET}"
    else
        echo -e "${C_YELLOW}${C_BOLD}Doctor Verdict: Some prerequisites are missing.${C_RESET}"
        echo -e "Run '${C_BOLD}$(basename "$0") --fix-deps${C_RESET}' to automatically add missing targets."
    fi
    echo -e "================================================================================"
    if [ "$all_good" = "true" ]; then
        return 0
    else
        return 1
    fi
}

fix_dependencies() {
    log_info "Attempting automatic dependency remediation..."

    if ! command -v rustup >/dev/null 2>&1; then
        log_error "rustup is required to manage toolchains. Install from https://rustup.rs"
        return 1
    fi

    if ! rustup toolchain list | grep -F "$PINNED_NIGHTLY" >/dev/null 2>&1; then
        log_info "Installing pinned toolchain: ${PINNED_NIGHTLY}..."
        rustup toolchain install "$PINNED_NIGHTLY"
    fi

    local installed_targets
    installed_targets="$(rustup target list --toolchain "$PINNED_NIGHTLY" | grep '(installed)' | awk '{print $1}')"

    for target in "${REQUIRED_TARGETS[@]}"; do
        if ! echo "$installed_targets" | grep -F -x "$target" >/dev/null 2>&1; then
            log_info "Adding missing target ${target} to ${PINNED_NIGHTLY}..."
            rustup target add "$target" --toolchain "$PINNED_NIGHTLY"
        fi
    done

    # Check / install trunk if missing
    if ! command -v trunk >/dev/null 2>&1 && [ ! -x "$HOME/.cargo/bin/trunk" ]; then
        log_info "Trunk not found. Installing trunk for Web builds..."
        if [ "$HOST_OS" = "linux" ] && [ "$HOST_ARCH" = "x64" ]; then
            local trunk_url="https://github.com/trunk-rs/trunk/releases/download/v0.21.8/trunk-x86_64-unknown-linux-gnu.tar.gz"
            local trunk_sha256="cd9fb2822c9f0ae111737500c179226cb080241ac55002c1db7344aa51a97fec"
            local trunk_tmpdir
            trunk_tmpdir="$(mktemp -d)"
            local trunk_tar="${trunk_tmpdir}/trunk.tar.gz"
            curl -sSfL "$trunk_url" -o "$trunk_tar"
            echo "${trunk_sha256}  ${trunk_tar}" | sha256sum -c - || {
                rm -rf "$trunk_tmpdir"
                log_error "SHA-256 verification failed for trunk v0.21.8 tarball"
                return 1
            }
            mkdir -p "$HOME/.cargo/bin"
            tar -xzf "$trunk_tar" -C "$HOME/.cargo/bin"
            rm -rf "$trunk_tmpdir"
            log_pass "Trunk v0.21.8 installed into $HOME/.cargo/bin/trunk"
        else
            cargo install trunk --locked || true
        fi
    fi

    log_pass "Dependency remediation complete."
}

# ------------------------------------------------------------------------------
# Step Runner & Logger
# ------------------------------------------------------------------------------
run_step() {
    local tier_label="$1"
    local phase_name="$2"
    shift 2

    STEP_COUNTER=$((STEP_COUNTER + 1))
    local log_slug
    log_slug="$(echo "${phase_name}" | tr ' /:()' '____' | tr -s '_' | tr '[:upper:]' '[:lower:]')"
    local step_log="${RUN_LOG_DIR}/step_${STEP_COUNTER}_${log_slug}.log"
    mkdir -p "$RUN_LOG_DIR"

    echo -ne "  ${C_BOLD}${tier_label}${C_RESET} ${phase_name} ... "

    local step_start
    step_start=$(date +%s)
    local step_detail=""

    local exit_code=0
    if [ "$VERBOSE" = "true" ]; then
        echo ""
        set +e
        "$@" 2>&1 | tee "$step_log"
        exit_code=${PIPESTATUS[0]}
        set -e
    else
        set +e
        "$@" > "$step_log" 2>&1
        exit_code=$?
        set -e
    fi

    local step_end
    step_end=$(date +%s)
    local duration=$((step_end - step_start))
    local dur_formatted="${duration}s"

    if [ $exit_code -eq 0 ]; then
        echo -e "${C_GREEN}${C_BOLD}[PASS]${C_RESET} (${dur_formatted})"
        step_detail="Completed cleanly"
        SCORECARD_ENTRIES+=("${tier_label}|${phase_name}|PASS|${dur_formatted}|${step_detail}")
    else
        echo -e "${C_RED}${C_BOLD}[FAIL]${C_RESET} (${dur_formatted})"
        step_detail="Exit code $exit_code (see $(basename "$step_log"))"
        SCORECARD_ENTRIES+=("${tier_label}|${phase_name}|FAIL|${dur_formatted}|${step_detail}")
        OVERALL_SUCCESS=false

        log_error "Step failed: ${phase_name}"
        log_error "Log file: ${step_log}"
        echo -e "${C_RED}--- Tail of ${step_log} ---${C_RESET}"
        tail -n 25 "$step_log" >&2 || true
        echo -e "${C_RED}-----------------------------------${C_RESET}"

        if [ "$FAIL_FAST" = "true" ]; then
            log_error "Aborting immediately due to --fail-fast."
            return $exit_code
        fi
    fi

    return $exit_code
}

find_cached_windows_sdk() {
    local search_roots=(
        "${CACHE_DIR}/sysroots/Windows.sdk"
        "${WORKSPACE_ROOT}/.cache/crorust/sysroots/Windows.sdk"
        "${HOME}/.cache/crorust/sysroots/Windows.sdk"
    )
    local root candidate
    for root in "${search_roots[@]}"; do
        [ -d "$root" ] || continue
        for candidate in "$root"/*; do
            if [ -f "${candidate}/.complete" ] \
                && [ -d "${candidate}/crt/include" ] \
                && [ -d "${candidate}/sdk/include/ucrt" ] \
                && [ -d "${candidate}/sdk/include/um" ] \
                && [ -d "${candidate}/sdk/include/shared" ]; then
                echo "$candidate"
                return 0
            fi
        done
    done
    return 1
}

# ------------------------------------------------------------------------------
# TIER 1: Code Quality & Workspace Tests
# ------------------------------------------------------------------------------
run_tier1() {
    log_info "===================================================================="
    log_info "Tier 1: Code Quality & Multi-Host Workspace Tests"
    log_info "===================================================================="

    # CI Environment Variables
    export CARGO_TERM_COLOR="always"
    export RUST_BACKTRACE="1"
    export CARGO_INCREMENTAL="0"
    export CARGO_PROFILE_DEV_DEBUG="line-tables-only"
    export CARGO_PROFILE_TEST_DEBUG="line-tables-only"

    if [ "$SKIP_FMT" != "true" ]; then
        run_step "T1" "Code Formatting (cargo fmt --check)" \
            cargo fmt --all -- --check
    fi

    if [ "$SKIP_CLIPPY" != "true" ]; then
        run_step "T1" "Workspace Clippy Lints (-D warnings)" \
            cargo clippy --workspace --all-targets --all-features --locked -- -D warnings

        if [ "$HOST_OS" != "windows" ]; then
            if rustup target list --installed | grep -q "^x86_64-pc-windows-msvc$"; then
                local win_sdk=""
                if command -v clang-cl >/dev/null 2>&1 \
                    && command -v llvm-lib >/dev/null 2>&1 \
                    && win_sdk="$(find_cached_windows_sdk)"; then
                    local win_cflags="/imsvc ${win_sdk}/crt/include /imsvc ${win_sdk}/sdk/include/ucrt /imsvc ${win_sdk}/sdk/include/um /imsvc ${win_sdk}/sdk/include/shared"
                    if [ -f "${win_sdk}/.crorust_clang_vfs.yaml" ]; then
                        win_cflags="${win_cflags} -Xclang -ivfsoverlay -Xclang ${win_sdk}/.crorust_clang_vfs.yaml"
                    fi
                    run_step "T1" "Cross-Target Windows Clippy (Full Workspace)" \
                        env \
                        CC_x86_64_pc_windows_msvc=clang-cl \
                        AR_x86_64_pc_windows_msvc=llvm-lib \
                        CFLAGS_x86_64_pc_windows_msvc="$win_cflags" \
                        cargo clippy --workspace --all-targets --all-features --locked --target x86_64-pc-windows-msvc -- -D warnings
                else
                    log_warn "Full-workspace Windows Clippy requires clang-cl, llvm-lib, and a cached Windows.sdk sysroot; falling back to crorust-runtime-stub only."
                    run_step "T1" "Cross-Target Windows Clippy (crorust-runtime-stub)" \
                        cargo clippy -p crorust-runtime-stub --target x86_64-pc-windows-msvc --all-targets -- -D warnings
                fi
            elif rustup target list --installed | grep -q "^x86_64-pc-windows-gnu$"; then
                run_step "T1" "Cross-Target Windows Clippy (crorust-runtime-stub)" \
                    cargo clippy -p crorust-runtime-stub --target x86_64-pc-windows-gnu --all-targets -- -D warnings
            else
                log_warn "No Windows rustup target installed; skipping cross-target Windows Clippy check (run 'rustup target add x86_64-pc-windows-msvc')."
            fi
        fi
    fi

    if [ "$SKIP_TESTS" != "true" ]; then
        run_step "T1" "Workspace Unit & Integration Tests" \
            cargo test --workspace --all-features --locked --no-fail-fast
    fi

    run_step "T1" "Verify committed template.tar.zst matches templates/minimal" \
        bash "${WORKSPACE_ROOT}/scripts/verify-template-archive.sh"

    run_step "T1" "Verify documentation mirrors are in sync" \
        bash "${WORKSPACE_ROOT}/scripts/verify-docs-sync.sh"

    run_step "T1" "Verify local markdown links and anchors" \
        python3 "${WORKSPACE_ROOT}/scripts/verify-doc-links.py"

    run_step "T1" "Verify Agent Skills spec & CLI parity" \
        python3 "${WORKSPACE_ROOT}/scripts/verify-agent-skills.py"

    run_step "T1" "Run Agent Skills validator unit tests" \
        python3 -m unittest "${WORKSPACE_ROOT}/scripts/tests/test_verify_agent_skills.py"

    run_step "T1" "Verify AppImage runtime stubs" \
        bash "${WORKSPACE_ROOT}/scripts/verify-appimage-runtimes.sh"

    run_step "T1" "Verify workspace invariants" \
        python3 "${WORKSPACE_ROOT}/scripts/verify-workspace-invariants.py"

    run_step "T1" "Unit-test CI helper scripts (unittest discover)" \
        python3 -m unittest discover -s "${WORKSPACE_ROOT}/scripts/tests" -v

    run_step "T1" "Verify SEO & llms.txt consistency" \
        python3 "${WORKSPACE_ROOT}/scripts/verify-seo.py"

    run_step "T1" "Validate GitHub Actions workflow YAML & action inputs" \
        python3 - <<'PY'
import glob, sys, yaml

errors = []
for path in sorted(glob.glob(".github/workflows/*.yml")):
    with open(path, "r", encoding="utf-8") as f:
        doc = yaml.safe_load(f)
    jobs = (doc or {}).get("jobs", {})
    for job_id, job in jobs.items():
        for step in (job or {}).get("steps", []):
            uses = (step or {}).get("uses", "")
            if uses.startswith("EmbarkStudios/cargo-deny-action"):
                args = str((step.get("with") or {}).get("arguments", ""))
                if "check" in args.split():
                    errors.append(f"{path} job '{job_id}': cargo-deny-action 'arguments' must not include 'check' (command defaults to 'check')")
if errors:
    for e in errors:
        print(f"FAIL: {e}", file=sys.stderr)
    sys.exit(1)
print("OK: GitHub Actions workflow YAML & cargo-deny-action inputs validated")
PY

    if command -v actionlint >/dev/null 2>&1; then
        run_step "T1" "Lint GitHub Actions workflows (actionlint)" \
            actionlint "${WORKSPACE_ROOT}"/.github/workflows/*.yml
    else
        log_warn "actionlint not installed; skipping deep GitHub Actions expression lint."
    fi

    run_step "T1" "Verify RUST_NIGHTLY parity with templates/{crorust.ruxt,gpui}/rust-toolchain.toml" \
        bash -c '
            set -euo pipefail
            for tc in templates/crorust.ruxt/rust-toolchain.toml templates/gpui/rust-toolchain.toml; do
                PINNED="$(grep -E "^channel[[:space:]]*=" "$tc" | sed -E "s/.*\"([^\"]+)\".*/\1/")"
                for wf in .github/workflows/ci.yml .github/workflows/nightly-matrix.yml; do
                    WF_NIGHTLY="$(grep -E "^  RUST_NIGHTLY:" "$wf" | sed -E "s/.*RUST_NIGHTLY:[[:space:]]*([^[:space:]#]+).*/\1/")"
                    if [[ "$PINNED" != "$WF_NIGHTLY" ]]; then
                        echo "FAIL: $wf RUST_NIGHTLY ($WF_NIGHTLY) != $tc ($PINNED)" >&2
                        exit 1
                    fi
                done
            done
            echo "OK: RUST_NIGHTLY parity verified across ci.yml, nightly-matrix.yml, crorust.ruxt, and gpui ($PINNED)"
        '

    run_step "T1" "Verify crates.io package includes template.tar.zst and all 7 template manifests" \
        bash -c '
            set -euo pipefail
            PKG_LIST="$(cargo package --list --allow-dirty -p crorust)"
            echo "$PKG_LIST" | grep -qx "assets/template.tar.zst"
            for id in bevy dioxus gpui iced minimal showcase slint; do
                echo "$PKG_LIST" | grep -qx "assets/template_manifests/${id}.toml"
            done
        '

    run_step "T1" "Verify Cargo.lock hygiene (zero EOL / forbidden crates)" \
        python3 - <<'PY'
import glob, sys, tomllib
lockfiles = ["Cargo.lock", "fuzz/Cargo.lock", *sorted(glob.glob("templates/*/Cargo.lock"))]
forbidden_names = {
    "apple-codesign", "apple-dmg", "x509-certificate", "app-store-connect",
    "fatfs", "gpt", "md5", "rsa",
}
forbidden_prefixes = ("aws-sdk-",)
forbidden_major_minor = {
    "reqwest": ("0.11.",),
    "hyper": ("0.14.",),
    "ring": ("0.16.",),
    "rustls": ("0.20.", "0.21."),
}
total_pkgs = 0
violations = []
for lf in lockfiles:
    with open(lf, "rb") as f:
        lock = tomllib.load(f)
    pkgs = [(p["name"], p["version"]) for p in lock.get("package", [])]
    total_pkgs += len(pkgs)
    for name, ver in pkgs:
        if name in forbidden_names or name.startswith(forbidden_prefixes):
            violations.append(f"{lf}: {name} {ver}")
        for prefix in forbidden_major_minor.get(name, ()):
            if ver.startswith(prefix):
                violations.append(f"{lf}: {name} {ver}")
if violations:
    print("FAIL: Forbidden/EOL crates found in lockfiles:", file=sys.stderr)
    for v in sorted(set(violations)):
        print(f"  - {v}", file=sys.stderr)
    sys.exit(1)
print(f"OK: Lockfile hygiene verified ({len(lockfiles)} lockfiles, {total_pkgs} package entries, 0 violations)")
PY

    run_step "T1" "Verify workspace publish metadata (cargo publish --dry-run)" \
        bash -c "set -euo pipefail; rm -rf '${WORKSPACE_ROOT}/.cache/target/publish-verify'; CARGO_TARGET_DIR='${WORKSPACE_ROOT}/.cache/target/publish-verify' cargo publish --workspace --dry-run --locked --allow-dirty"

    run_step "T1" "Clippy --workspace --all-targets (default features)" \
        cargo clippy --workspace --all-targets --locked -- -D warnings

    run_step "T1" "crorust-common feature-subset tests" \
        bash -c 'set -euo pipefail; cargo test -p crorust-common --no-default-features --features tar,lock --locked; cargo test -p crorust-common --no-default-features --features archive,crypto,elf --locked; cargo test -p crorust-common --no-default-features --features serde --locked'

    run_step "T1" "Clippy --no-default-features (crorust, crorust-common, crorust-windows)" \
        cargo clippy -p crorust -p crorust-common -p crorust-windows --no-default-features --locked -- -D warnings

    run_step "T1" "Rustdoc --all-features (-D broken_intra_doc_links)" \
        env RUSTDOCFLAGS="--html-in-header docs/mermaid-header.html -D warnings -D rustdoc::broken_intra_doc_links" \
        cargo doc --workspace --no-deps --all-features --locked

    run_step "T1" "Rustdoc --no-default-features (-D broken_intra_doc_links)" \
        env RUSTDOCFLAGS="--html-in-header docs/mermaid-header.html -D warnings -D rustdoc::broken_intra_doc_links" \
        cargo doc -p crorust --no-deps --no-default-features --locked

    run_step "T1" "Check fuzz crate (fuzz/Cargo.toml)" \
        cargo check --manifest-path "${WORKSPACE_ROOT}/fuzz/Cargo.toml" --locked

    if command -v cargo-deny >/dev/null 2>&1; then
        run_step "T1" "Supply-chain license & advisory check (cargo-deny)" \
            cargo deny --all-features check
    else
        log_error "cargo-deny is required for Tier 1 CI parity. Install with: cargo install --locked cargo-deny"
        return 1
    fi

    if command -v cargo-audit >/dev/null 2>&1; then
        run_step "T1" "Security advisory audit (cargo-audit across all lockfiles)" \
            bash -c '
                set -euo pipefail
                for lockfile in Cargo.lock fuzz/Cargo.lock templates/*/Cargo.lock; do
                    extra_flags=()
                    case "$lockfile" in
                        # Upstream-pinned transitive advisories with no semver-compatible fix in dioxus 0.7 / iced 0.14 yet:
                        templates/dioxus/Cargo.lock)
                            extra_flags=(--ignore RUSTSEC-2024-0429 --ignore RUSTSEC-2026-0097 --ignore RUSTSEC-2026-0717)
                            ;;
                        templates/iced/Cargo.lock)
                            extra_flags=(--ignore RUSTSEC-2026-0253)
                            ;;
                    esac
                    cargo audit --deny unsound --deny yanked "${extra_flags[@]}" -f "$lockfile"
                done
            '
    else
        log_error "cargo-audit is required for Tier 1 CI parity. Install with: cargo install --locked cargo-audit"
        return 1
    fi

    if command -v rustup >/dev/null 2>&1 && rustup toolchain list | grep -q "^1\.92"; then
        run_step "T1" "MSRV 1.92 workspace check" \
            cargo +1.92 check --workspace --all-targets --all-features --locked
    else
        log_warn "Rust 1.92 toolchain not installed; skipping MSRV 1.92 check (run 'rustup toolchain install 1.92')."
    fi

    if command -v nix >/dev/null 2>&1; then
        run_step "T1" "Nix flake & legacy expression check" \
            bash -c '
                set -euo pipefail
                nix flake check --no-build --all-systems
                nix-instantiate --parse shell.nix default.nix nix/package.nix nix/wrapper.nix >/dev/null
            '
    else
        log_warn "nix not installed; skipping Nix flake check."
    fi
}

# ------------------------------------------------------------------------------
# TIER 2: Fast CLI Binary Staging
# ------------------------------------------------------------------------------
run_tier2() {
    log_info "===================================================================="
    log_info "Tier 2: Fast CLI Binary Staging (crorust release build)"
    log_info "===================================================================="

    local target_dir="${CARGO_TARGET_DIR:-}"
    if [ -z "$target_dir" ]; then
        if [ -d "${WORKSPACE_ROOT}/.cache/target" ]; then
            target_dir="${WORKSPACE_ROOT}/.cache/target"
        else
            target_dir="${WORKSPACE_ROOT}/target"
        fi
    fi

    run_step "T2" "Compile crorust CLI in release mode" \
        cargo build --release --locked -p crorust

    run_step "T2" "Stage and strip CLI binary" \
        bash -c "
            mkdir -p '${WORKSPACE_ROOT}/bin' &&
            if [ -f '${target_dir}/release/${CLI_EXE_NAME}' ]; then
                SRC='${target_dir}/release/${CLI_EXE_NAME}'
            elif [ -f '${WORKSPACE_ROOT}/.cache/target/release/${CLI_EXE_NAME}' ]; then
                SRC='${WORKSPACE_ROOT}/.cache/target/release/${CLI_EXE_NAME}'
            else
                SRC='${WORKSPACE_ROOT}/target/release/${CLI_EXE_NAME}'
            fi &&
            cp \"\$SRC\" '${WORKSPACE_ROOT}/bin/${CLI_EXE_NAME}' &&
            if command -v strip >/dev/null 2>&1; then
                strip '${WORKSPACE_ROOT}/bin/${CLI_EXE_NAME}' 2>/dev/null || true
            elif command -v llvm-strip >/dev/null 2>&1; then
                llvm-strip '${WORKSPACE_ROOT}/bin/${CLI_EXE_NAME}' 2>/dev/null || true
            fi
        "

    local staged_bin="${WORKSPACE_ROOT}/bin/${CLI_EXE_NAME}"
    run_step "T2" "Verify CLI execution (--version)" \
        "$staged_bin" --version

    run_step "T2" "Verify CLI system diagnostics (i)" \
        "$staged_bin" i
}

# ------------------------------------------------------------------------------
# TIER 3: Scaffolding E2E Smoke Test
# ------------------------------------------------------------------------------
run_tier3() {
    log_info "===================================================================="
    log_info "Tier 3: Scaffolding E2E Smoke Test (template init -> check)"
    log_info "===================================================================="

    local staged_bin="${WORKSPACE_ROOT}/bin/${CLI_EXE_NAME}"
    if [ ! -x "$staged_bin" ]; then
        log_error "Staged CLI not found at $staged_bin. Run Tier 2 first."
        return 1
    fi

    run_step "T3" "Inspect template metadata (template info)" \
        "$staged_bin" template info

    local sandbox
    sandbox=$(mktemp -d "${TMPDIR:-/tmp}/crorust-e2e-XXXXXX")
    register_cleanup_dir "$sandbox"
    local app_dir="${sandbox}/smoke_test_app"

    run_step "T3" "Scaffold application with template init" \
        "$staged_bin" template init "$app_dir"

    run_step "T3" "Verify template identifier macro substitutions" \
        bash -c "
            grep -q 'name = \"smoke-test-app\"' '${app_dir}/Cargo.toml' &&
            grep -q 'package = \"smoke-test-app\"' '${app_dir}/manifest.toml' &&
            grep -q 'name = \"smoke_test_app\"' '${app_dir}/manifest.toml' &&
            grep -q 'label = \"Smoke Test App\"' '${app_dir}/manifest.toml' &&
            grep -q 'package com.example.smoke_test_app' '${app_dir}/kotlin/MainActivity.kt' &&
            grep -q 'System.loadLibrary(\"smoke_test_app\")' '${app_dir}/kotlin/MainActivity.kt'
        "

    run_step "T3" "Compile scaffolded app (cargo check --locked)" \
        bash -c "cd '${app_dir}' && cargo check --locked"

    run_step "T3" "Reference template self-check (template check)" \
        "$staged_bin" template check

    # Smoke-test all remaining templates (matching scaffolding-smoke-test/action.yml)
    for tmpl_toml in "${WORKSPACE_ROOT}"/templates/*/template.toml; do
        [ -f "$tmpl_toml" ] || continue
        local tmpl_id tmpl_tc
        read -r tmpl_id tmpl_tc < <(python3 -c 'import sys, tomllib; t=tomllib.load(open(sys.argv[1],"rb"))["template"]; print(t["id"], t.get("rust_toolchain","stable"))' "$tmpl_toml")
        tmpl_tc="${tmpl_tc%$'\r'}"
        [ "$tmpl_id" = "minimal" ] && continue

        run_step "T3" "Inspect template metadata (${tmpl_id})" \
            "$staged_bin" template info --template "$tmpl_id"

        local tmpl_app="${sandbox}/${tmpl_id}_smoke_app"
        run_step "T3" "Scaffold & verify template (${tmpl_id})" \
            bash -c '
                set -euo pipefail
                rm -rf "$1"
                "$2" template init "$1" --template "$3"
                test ! -f "$1/template.toml"
                grep -q "name = \"${3}-smoke-app\"" "$1/Cargo.toml"
                grep -q "package = \"${3}-smoke-app\"" "$1/manifest.toml"
            ' _ "$tmpl_app" "$staged_bin" "$tmpl_id"

        if [ "$tmpl_tc" = "stable" ]; then
            run_step "T3" "Compile & self-check template (${tmpl_id})" \
                bash -c '
                    set -euo pipefail
                    (cd "$1" && cargo check --locked)
                    "$2" template check --template "$3"
                ' _ "$tmpl_app" "$staged_bin" "$tmpl_id"
        elif [ "$tmpl_tc" = "nightly" ]; then
            if [ -f "${tmpl_app}/rust-toolchain.toml" ] && rustup toolchain list | grep -q "nightly"; then
                run_step "T3" "Compile & self-check nightly template (${tmpl_id})" \
                    bash -c '
                        set -euo pipefail
                        (cd "$1" && cargo check --locked)
                        "$2" template check --template "$3"
                    ' _ "$tmpl_app" "$staged_bin" "$tmpl_id"
            else
                log_warn "Skipping nightly cargo check for ${tmpl_id} (nightly toolchain not installed)."
            fi
        fi
        rm -rf "$tmpl_app"
    done
}

# ------------------------------------------------------------------------------
# TIER 4: Cross-Platform Matrix Dogfooding & Deep Inspection
# ------------------------------------------------------------------------------
verify_artifact() {
    local platform="$1"
    local arch="$2"
    local template_dir="${WORKSPACE_ROOT}/templates/crorust.ruxt"

    case "$platform" in
        linux)
            local appdir apprun_type app_bin
            appdir=$(find "$template_dir" -type d -name "*AppDir" -print -quit 2>/dev/null)
            test -n "$appdir" && test -d "$appdir" || { echo "AppDir directory missing"; return 1; }
            test -f "$appdir/AppRun" || { echo "AppRun missing in $appdir"; ls -la "$appdir"; return 1; }
            chmod +x "$appdir/AppRun" || true
            apprun_type=$(file -L "$appdir/AppRun")
            if echo "$apprun_type" | grep -qE "ELF 64-bit"; then
                echo "AppRun points directly to an ELF 64-bit binary."
            else
                echo "$apprun_type" | grep -qE "POSIX shell script|shell script" || {
                    echo "AppRun is neither ELF 64-bit nor shell wrapper: $apprun_type"
                    return 1
                }
                app_bin=$(basename "$appdir" .AppDir)
                test -f "$appdir/$app_bin" || {
                    echo "Expected ELF binary '$app_bin' missing in $appdir"
                    ls -la "$appdir"
                    return 1
                }
                file -L "$appdir/$app_bin" | grep -E "ELF 64-bit" || {
                    echo "Binary $appdir/$app_bin is not ELF 64-bit"
                    return 1
                }
                grep -q "$app_bin" "$appdir/AppRun" || {
                    echo "AppRun wrapper does not reference $app_bin"
                    return 1
                }
            fi

            if [ "$HOST_OS" = "linux" ] && command -v xvfb-run >/dev/null 2>&1; then
                LIBGL_ALWAYS_SOFTWARE=1 MESA_LOADER_DRIVER_OVERRIDE=llvmpipe \
                    timeout 2s xvfb-run -a -s "-screen 0 1024x768x24 +extension GLX" "$appdir/AppRun" || [ $? -eq 124 ] || {
                        echo "AppRun failed headless execution test"; return 1;
                    }
            fi
            ;;
        macos)
            local app_bundle
            app_bundle=$(find "$template_dir" -type d -path "*/macos/*" -name "*.app" -print -quit 2>/dev/null)
            test -n "$app_bundle" && test -d "$app_bundle" || { echo "macOS .app bundle missing"; return 1; }
            local plist="$app_bundle/Contents/Info.plist"
            test -f "$plist" || { echo "Info.plist missing in $app_bundle"; return 1; }
            python3 -c "import plistlib; p = plistlib.load(open('$plist', 'rb')); assert 'CFBundleIdentifier' in p" || {
                echo "Info.plist invalid or missing CFBundleIdentifier"; return 1;
            }
            file "$app_bundle/Contents/MacOS/"* | grep -E "Mach-O 64-bit" || { echo "Missing Mach-O 64-bit binary"; return 1; }
            ;;
        ios)
            local ios_app
            ios_app=$(find "$template_dir" -type d -path "*/ios/*" -name "*.app" -print -quit 2>/dev/null)
            test -n "$ios_app" && test -d "$ios_app" || { echo "iOS .app bundle missing"; return 1; }
            local plist="$ios_app/Info.plist"
            test -f "$plist" || { echo "Info.plist missing in $ios_app"; return 1; }
            python3 -c "import plistlib; p = plistlib.load(open('$plist', 'rb')); assert 'CFBundleIdentifier' in p" || {
                echo "iOS Info.plist invalid or missing CFBundleIdentifier"; return 1;
            }
            file "$ios_app/"* | grep -E "Mach-O 64-bit" || { echo "Missing iOS Mach-O 64-bit binary"; return 1; }
            ;;
        android)
            local apk_file
            apk_file=$(find "$template_dir" -type f -name "*.apk" -print -quit 2>/dev/null)
            test -n "$apk_file" && test -f "$apk_file" || { echo "Android APK missing"; return 1; }
            local size
            size=$(stat -c%s "$apk_file" 2>/dev/null || stat -f%z "$apk_file")
            test "$size" -gt 500000 || { echo "APK size $size bytes is suspiciously small (<500KB)"; return 1; }
            unzip -tq "$apk_file" || { echo "APK ZIP integrity test failed"; return 1; }
            unzip -l "$apk_file" | grep -E "classes\.dex" >/dev/null || { echo "classes.dex missing from APK"; return 1; }
            unzip -l "$apk_file" | grep -E "AndroidManifest\.xml" >/dev/null || { echo "AndroidManifest.xml missing from APK"; return 1; }
            unzip -l "$apk_file" | grep -E "resources\.arsc" >/dev/null || { echo "resources.arsc missing from APK"; return 1; }
            ;;
        windows)
            local win_exe
            win_exe=$(find "$template_dir" -type f -path "*/windows/*" -name "*.exe" -print -quit 2>/dev/null)
            test -n "$win_exe" && test -f "$win_exe" || { echo "Windows executable missing"; return 1; }
            local size
            size=$(stat -c%s "$win_exe" 2>/dev/null || stat -f%z "$win_exe")
            test "$size" -gt 100000 || { echo "Windows binary size $size bytes is suspiciously small (<100KB)"; return 1; }
            file "$win_exe" | grep -E "(PE32\+|MS Windows)" || { echo "Binary is not PE32+ executable"; return 1; }
            ;;
        web)
            local dist_dir="$template_dir/.cache/web-static/dist"
            test -d "$dist_dir" || { echo "Web dist directory missing at $dist_dir"; return 1; }
            test -f "$dist_dir/index.html" || { echo "index.html missing in $dist_dir"; return 1; }
            local wasm_file
            wasm_file=$(find "$dist_dir" -maxdepth 2 -type f -name "*.wasm" -print -quit 2>/dev/null)
            test -n "$wasm_file" && test -f "$wasm_file" || { echo "WASM binary missing in $dist_dir"; return 1; }
            if [ -x "${WORKSPACE_ROOT}/scripts/verify-containers/verify_web.sh" ]; then
                bash "${WORKSPACE_ROOT}/scripts/verify-containers/verify_web.sh" "$dist_dir"
            fi
            ;;
    esac
    # Run matching container verification scripts when host tools are available.
    if [ "$platform" = "linux" ] && [ -x "${WORKSPACE_ROOT}/scripts/verify-containers/verify_appimage.sh" ]; then
        local appimage_file
        appimage_file=$(find "$template_dir" -type f -name "*.AppImage" -print -quit 2>/dev/null || true)
        if [ -n "$appimage_file" ] && command -v xvfb-run >/dev/null 2>&1; then
            bash "${WORKSPACE_ROOT}/scripts/verify-containers/verify_appimage.sh" "$appimage_file"
        elif [ -z "$appimage_file" ]; then
            log_warn "Skipping verify_appimage.sh: no .AppImage artifact found"
        else
            log_warn "Skipping verify_appimage.sh: xvfb-run not installed on host"
        fi
    elif [ "$platform" = "android" ] && [ -x "${WORKSPACE_ROOT}/scripts/verify-containers/verify_android.sh" ]; then
        if command -v apksigner >/dev/null 2>&1 || command -v aapt2 >/dev/null 2>&1; then
            bash "${WORKSPACE_ROOT}/scripts/verify-containers/verify_android.sh" "$template_dir"
        else
            log_warn "Skipping verify_android.sh: apksigner/aapt2 not installed on host"
        fi
    elif { [ "$platform" = "macos" ] || [ "$platform" = "ios" ]; } && [ -x "${WORKSPACE_ROOT}/scripts/verify-containers/verify_apple.sh" ]; then
        if [ "$HOST_OS" = "macos" ] && command -v codesign >/dev/null 2>&1; then
            bash "${WORKSPACE_ROOT}/scripts/verify-containers/verify_apple.sh" "$template_dir"
        else
            log_warn "Skipping verify_apple.sh: requires macOS host with codesign"
        fi
    elif [ "$platform" = "windows" ] && [ -f "${WORKSPACE_ROOT}/scripts/verify-containers/verify_msix.ps1" ]; then
        if [ "$HOST_OS" = "windows" ] && command -v pwsh >/dev/null 2>&1; then
            pwsh -File "${WORKSPACE_ROOT}/scripts/verify-containers/verify_msix.ps1" "$template_dir"
        else
            log_warn "Skipping verify_msix.ps1: requires Windows host with pwsh"
        fi
    fi
}

stage_dogfood_artifact() {
    local platform="$1"
    local arch="$2"
    [ -n "$STAGE_DIR" ] || return 0
    mkdir -p "$STAGE_DIR"
    local template_dir="${WORKSPACE_ROOT}/templates/crorust.ruxt"

    case "$platform" in
        android)
            find "$template_dir" -type f -name "*.apk" -exec cp {} "${STAGE_DIR}/ruxt-android-${arch}.apk" \;
            ;;
        web)
            local web_dist="$template_dir/.cache/web-static/dist"
            if [ -d "$web_dist" ]; then
                cp -r "$web_dist" "${STAGE_DIR}/ruxt-web-${arch}"
            fi
            ;;
        windows)
            find "$template_dir" -type f -path "*/windows/*" -name "*.exe" -exec cp {} "${STAGE_DIR}/ruxt-windows-${arch}.exe" \;
            find "$template_dir" -type f -path "*/windows/*" -name "*.msix" -exec cp {} "${STAGE_DIR}/ruxt-windows-${arch}.msix" \; 2>/dev/null || true
            ;;
        macos|ios)
            local app_bundle
            app_bundle=$(find "$template_dir" -type d -path "*/$platform/*" -name "*.app" -print -quit 2>/dev/null)
            if [ -n "$app_bundle" ]; then
                cp -r "$app_bundle" "${STAGE_DIR}/ruxt-${platform}-${arch}.app"
            fi
            ;;
        linux)
            local appdir
            appdir=$(find "$template_dir" -type d -name "*AppDir" -print -quit 2>/dev/null)
            if [ -n "$appdir" ]; then
                cp -r "$appdir" "${STAGE_DIR}/ruxt-linux-${arch}.AppDir"
            fi
            find "$template_dir" -type f -name "*.AppImage" -exec cp {} "${STAGE_DIR}/ruxt-linux-${arch}.AppImage" \; 2>/dev/null || true
            ;;
    esac
}

check_xwin_crates_io_not_yanked() {
    local req
    req=$(grep -E 'pub const XWIN_VERSION_REQ' "${WORKSPACE_ROOT}/crates/crorust/src/download/xwin.rs" | sed -E 's/.*"([^"]+)".*/\1/')
    if [ -z "$req" ]; then
        log_warn "Could not extract XWIN_VERSION_REQ from xwin.rs"
        return 0
    fi
    local stripped="${req#^}"
    if command -v curl >/dev/null 2>&1 && command -v python3 >/dev/null 2>&1; then
        curl -fsSL -H "User-Agent: crorust-local-ci" https://crates.io/api/v1/crates/xwin | python3 -c "
import sys, json
req = sys.argv[1]
major_minor = '.'.join(req.split('.')[:2])
data = json.load(sys.stdin)
matching = [v for v in data['versions'] if not v['yanked'] and v['num'].startswith(major_minor + '.')]
if not matching:
    print(f'ERROR: No non-yanked xwin version matches ^{req}', file=sys.stderr)
    sys.exit(1)
print(f'Verified xwin ^{req} resolves to non-yanked version {matching[0][\"num\"]}')
" "$stripped"
    fi
}

run_tier4() {
    log_info "===================================================================="
    log_info "Tier 4: Multi-Host Cross-Platform Matrix Dogfooding"
    log_info "===================================================================="

    local staged_bin="${WORKSPACE_ROOT}/bin/${CLI_EXE_NAME}"
    if [ ! -x "$staged_bin" ]; then
        log_error "Staged CLI not found at $staged_bin. Run Tier 2 first."
        return 1
    fi

    # Determine legs to execute
    local legs_to_run=()
    if [ ${#SELECTED_PLATFORMS[@]} -eq 0 ]; then
        legs_to_run=("${HOST_LEGS[@]}")
    else
        for leg in "${HOST_LEGS[@]}"; do
            local p="$(echo "$leg" | cut -d: -f1)"
            for sel in "${SELECTED_PLATFORMS[@]}"; do
                if [ "$p" = "$sel" ]; then
                    legs_to_run+=("$leg")
                    break
                fi
            done
        done
    fi

    if [ ${#legs_to_run[@]} -eq 0 ]; then
        log_warn "No matching target legs found for current host (${HOST_OS}) with filters: ${SELECTED_PLATFORMS[*]}"
        return 0
    fi

    for leg in "${legs_to_run[@]}"; do
        local platform="$(echo "$leg" | cut -d: -f1)"
        local arch="$(echo "$leg" | cut -d: -f2)"
        local rust_target="$(echo "$leg" | cut -d: -f3)"

        log_info "--------------------------------------------------------"
        log_info "Dogfood Target Leg: ${platform} (${arch}) -> ${rust_target}"
        log_info "--------------------------------------------------------"

        if [ "$platform" = "windows" ]; then
            run_step "T4" "Verify xwin version constraint on crates.io" \
                check_xwin_crates_io_not_yanked
        fi

        # Pre-diagnostics check
        run_step "T4" "Toolchain check (${platform})" \
            "$staged_bin" i --project templates/crorust.ruxt --cache-dir "$CACHE_DIR"

        # Build Leg
        local extra_build_flags=()
        if [ "$platform" = "android" ] || [ "$platform" = "windows" ] || [ "$platform" = "macos" ] || [ "$platform" = "ios" ]; then
            extra_build_flags+=(--allow-debug-signing)
        fi
        run_step "T4" "Build templates/crorust.ruxt (${platform}-${arch})" \
            "$staged_bin" build \
                --project templates/crorust.ruxt \
                --platform "$platform" \
                --arch "$arch" \
                --cache-dir "$CACHE_DIR" \
                --release \
                "${extra_build_flags[@]}" \
                --verbose

        # Deep Inspection
        run_step "T4" "Deep artifact inspection (${platform})" \
            verify_artifact "$platform" "$arch"

        # Secondary distribution formats matching CI (Android AAB, Windows MSIX)
        if [ "$platform" = "android" ]; then
            run_step "T4" "Package secondary format (android-${arch} --format aab)" \
                "$staged_bin" build \
                    --project templates/crorust.ruxt \
                    --platform "$platform" \
                    --arch "$arch" \
                    --format aab \
                    --cache-dir "$CACHE_DIR" \
                    --release \
                    "${extra_build_flags[@]}" \
                    --verbose
        elif [ "$platform" = "windows" ]; then
            run_step "T4" "Package secondary format (windows-${arch} --format msix)" \
                "$staged_bin" build \
                    --project templates/crorust.ruxt \
                    --platform "$platform" \
                    --arch "$arch" \
                    --format msix \
                    --cache-dir "$CACHE_DIR" \
                    --release \
                    "${extra_build_flags[@]}" \
                    --verbose
        fi

        # Optional Staging
        stage_dogfood_artifact "$platform" "$arch"
    done
}

# ------------------------------------------------------------------------------
# TIER 5: Local Diagnostics Scorecard Summary
# ------------------------------------------------------------------------------
render_tier5_scorecard() {
    local end_time_total=$(date +%s)
    local total_elapsed=$((end_time_total - START_TIME_TOTAL))
    local total_minutes=$((total_elapsed / 60))
    local total_seconds=$((total_elapsed % 60))

    echo ""
    echo -e "${C_BOLD}================================================================================${C_RESET}"
    echo -e "${C_CYAN}${C_BOLD}CRORUST LOCAL CI VERIFICATION SCORECARD${C_RESET}"
    echo -e "${C_BOLD}================================================================================${C_RESET}"
    echo -e "Host Platform : ${HOST_OS} (${HOST_ARCH}) | Pinned Nightly: ${PINNED_NIGHTLY}"
    echo -e "Toolchain Dir : ${CACHE_DIR}"
    echo -e "Logs Written  : ${RUN_LOG_DIR}"
    echo -e "--------------------------------------------------------------------------------"
    printf "%-5s %-42s %-8s %-10s %s\n" "TIER" "PHASE / STEP" "STATUS" "DURATION" "DETAILS"
    echo -e "--------------------------------------------------------------------------------"

    local pass_count=0
    local fail_count=0

    for entry in "${SCORECARD_ENTRIES[@]}"; do
        IFS='|' read -r tier phase status dur details <<< "$entry"
        local status_str
        if [ "$status" = "PASS" ]; then
            status_str="${C_GREEN}[PASS]${C_RESET}"
            pass_count=$((pass_count + 1))
        else
            status_str="${C_RED}[FAIL]${C_RESET}"
            fail_count=$((fail_count + 1))
        fi
        printf "%-5s %-42s %-17b %-10s %s\n" "$tier" "${phase:0:41}" "$status_str" "$dur" "$details"
    done

    echo -e "--------------------------------------------------------------------------------"
    local total_steps=$((pass_count + fail_count))
    if [ "$fail_count" -eq 0 ] && [ "$total_steps" -gt 0 ]; then
        echo -e "${C_GREEN}${C_BOLD}TOTAL RESULT: SUCCESS (${pass_count}/${total_steps} passed in ${total_minutes}m ${total_seconds}s)${C_RESET}"
    else
        echo -e "${C_RED}${C_BOLD}TOTAL RESULT: FAILED (${fail_count}/${total_steps} failed in ${total_minutes}m ${total_seconds}s)${C_RESET}"
    fi
    echo -e "${C_BOLD}================================================================================${C_RESET}"
}

# ------------------------------------------------------------------------------
# Main Argument Parsing & Dispatch
# ------------------------------------------------------------------------------
detect_host
parse_template_toolchain

while [[ $# -gt 0 ]]; do
    case "$1" in
        --doctor)
            DOCTOR_MODE=true
            shift
            ;;
        --fix-deps)
            FIX_DEPS=true
            shift
            ;;
        --all)
            RUN_TIER1=true
            RUN_TIER2=true
            RUN_TIER3=true
            RUN_TIER4=true
            shift
            ;;
        --tier)
            if [ "$CUSTOM_TIERS" = "false" ]; then
                RUN_TIER1=false
                RUN_TIER2=false
                RUN_TIER3=false
                RUN_TIER4=false
                CUSTOM_TIERS=true
            fi
            case "$2" in
                1) RUN_TIER1=true ;;
                2) RUN_TIER2=true ;;
                3) RUN_TIER3=true ;;
                4) RUN_TIER4=true ;;
                *) log_error "Invalid tier '$2'. Must be 1, 2, 3, or 4."; exit 1 ;;
            esac
            shift 2
            ;;
        --platform)
            IFS=',' read -r -a p_list <<< "$2"
            for p in "${p_list[@]}"; do
                SELECTED_PLATFORMS+=("$p")
            done
            shift 2
            ;;
        --skip-tier1)
            RUN_TIER1=false
            shift
            ;;
        --skip-fmt)
            SKIP_FMT=true
            shift
            ;;
        --skip-clippy)
            SKIP_CLIPPY=true
            shift
            ;;
        --skip-tests)
            SKIP_TESTS=true
            shift
            ;;
        --cache-dir)
            CACHE_DIR="$2"
            shift 2
            ;;
        --cold-cache)
            CACHE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/crorust-cold-cache.XXXXXX")"
            log_info "Using fresh cold toolchain cache directory: ${CACHE_DIR}"
            shift
            ;;
        --stage-dir)
            STAGE_DIR="$2"
            shift 2
            ;;
        --clean)
            CLEAN_FIRST=true
            shift
            ;;
        --keep-going)
            FAIL_FAST=false
            shift
            ;;
        --fail-fast)
            FAIL_FAST=true
            shift
            ;;
        --log-dir)
            LOG_BASE_DIR="$2"
            RUN_LOG_DIR="${LOG_BASE_DIR}/run-${RUN_TIMESTAMP}"
            shift 2
            ;;
        -v|--verbose)
            VERBOSE=true
            shift
            ;;
        -h|--help)
            print_usage
            exit 0
            ;;
        *)
            log_error "Unknown option: $1"
            print_usage
            exit 1
            ;;
    esac
done

# If doctor requested
if [ "$DOCTOR_MODE" = "true" ]; then
    run_doctor
    exit $?
fi

# If dependency fix requested
if [ "$FIX_DEPS" = "true" ]; then
    fix_dependencies
    exit $?
fi

# Optional cleaning step
if [ "$CLEAN_FIRST" = "true" ]; then
    log_info "Cleaning local build and intermediate targets..."
    cargo clean
    rm -rf "${WORKSPACE_ROOT}/bin" "${WORKSPACE_ROOT}/.cache/target" 2>/dev/null || true
fi

# Run preflight sanity check
if ! run_doctor >/dev/null 2>&1; then
    log_warn "Some host prerequisites or nightly targets are missing. Run '$(basename "$0") --doctor' for details."
fi

# Execute Pipeline Tiers
if [ "$RUN_TIER1" = "true" ]; then
    run_tier1
fi

if [ "$RUN_TIER2" = "true" ]; then
    run_tier2
fi

if [ "$RUN_TIER3" = "true" ]; then
    run_tier3
fi

if [ "$RUN_TIER4" = "true" ]; then
    run_tier4
fi

[ "$OVERALL_SUCCESS" = "true" ] || exit 1
