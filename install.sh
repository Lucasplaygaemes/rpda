#!/usr/bin/env bash
set -Eeuo pipefail
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
VENV_DIR="$SCRIPT_DIR/.venv"
usage() {
  printf 'Usage: %s [--full] [--help]\n' "$(basename "$0")"
}
die() {
  printf 'Error: %s\n' "$*" >&2
  exit 1
}
install_full=false
while [[ "$#" -gt 0 ]]; do
  case "$1" in
    --full)
      install_full=true
      ;;
    --help|-h)
      usage
      exit 0
      ;;
    *)
      usage >&2
      die "unknown argument: $1"
      ;;
  esac
  shift
done
[[ "$(uname -s)" == "Linux" ]] || die "this installer supports Linux only"
[[ -r /etc/os-release ]] || die "cannot identify this Linux distribution"
# shellcheck disable=SC1091
source /etc/os-release
os_ids=" ${ID:-} ${ID_LIKE:-} "
case "$os_ids" in
  *" debian "*|*" ubuntu "*)
    package_manager="apt"
    packages=(python3 python3-pip python3-venv git build-essential cmake ninja-build meson patch pkg-config curl unzip)
    ;;
  *" fedora "*|*" rhel "*|*" centos "*)
    package_manager="dnf"
    packages=(python3 python3-pip git gcc make cmake ninja-build meson patch pkgconf-pkg-config curl unzip)
    ;;
  *" arch "*)
    package_manager="pacman"
    packages=(python python-pip git base-devel cmake ninja meson patch pkgconf curl unzip)
    ;;
  *)
    die "unsupported distribution: ${ID:-unknown}; supported families are Debian/Ubuntu, Fedora, and Arch"
    ;;
esac
# Extra system packages for --full: dynamic analysis (valgrind + bubblewrap
# sandbox, wine + xvfb for the sandboxed Wine backend) and the ssdeep fuzzy-hash bindings (libfuzzy + python headers).
full_packages=()
if [[ "$install_full" == true ]]; then
  case "$package_manager" in
    apt)    full_packages=(valgrind bubblewrap libfuzzy-dev python3-dev gdb wine xvfb xauth xserver-xephyr) ;;
    dnf)    full_packages=(valgrind bubblewrap ssdeep-devel python3-devel gdb wine xorg-x11-server-Xvfb xorg-x11-xauth xorg-x11-server-Xephyr) ;;
    pacman) full_packages=(valgrind bubblewrap ssdeep gdb wine xorg-server-xvfb xorg-xauth xorg-server-xephyr) ;;
  esac
fi
[[ "$EUID" -ne 0 ]] || die "run this script as a regular user, without sudo; it uses sudo when needed"
printf 'Target: %s\n' "${PRETTY_NAME:-${ID:-unknown}}"
printf 'This will install system prerequisites, build the current Radare2 from source into /usr/local, create %s, and install r2dec.\n' "$VENV_DIR"
if [[ "$install_full" == true ]]; then
  printf 'Full mode also installs: PyYAML, Textual, psutil, the Speakeasy emulator (PE dynamic analysis),\n'
  printf 'ssdeep bindings, the r2ghidra plugin, and system packages: %s.\n' "${full_packages[*]}"
  printf 'Docker (optional sandbox) is not installed automatically.\n'
fi
read -r -p "Continue? [y/N] " answer
case "$answer" in
  [yY]|[yY][eE][sS]) ;;
  *) printf 'Installation cancelled.\n'; exit 0 ;;
esac
run_as_root() {
  if [[ "$EUID" -eq 0 ]]; then
    "$@"
  else
    command -v sudo >/dev/null 2>&1 || die "sudo is required to install system packages"
    sudo "$@"
  fi
}
case "$package_manager" in
  apt)
    run_as_root apt-get update --allow-releaseinfo-change
    run_as_root apt-get install -y "${packages[@]}" "${full_packages[@]}"
    ;;
  dnf)
    run_as_root dnf install -y "${packages[@]}" "${full_packages[@]}"
    ;;
  pacman)
    run_as_root pacman -S --needed --noconfirm "${packages[@]}" "${full_packages[@]}"
    ;;
esac
# ---------------------------------------------------------------------------
# Radare2: build from source only when there is no WORKING r2 already.
# The source checkout is kept in ~/.local/share/rpda/radare2 (installed files are symlinks into it).
# (Re-run with RPDA_REBUILD_R2=1 to force a rebuild.)
# ---------------------------------------------------------------------------
export PATH="/usr/local/bin:$HOME/.local/bin:$HOME/bin:$PATH"
r2_works() { command -v r2 >/dev/null 2>&1 && r2 -v >/dev/null 2>&1; }

if r2_works && [[ "${RPDA_REBUILD_R2:-0}" != "1" ]]; then
  printf 'Radare2 already installed (%s); skipping the source build.\n' "$(command -v r2)"
else
  # IMPORTANT: radare2's sys/install.sh installs SYMLINKS that point into the
  # source tree. The checkout must therefore live in a permanent directory;
  # deleting it (e.g. a temp dir) leaves /usr/local/bin/r2 dangling.
  R2_SRC="${RPDA_R2_SRC:-$HOME/.local/share/rpda/radare2}"
  mkdir -p "$(dirname "$R2_SRC")"
  if [[ -d "$R2_SRC/.git" ]]; then
    git -C "$R2_SRC" pull --ff-only || printf 'Warning: could not update %s; building the existing checkout.\n' "$R2_SRC" >&2
  else
    rm -rf -- "$R2_SRC"
    git clone --depth 1 https://github.com/radareorg/radare2 "$R2_SRC"
  fi
  # Remove dangling links left by an earlier install whose source dir was deleted.
  for b in r2 r2pm radare2 rabin2 rasm2 rax2 rahash2 radiff2 rafind2 rarun2 ragg2 r2agent rasign2 r2r ravc2 rapatch2 rafs2 r2p r2sdb; do
    if [[ -L "/usr/local/bin/$b" && ! -e "/usr/local/bin/$b" ]]; then run_as_root rm -f "/usr/local/bin/$b"; fi
  done
  (
    cd "$R2_SRC"
    ./sys/install.sh --without-pull --prefix=/usr/local \
      || { printf 'Retrying radare2 install with its default prefix...\n' >&2; ./sys/install.sh --without-pull; }
  )
  # Freshly installed shared libraries must be visible to the dynamic linker,
  # otherwise `r2` exists but fails to start (libr_util.so not found).
  if [[ -d /usr/local/lib && ! -e /etc/ld.so.conf.d/rpda-usr-local.conf ]] \
     && ! grep -rqs '^/usr/local/lib' /etc/ld.so.conf /etc/ld.so.conf.d/ 2>/dev/null; then
    printf '/usr/local/lib\n' | run_as_root tee /etc/ld.so.conf.d/rpda-usr-local.conf >/dev/null
  fi
  run_as_root ldconfig
  hash -r
fi

# Locate r2 wherever the installer put it and make it visible to this script.
r2_bin="$(command -v r2 || true)"
if [[ -z "$r2_bin" ]]; then
  for d in /usr/local/bin /usr/bin "$HOME/.local/bin" "$HOME/bin" /opt/radare2/bin; do
    if [[ -x "$d/r2" ]]; then r2_bin="$d/r2"; export PATH="$d:$PATH"; break; fi
  done
fi
if [[ -z "$r2_bin" ]]; then
  die "Radare2 build finished but 'r2' was not found. Searched PATH, /usr/local/bin, /usr/bin, ~/.local/bin, ~/bin. Run: find / -name r2 -type f 2>/dev/null"
fi
if ! "$r2_bin" -v >/dev/null 2>&1; then
  printf 'Diagnostics for %s:\n' "$r2_bin" >&2
  ldd "$r2_bin" 2>&1 | grep -i 'not found' >&2 || true
  die "r2 exists at $r2_bin but does not start (missing shared libraries? try: sudo ldconfig)"
fi
R2_DIR="$(dirname "$r2_bin")"
command -v r2pm >/dev/null 2>&1 || die "r2pm was not found next to r2 ($R2_DIR); the radare2 install is incomplete"
printf 'Using Radare2: %s (%s)\n' "$r2_bin" "$("$r2_bin" -v | head -1)"
optional_failed=()
python_cmd="python3"
if ! command -v "$python_cmd" >/dev/null 2>&1; then
  python_cmd="python"
fi
command -v "$python_cmd" >/dev/null 2>&1 || die "Python was not installed"
"$python_cmd" -c 'import sys; raise SystemExit(sys.version_info < (3, 9))' \
  || die "Python 3.9 or newer is required"
"$python_cmd" -m venv "$VENV_DIR"
"$VENV_DIR/bin/python" -m pip install --upgrade pip
"$VENV_DIR/bin/python" -m pip install -r "$SCRIPT_DIR/requirements.txt"
if [[ "$install_full" == true ]]; then
  "$VENV_DIR/bin/python" -m pip install -r "$SCRIPT_DIR/requirements-full.txt"
  # setuptools<81, wheel, cffi and pycparser (build deps for ssdeep on Python 3.13+) come from requirements-full.txt
  # Best-effort extras: a failed build must not abort the whole installation.
  while read -r pkg; do
    [[ -z "$pkg" || "$pkg" == \#* ]] && continue
    if [[ "$pkg" == ssdeep* ]]; then
      if ! "$VENV_DIR/bin/python" -m pip install --no-build-isolation "$pkg"; then
        printf 'Warning: optional package %s failed to install; the related feature stays disabled.\n' "$pkg" >&2
        optional_failed+=("$pkg")
      fi
    else
      if ! "$VENV_DIR/bin/python" -m pip install "$pkg"; then
        printf 'Warning: optional package %s failed to install; the related feature stays disabled.\n' "$pkg" >&2
        optional_failed+=("$pkg")
      fi
    fi
  done < "$SCRIPT_DIR/requirements-optional.txt"
fi
r2pm init
if [[ "$install_full" == true ]]; then
  r2pm -ci r2ghidra r2dec
else
  r2pm -ci r2dec
fi
if [[ "$install_full" == true ]]; then
  printf '\n== Verification (full mode) ==\n'
  check() { # label, command...
    local label="$1"; shift
    if "$@" >/dev/null 2>&1; then printf '  [ok]   %s\n' "$label"; else printf '  [FAIL] %s\n' "$label"; fi
  }
  check "radare2"                  r2 -v
  check "rpda sees r2 (shutil.which)" "$VENV_DIR/bin/python" -c 'import shutil,sys; sys.exit(0 if shutil.which("r2") else 1)'
  check "r2dec (pdd)"              bash -c "r2 -q -c 'LD' /bin/ls | grep -Fx pdd"
  check "r2ghidra (pdg)"           bash -c "r2 -q -c 'LD' /bin/ls | grep -Fx pdg"
  check "valgrind"                 valgrind --version
  check "bubblewrap (bwrap)"       bwrap --version
  check "bwrap can sandbox"        bwrap --ro-bind / / --unshare-all true
  check "r2pipe"                   "$VENV_DIR/bin/python" -c 'import r2pipe'
  check "dnfile + dncil"           "$VENV_DIR/bin/python" -c 'import dnfile, dncil'
  check "PyYAML"                   "$VENV_DIR/bin/python" -c 'import yaml'
  check "textual (TUI)"            "$VENV_DIR/bin/python" -c 'import textual'
  check "psutil"                   "$VENV_DIR/bin/python" -c 'import psutil'
  check "speakeasy (PE emulation)" "$VENV_DIR/bin/python" -c 'import speakeasy'
  check "wine (PE execution backend)" bash -c 'command -v wine || command -v wine64'
  check "xvfb-run + xauth (headless display)" bash -c 'command -v xvfb-run && command -v xauth'
  check "Xephyr (nested X server for --dynamic-wine-gui)" bash -c 'command -v Xephyr'
  check "autoit-ripper (AutoIt script extraction)" "$VENV_DIR/bin/python" -c 'import autoit_ripper'
  check "ssdeep"                   "$VENV_DIR/bin/python" -c 'import ssdeep'
  if [[ "$package_manager" == apt ]] && ! dpkg --print-foreign-architectures 2>/dev/null | grep -qx i386; then
    printf '\nNote: 32-bit Windows programs under Wine on Debian/Ubuntu may need i386 support:\n'
    printf '  sudo dpkg --add-architecture i386 && sudo apt update && sudo apt install wine32\n'
  fi
  if ! bwrap --ro-bind / / --unshare-all true >/dev/null 2>&1; then
    printf '\nNote: bwrap cannot create user namespaces here (common on Ubuntu 24.04+ with AppArmor).\n'
    printf '  Allow it with: sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0\n'
    printf '  or use firejail/docker, or pass --dynamic-sandbox none --dynamic-unsafe for trusted binaries only.\n'
  fi
  if ((${#optional_failed[@]})); then
    printf '\nOptional packages that failed: %s\n' "${optional_failed[*]}"
  fi
  command -v docker >/dev/null 2>&1 || printf '\nDocker not found (optional sandbox). Install it yourself if you want --dynamic-sandbox docker.\n'
fi
# Launcher that always puts r2 on PATH, whatever your shell profile says.
cat > "$SCRIPT_DIR/rpda" <<EOF
#!/usr/bin/env bash
export PATH="$R2_DIR:/usr/local/bin:\$HOME/.local/bin:\$PATH"
exec "$VENV_DIR/bin/python" "$SCRIPT_DIR/rpda.py" "\$@"
EOF
chmod +x "$SCRIPT_DIR/rpda"
if ! bash -lc 'command -v r2' >/dev/null 2>&1; then
  printf '\nNote: r2 is not on the PATH of a fresh login shell. Use %s/rpda (adds it for you)\n' "$SCRIPT_DIR"
  printf '      or add to ~/.profile:  export PATH="%s:$PATH"\n' "$R2_DIR"
fi

printf '\nInstallation complete.\n'
printf 'Run RPDA with: %s/rpda --help   (or %s/.venv/bin/python %s/rpda.py --help)\n' "$SCRIPT_DIR" "$SCRIPT_DIR" "$SCRIPT_DIR"
if [[ "$install_full" != true ]]; then
  printf 'Full mode (PyYAML, Textual, r2ghidra, valgrind, bubblewrap, Speakeasy, autoit-ripper, wine+xvfb+xephyr, ssdeep): %s/install.sh --full\n' "$SCRIPT_DIR"
fi

