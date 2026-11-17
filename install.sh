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
    packages=(radare2 python3 python3-pip python3-venv git build-essential cmake pkg-config curl unzip)
    ;;
  *" fedora "*|*" rhel "*|*" centos "*)
    package_manager="dnf"
    packages=(radare2 python3 python3-pip git gcc make cmake pkgconf-pkg-config curl unzip)
    ;;
  *" arch "*)
    package_manager="pacman"
    packages=(radare2 python python-pip git base-devel cmake pkgconf curl unzip)
    ;;
  *)
    die "unsupported distribution: ${ID:-unknown}; supported families are Debian/Ubuntu, Fedora, and Arch"
    ;;
esac

[[ "$EUID" -ne 0 ]] || die "run this script as a regular user, without sudo; it uses sudo when needed"

printf 'Target: %s\n' "${PRETTY_NAME:-${ID:-unknown}}"
printf 'This will install system prerequisites, build the current Radare2 from source into /usr/local, create %s, and install r2dec.\n' "$VENV_DIR"
if [[ "$install_full" == true ]]; then
  printf 'Full mode also installs PyYAML, Textual, and the r2ghidra plugin.\n'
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
    run_as_root apt-get update
    run_as_root apt-get install -y "${packages[@]}"
    ;;
  dnf)
    run_as_root dnf install -y "${packages[@]}"
    ;;
  pacman)
    run_as_root pacman -S --needed --noconfirm "${packages[@]}"
    ;;
esac

radare2_tmp="$(mktemp -d "${TMPDIR:-/tmp}/rpda-radare2.XXXXXX")"
cleanup_radare2_source() {
  if [[ -n "${radare2_tmp:-}" && -d "$radare2_tmp" ]]; then
    rm -rf -- "$radare2_tmp"
  fi
}
trap cleanup_radare2_source EXIT

git clone --depth 1 https://github.com/radareorg/radare2 "$radare2_tmp/radare2"
(
  cd "$radare2_tmp/radare2"
  ./sys/install.sh --without-pull --prefix=/usr/local
)
export PATH="/usr/local/bin:$PATH"
hash -r
[[ "$(command -v r2)" == "/usr/local/bin/r2" ]] \
  || die "the source-built Radare2 was not found at /usr/local/bin/r2"
[[ "$(command -v r2pm)" == "/usr/local/bin/r2pm" ]] \
  || die "the source-built r2pm was not found at /usr/local/bin/r2pm"

python_cmd="python3"
if ! command -v "$python_cmd" >/dev/null 2>&1; then
  python_cmd="python"
fi
command -v "$python_cmd" >/dev/null 2>&1 || die "Python was not installed"
"$python_cmd" -c 'import sys; raise SystemExit(sys.version_info < (3, 9))' \
  || die "Python 3.9 or newer is required"

"$python_cmd" -m venv "$VENV_DIR"
"$VENV_DIR/bin/python" -m pip install -r "$SCRIPT_DIR/requirements.txt"
if [[ "$install_full" == true ]]; then
  "$VENV_DIR/bin/python" -m pip install 'PyYAML>=6.0' 'textual>=0.50'
fi

r2pm init
if [[ "$install_full" == true ]]; then
  r2pm -ci r2ghidra r2dec
else
  r2pm -ci r2dec
fi

printf '\nInstallation complete.\n'
printf 'Run RPDA with: %s/.venv/bin/python %s/rpda.py --help\n' "$SCRIPT_DIR" "$SCRIPT_DIR"
if [[ "$install_full" != true ]]; then
  printf 'Full mode (PyYAML, Textual, r2ghidra): %s/install.sh --full\n' "$SCRIPT_DIR"
fi
