# Shared helpers for the install scripts. Sourced, not executed.
# shellcheck shell=sh

BIN_NAME=rarp
PREFIX=${PREFIX:-/usr/local}
ACTION=install
SETCAP=0
AS_ROOT=

msg() { printf '==> %s\n' "$*"; }
warn() { printf 'warning: %s\n' "$*" >&2; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

usage() {
    cat <<EOF
Usage: $0 [options]

  --prefix DIR   install under DIR/bin (default: /usr/local)
  --uninstall    remove a previous installation
EOF
    [ "${ALLOW_SETCAP:-0}" = 1 ] && cat <<EOF
  --setcap       grant cap_net_raw so rarp runs without sudo (see README)
EOF
    echo "  -h, --help     show this help"
}

parse_args() {
    while [ $# -gt 0 ]; do
        case $1 in
            --prefix) [ $# -ge 2 ] || die "--prefix needs a value"; PREFIX=$2; shift ;;
            --prefix=*) PREFIX=${1#*=} ;;
            --uninstall) ACTION=uninstall ;;
            --setcap)
                [ "${ALLOW_SETCAP:-0}" = 1 ] || die "--setcap is only supported on Linux"
                SETCAP=1 ;;
            -h|--help) usage; exit 0 ;;
            *) usage >&2; die "unknown option: $1" ;;
        esac
        shift
    done
    case $PREFIX in
        /*) ;;
        *) die "--prefix must be an absolute path" ;;
    esac
}

# Build as the regular user, only the copy into PREFIX gets elevated.
# Building under sudo leaves root-owned files in target/ and ~/.cargo.
setup_root() {
    if [ "$(id -u)" -eq 0 ]; then
        [ -n "${SUDO_USER:-}" ] && die "run this script without sudo, it asks for elevation itself"
        AS_ROOT=
    elif command -v sudo >/dev/null 2>&1; then
        AS_ROOT=sudo
    elif command -v doas >/dev/null 2>&1; then
        AS_ROOT=doas
    else
        die "need root for installing into $PREFIX, and neither sudo nor doas was found"
    fi
}

# $1 - how to get Rust on this OS
require_cargo() {
    command -v cargo >/dev/null 2>&1 && return 0
    [ -x "$HOME/.cargo/bin/cargo" ] && PATH="$HOME/.cargo/bin:$PATH" && export PATH && return 0
    die "cargo not found. Install Rust first:
    $1
  or the official way: https://rustup.rs"
}

require_rust_version() {
    need=1.85
    have=$(rustc --version 2>/dev/null | awk '{print $2}')
    [ -n "$have" ] || die "rustc not found"
    lowest=$(printf '%s\n%s\n' "$need" "$have" | sort -t. -k1,1n -k2,2n | head -n1)
    [ "$lowest" = "$need" ] || die "rustc $have is too old, $need or newer is required"
}

project_root() {
    cd "$(dirname "$0")/.." || die "cannot enter project directory"
    [ -f Cargo.toml ] || die "Cargo.toml not found, run the script from the source tree"
}

build() {
    msg "building release binary"
    cargo build --release --locked || die "build failed"
    [ -x "target/release/$BIN_NAME" ] || die "binary not found after build"
}

install_bin() {
    dest="$PREFIX/bin/$BIN_NAME"
    msg "installing to $dest"
    $AS_ROOT install -d -m 0755 "$PREFIX/bin" || die "cannot create $PREFIX/bin"
    $AS_ROOT install -m 0755 "target/release/$BIN_NAME" "$dest" || die "install failed"
}

uninstall_bin() {
    dest="$PREFIX/bin/$BIN_NAME"
    if [ ! -e "$dest" ]; then
        msg "$dest is not installed, nothing to do"
        return 0
    fi
    msg "removing $dest"
    $AS_ROOT rm -- "$dest" || die "cannot remove $dest"
}

check_path() {
    case ":$PATH:" in
        *":$PREFIX/bin:"*) ;;
        *) warn "$PREFIX/bin is not in your PATH" ;;
    esac
}
