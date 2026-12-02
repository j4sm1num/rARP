#!/bin/sh
# Builds and installs rarp on Linux, macOS and the BSDs.
#
#   ./install.sh                  install to /usr/local/bin
#   ./install.sh --setcap         Linux: also allow running without sudo
#   ./install.sh --uninstall
#
# Builds as the regular user, only the copy into PREFIX gets elevated:
# building under sudo leaves root-owned files in target/ and ~/.cargo.
set -eu

BIN=rarp
PREFIX=${PREFIX:-/usr/local}
ACTION=install
SETCAP=0
OS=$(uname -s)

msg() { printf '==> %s\n' "$*"; }
warn() { printf 'warning: %s\n' "$*" >&2; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

usage() {
    cat <<EOF
Usage: $0 [options]

  --prefix DIR   install under DIR/bin (default: /usr/local)
  --setcap       Linux only: grant cap_net_raw so rarp runs without sudo (see README)
  --uninstall    remove a previous installation
  -h, --help     show this help
EOF
}

case $OS in
    Linux) rust_hint="Debian/Ubuntu: sudo apt install cargo, Fedora: sudo dnf install cargo, Arch: sudo pacman -S rust" ;;
    Darwin) rust_hint="Homebrew: brew install rust" ;;
    FreeBSD|DragonFly) rust_hint="pkg install rust" ;;
    OpenBSD) rust_hint="pkg_add rust" ;;
    NetBSD) rust_hint="pkgin install rust" ;;
    *) die "unsupported system: $OS" ;;
esac

while [ $# -gt 0 ]; do
    case $1 in
        --prefix) [ $# -ge 2 ] || die "--prefix needs a value"; PREFIX=$2; shift ;;
        --prefix=*) PREFIX=${1#*=} ;;
        --uninstall) ACTION=uninstall ;;
        --setcap) [ "$OS" = Linux ] || die "--setcap is only supported on Linux"; SETCAP=1 ;;
        -h|--help) usage; exit 0 ;;
        *) usage >&2; die "unknown option: $1" ;;
    esac
    shift
done
case $PREFIX in
    /*) ;;
    *) die "--prefix must be an absolute path" ;;
esac
DEST=$PREFIX/bin/$BIN

cd "$(dirname "$0")" || die "cannot enter project directory"
[ -f Cargo.toml ] || die "Cargo.toml not found, run the script from the source tree"

if [ "$(id -u)" -eq 0 ]; then
    [ -n "${SUDO_USER:-}${DOAS_USER:-}" ] && die "run this script without sudo/doas, it asks for elevation itself"
    AS_ROOT=
elif command -v sudo >/dev/null 2>&1; then
    AS_ROOT=sudo
elif command -v doas >/dev/null 2>&1; then
    AS_ROOT=doas
else
    die "need root for installing into $PREFIX, and neither sudo nor doas was found"
fi

if [ "$ACTION" = uninstall ]; then
    if [ -e "$DEST" ]; then
        msg "removing $DEST"
        $AS_ROOT rm -- "$DEST" || die "cannot remove $DEST"
    else
        msg "$DEST is not installed, nothing to do"
    fi
    exit 0
fi

if ! command -v cargo >/dev/null 2>&1; then
    [ -x "$HOME/.cargo/bin/cargo" ] || die "cargo not found. Install Rust first ($rust_hint) or via https://rustup.rs"
    PATH=$HOME/.cargo/bin:$PATH
fi

# cargo itself enforces rust-version from Cargo.toml
msg "building release binary"
cargo build --release --locked \
    || die "build failed (a C linker is needed too: Xcode Command Line Tools on macOS, gcc/clang elsewhere)"

msg "installing to $DEST"
$AS_ROOT install -d -m 0755 "$PREFIX/bin" || die "cannot create $PREFIX/bin"
$AS_ROOT install -m 0755 "target/release/$BIN" "$DEST" || die "install failed"

if [ "$SETCAP" = 1 ]; then
    command -v setcap >/dev/null 2>&1 \
        || die "setcap not found (Debian/Ubuntu: libcap2-bin, Fedora/Arch: libcap)"
    msg "granting cap_net_raw"
    $AS_ROOT setcap cap_net_raw+ep "$DEST" || die "setcap failed"
    warn "every local user can now send raw frames through $DEST."
    warn "restrict it if that matters: chgrp <group> + chmod 0750"
fi

case ":$PATH:" in
    *":$PREFIX/bin:"*) ;;
    *) warn "$PREFIX/bin is not in your PATH" ;;
esac

msg "done: $("$DEST" --version)"
[ "$SETCAP" = 1 ] || echo "    run it as root: sudo $BIN (raw sockets / BPF devices are root-only)"
