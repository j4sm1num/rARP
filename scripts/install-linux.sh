#!/bin/sh
# Builds and installs rarp on Linux.
#
#   ./scripts/install-linux.sh                 install to /usr/local/bin
#   ./scripts/install-linux.sh --setcap        ... and allow running without sudo
#   ./scripts/install-linux.sh --uninstall
set -eu

ALLOW_SETCAP=1
. "$(dirname "$0")/common.sh"

[ "$(uname -s)" = Linux ] || die "this script is for Linux, see scripts/ for other systems"

parse_args "$@"
project_root
setup_root

if [ "$ACTION" = uninstall ]; then
    uninstall_bin
    exit 0
fi

hint="Debian/Ubuntu: sudo apt install cargo
    Fedora:        sudo dnf install cargo
    Arch:          sudo pacman -S rust
    Alpine:        doas apk add cargo"
require_cargo "$hint"
require_rust_version
command -v cc >/dev/null 2>&1 || die "no C compiler/linker found (install gcc or clang, e.g. build-essential)"

build
install_bin

if [ "$SETCAP" = 1 ]; then
    command -v setcap >/dev/null 2>&1 \
        || die "setcap not found (Debian/Ubuntu: libcap2-bin, Fedora/Arch: libcap)"
    msg "granting cap_net_raw"
    $AS_ROOT setcap cap_net_raw+ep "$PREFIX/bin/$BIN_NAME" || die "setcap failed"
    warn "every local user can now send raw frames through $PREFIX/bin/$BIN_NAME."
    warn "restrict it if that matters: chgrp <group> + chmod 0750"
fi

check_path
msg "done: $("$PREFIX/bin/$BIN_NAME" --version)"
[ "$SETCAP" = 1 ] || echo "    run it with: sudo $BIN_NAME"
