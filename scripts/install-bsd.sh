#!/bin/sh
# Builds and installs rarp on FreeBSD, OpenBSD, NetBSD and DragonFly.
#
#   ./scripts/install-bsd.sh                   install to /usr/local/bin
#   ./scripts/install-bsd.sh --uninstall
set -eu

. "$(dirname "$0")/common.sh"

os=$(uname -s)
case $os in
    FreeBSD) hint="pkg install rust" ;;
    OpenBSD) hint="pkg_add rust" ;;
    NetBSD) hint="pkgin install rust" ;;
    DragonFly) hint="pkg install rust" ;;
    *) die "this script is for the BSDs, got $os" ;;
esac

parse_args "$@"
project_root
setup_root

if [ "$ACTION" = uninstall ]; then
    uninstall_bin
    exit 0
fi

require_cargo "$os: $hint"
require_rust_version

build
install_bin
check_path

msg "done: $("$PREFIX/bin/$BIN_NAME" --version)"
echo "    run it as root (sudo/doas $BIN_NAME), /dev/bpf is root-only by default"
