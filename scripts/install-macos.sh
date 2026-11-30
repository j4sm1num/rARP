#!/bin/sh
# Builds and installs rarp on macOS.
#
#   ./scripts/install-macos.sh                 install to /usr/local/bin
#   ./scripts/install-macos.sh --uninstall
set -eu

. "$(dirname "$0")/common.sh"

[ "$(uname -s)" = Darwin ] || die "this script is for macOS, see scripts/ for other systems"

parse_args "$@"
project_root
setup_root

if [ "$ACTION" = uninstall ]; then
    uninstall_bin
    exit 0
fi

require_cargo "Homebrew: brew install rust"
require_rust_version
xcode-select -p >/dev/null 2>&1 \
    || die "Xcode Command Line Tools are missing, install them with: xcode-select --install"

build
install_bin
check_path

msg "done: $("$PREFIX/bin/$BIN_NAME" --version)"
echo "    run it with: sudo $BIN_NAME   (BPF devices are root-only on macOS)"
