#!/bin/sh
# Picks the right installer for the current OS and passes all arguments on.
set -eu

dir=$(dirname "$0")/scripts

case $(uname -s) in
    Linux) exec sh "$dir/install-linux.sh" "$@" ;;
    Darwin) exec sh "$dir/install-macos.sh" "$@" ;;
    FreeBSD|OpenBSD|NetBSD|DragonFly) exec sh "$dir/install-bsd.sh" "$@" ;;
    *) echo "error: unsupported system: $(uname -s)" >&2; exit 1 ;;
esac
