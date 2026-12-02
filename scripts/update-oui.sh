#!/bin/sh
# Regenerates data/oui.txt (MAC vendor table) from the IEEE registries.
#
#   ./scripts/update-oui.sh                  download oui.csv, mam.csv, oui36.csv
#   ./scripts/update-oui.sh oui.csv mam.csv  use files downloaded by hand
#
# IEEE sometimes refuses scripted downloads (HTTP 418). Then download the CSVs
# in a browser from https://standards-oui.ieee.org/ and pass them as arguments.
# MA-L (oui.csv) is required; MA-M and MA-S are optional but more precise.
set -eu

cd "$(dirname "$0")/.." || exit 1
[ -f Cargo.toml ] || { echo "error: run from the rarp source tree" >&2; exit 1; }

if [ $# -gt 0 ]; then
    for f in "$@"; do
        [ -f "$f" ] || { echo "error: $f not found" >&2; exit 1; }
    done
    cargo run --quiet --example oui_import -- "$@" > data/oui.txt.new
else
    tmp=$(mktemp -d)
    trap 'rm -r -- "$tmp"' EXIT
    files=
    for reg in oui mam oui36; do
        echo "==> downloading $reg.csv"
        if curl -fsSL --retry 2 -o "$tmp/$reg.csv" "https://standards-oui.ieee.org/$reg/$reg.csv"; then
            files="$files $tmp/$reg.csv"
        elif [ "$reg" = oui ]; then
            echo "error: could not download oui.csv, fetch it in a browser and pass it as an argument" >&2
            exit 1
        else
            echo "warning: $reg.csv unavailable, its finer-grained prefixes will be missing" >&2
        fi
    done
    # shellcheck disable=SC2086 # paths come from mktemp, no spaces
    cargo run --quiet --example oui_import -- $files > data/oui.txt.new
fi

mv data/oui.txt.new data/oui.txt
echo "==> data/oui.txt updated, rebuild rarp to pick it up"
