#!/bin/sh
# Packs programs with their installer, as people download them:
#
#   packaging/release/pack.sh <linux|windows> <directory with the programs> <licenses, see licenses.sh> <archive>
#
# The archive has one directory, named like the archive without its end.
set -eu
here=$(realpath "$(dirname "$0")/..")
name=$(basename "$4")
name=${name%.tar.gz}
name=${name%.zip}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/$name"
case $1 in
    linux)
        install -m755 "$2/tipitid" "$2/tipiti" "$here/systemd/install.sh" "$work/$name"
        install -m644 "$here/systemd/tipitid.service" "$here/systemd/tipiti.sysusers" "$work/$name"
        ;;
    windows) cp "$2/tipitid.exe" "$2/tipiti.exe" "$here/windows/install.ps1" "$work/$name" ;;
    *) echo "invalid system: $1 | expected: linux or windows" >&2; exit 1 ;;
esac
install -m644 "$here/../LICENSE" "$work/$name"
mkdir "$work/$name/third-party-licenses"
install -m644 "$3"/* "$work/$name/third-party-licenses"
case $4 in
    *.zip)
        archive=$(realpath "$(dirname "$4")")/$(basename "$4")
        command -v cygpath >/dev/null && archive=$(cygpath -w "$archive")
        (cd "$work" && 7z a -tzip -bso0 "$archive" "$name")
        ;;
    *) tar -C "$work" --owner=0 --group=0 --numeric-owner -cf - "$name" | gzip -9n > "$4" ;;
esac
