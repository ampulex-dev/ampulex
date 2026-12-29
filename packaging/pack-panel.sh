#!/bin/sh
# Packs the built panel for builds that do not embed it. Extract the archive to
# /usr/share/tipiti/panel:
#
#   packaging/pack-panel.sh ui/dist <archive.tar.gz>
set -eu
[ -f "$1/index.html" ] || { echo "$1/index.html is missing | expected: a built panel, see README.md" >&2; exit 1; }
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/panel"
cp -r "$1/." "$work/panel"
# Without names and times, the same panel always gives the same archive.
find "$work/panel" -type f -exec gzip -9n {} +
find "$work/panel" -type d -exec chmod 755 {} + -o -exec chmod 644 {} +
tar -C "$work/panel" --sort=name --owner=0 --group=0 --numeric-owner --mtime=@0 -cf - . | gzip -9n > "$2"
