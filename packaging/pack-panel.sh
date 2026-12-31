#!/bin/sh
# Packs the built panel for builds that do not embed it. Extract the archive to
# /usr/share/ampulex/panel. It has the licenses of the panel too. Needs the
# installed packages of the panel (bun install):
#
#   packaging/pack-panel.sh ui/dist <archive.tar.gz>
set -eu
[ -f "$1/index.html" ] || { echo "$1/index.html is missing | expected: a built panel, see README.md" >&2; exit 1; }
root=$(dirname "$0")/..
preact=$root/ui/node_modules/preact/LICENSE
[ -f "$preact" ] || { echo "$preact is missing | expected: the result of bun install in ui" >&2; exit 1; }
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/panel"
cp -R "$1/." "$work/panel"
{ printf 'The panel contains Preact, https://github.com/preactjs/preact:\n\n'; cat "$preact"; } > "$work/panel/preact-license.txt"
# Without names and times, the same panel always gives the same archive.
find "$work/panel" -type f -exec gzip -9n {} +
cp "$root/LICENSE" "$work/panel"
find "$work/panel" -type d -exec chmod 755 {} + -o -exec chmod 644 {} +
tar -C "$work/panel" --sort=name --owner=0 --group=0 --numeric-owner --mtime=@0 -cf - . | gzip -9n > "$2"
