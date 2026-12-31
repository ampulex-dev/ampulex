#!/bin/sh
# Writes the license texts of everything in the programs and the panel. Needs
# cargo-about, an installed panel (bun install) and the package musl of Debian
# or Ubuntu:
#
#   packaging/release/licenses.sh <directory>
set -eu
rule="================================================================================"
here=$(dirname "$0")
mkdir -p "$1"
packages=$1/packages.txt
cargo about generate --locked --fail -c "$here/about.toml" -m "$here/../../crates/ampulexd/Cargo.toml" \
    "$here/licenses.hbs" -o "$packages"
{
    printf '\n%s\nMIT License, in the panel\n  preact https://github.com/preactjs/preact\n%s\n\n' "$rule" "$rule"
    cat "$here/../../ui/node_modules/preact/LICENSE"
} >> "$packages"
# cargo-about knows neither the standard library nor the C library that the
# static programs contain.
cp "$(rustc --print sysroot)/share/doc/rust/COPYRIGHT-library.html" "$1/rust-library.html"
cp /usr/share/doc/musl/copyright "$1/musl.txt"
