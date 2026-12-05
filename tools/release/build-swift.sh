#!/bin/sh
# The one command that builds a Swift product of signer/apple for a release (SG-15, CF-05).
#
#   sh tools/release/build-swift.sh PRODUCT PACKAGE SCRATCH OUT
#
# PACKAGE is the signer/apple directory to build, SCRATCH the build directory (it may be any path, new or empty),
# OUT the file the executable is copied to. build-macos.sh calls this once per product, and the reproducibility test
# calls it the same way from two places, so the flags are written down once.
set -eu

[ $# -eq 4 ] || { echo "usage: build-swift.sh PRODUCT PACKAGE SCRATCH OUT" >&2; exit 2; }
(cd "$2" && swift build -c release --product "$1" --scratch-path "$3" -Xswiftc -gnone) >&2
cp "$3/release/$1" "$4"
chmod 755 "$4"
