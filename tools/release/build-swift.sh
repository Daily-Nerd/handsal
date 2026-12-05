#!/bin/sh
# The one command that builds a Swift product of signer/apple for a release (SG-15, CF-05).
#
#   sh tools/release/build-swift.sh PRODUCT PACKAGE SCRATCH OUT
#
# PACKAGE is the signer/apple directory to build, SCRATCH the build directory (it may be any path, new or empty),
# OUT the file the executable is copied to. build-macos.sh calls this once per product, and the reproducibility test
# calls it the same way from two places, so the flags are written down once.
#
# Two flags, both about what the binary must not hold:
#   -Xswiftc -gnone   no debug info from the compiler
#   -Xlinker -S       no debug map from the linker. Without it ld writes into the symbol table of the executable
#                     one N_OSO stab for every object file, with the absolute path of the scratch directory
#                     (.../Intermediates.noindex/handsal-sign.build/Release/HandsalCore-t.build/Objects-normal/arm64/
#                     Access.o) and N_SO stabs with the source paths. `strings` does not look in that table, `nm -a`
#                     does. The paths change the size of the file, the symbol table and so the LC_UUID, and the build
#                     directory of a release is a random mktemp name. A release binary is not debugged through the
#                     debug map (dsymutil reads it, and a release has no dSYM), so nothing is lost.
set -eu

[ $# -eq 4 ] || { echo "usage: build-swift.sh PRODUCT PACKAGE SCRATCH OUT" >&2; exit 2; }
(cd "$2" && swift build -c release --product "$1" --scratch-path "$3" -Xswiftc -gnone -Xlinker -S) >&2
cp "$3/release/$1" "$4"
chmod 755 "$4"
