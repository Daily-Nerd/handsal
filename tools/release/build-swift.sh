#!/bin/sh
# The one command that builds a Swift product of signer/apple for a release (SG-15, CF-05).
#
#   sh tools/release/build-swift.sh PRODUCT PACKAGE SCRATCH OUT
#   sh tools/release/build-swift.sh --check               only the toolchain check, nothing built
#
# The Swift toolchain is a pin like the commit and the Go version: tools/release/swift-version, one line, three
# numbers. The compiler and the linker write into the binary, so another toolchain is another binary. The script
# stops (status 1) when `swift --version` does not report that version, and refuses (status 2) a pin file that is
# missing or is not one version of three numbers.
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

here=$(cd "$(dirname "$0")" && pwd)
say() { printf 'build-swift: %s\n' "$*" >&2; }
[ -f "$here/swift-version" ] || { say "refused: $here/swift-version is missing"; exit 2; }
pin=$(cat "$here/swift-version")
[ "$(wc -l <"$here/swift-version" | tr -d ' ')" = 1 ] && [ "$(wc -c <"$here/swift-version" | tr -d ' ')" = $((${#pin} + 1)) ] &&
    printf '%s\n' "$pin" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$' || { say "refused: tools/release/swift-version is not one Swift version of three numbers"; exit 2; }
got=$(swift --version 2>&1 | grep -m1 'Swift version') || got=
case $got in
    *"Swift version $pin "*) ;;
    *) say "the Swift toolchain is '$got', the pin is $pin (tools/release/swift-version)"; exit 1 ;;
esac
[ "${1:-}" = --check ] && [ $# -eq 1 ] && exit 0

[ $# -eq 4 ] || { echo "usage: build-swift.sh PRODUCT PACKAGE SCRATCH OUT" >&2; exit 2; }
(cd "$2" && swift build -c release --product "$1" --scratch-path "$3" -Xswiftc -gnone -Xlinker -S) >&2
cp "$3/release/$1" "$4"
chmod 755 "$4"
