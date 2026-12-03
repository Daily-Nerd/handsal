#!/bin/sh
# Run the Swift tests. The test frameworks are looked up in the active developer
# directory (`xcode-select -p`, or DEVELOPER_DIR when set), the same one the
# compiler comes from, so this is the one place that knows the two layouts.
#
# Full Xcode ships the frameworks inside its macOS platform, and `swift test`
# finds them on its own. Command Line Tools keep them under Library/Developer,
# where `swift test` does not look, so they are passed as flags here. Go through
# this script on every machine: mixing it with a plain `swift test` leaves a
# stale build description behind.
#
#   signer/apple/scripts/test.sh [swift test arguments]
set -eu

here=$(cd "$(dirname "$0")/.." && pwd)
developer=$(xcode-select -p)

if [ -d "$developer/Platforms/MacOSX.platform" ]; then
    exec swift test --package-path "$here" "$@"
fi

frameworks=$developer/Library/Developer/Frameworks
libs=$developer/Library/Developer/usr/lib

if [ ! -d "$frameworks/Testing.framework" ]; then
    echo "test.sh: $frameworks/Testing.framework is missing; install Command Line Tools or Xcode" >&2
    exit 1
fi
if [ ! -d "$libs" ]; then
    echo "test.sh: $libs is missing; install Command Line Tools or Xcode" >&2
    exit 1
fi

exec swift test --package-path "$here" \
    -Xswiftc -F -Xswiftc "$frameworks" \
    -Xlinker -F -Xlinker "$frameworks" \
    -Xlinker -rpath -Xlinker "$frameworks" \
    -Xlinker -rpath -Xlinker "$libs" \
    "$@"
