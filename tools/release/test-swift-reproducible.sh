#!/bin/sh
# A release Swift binary depends on the source commit and the toolchain, never on where it was built (SG-15, CF-05).
# This builds every Swift product of the macOS list for real, twice, from two copies of the committed signer package
# in directories whose paths differ in name and in length, each with its own scratch directory, through
# tools/release/build-swift.sh, the command build-macos.sh uses. The two executables of a product must be the same bytes.
# A stub could not show this: the path got into the binary through the linker, not through a flag of the script.
#
# Slow: two cold builds of four products, about 3 minutes on an M-series Mac. Needs swift and a macOS host.
# Run:  sh tools/release/test-swift-reproducible.sh
set -u

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
tmp=$(mktemp -d "${TMPDIR:-/tmp}/handsal-swift-repro.XXXXXX") || exit 2
tmp=$(cd "$tmp" && pwd -P)
trap 'rm -rf "$tmp"' EXIT HUP INT TERM

[ "$(uname -s)" = Darwin ] || { echo "SKIP: the Swift release build needs macOS"; exit 0; }

cat >"$tmp/list.py" <<'PY'
import importlib.util, sys
spec = importlib.util.spec_from_file_location("ah", sys.argv[1] + "/tools/artifact_hashes.py")
ah = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ah)
kind = ah.ARTIFACTS["macos-arm64"]
print("\n".join(sorted(n for n in kind.fixed if n not in (kind.launcher, kind.zipapp, "vitni-verify"))))
PY
products=$(uv run --no-project python -I "$tmp/list.py" "$root") || { echo "FAIL: could not read the product list"; exit 1; }

failures=0
checks=0
for where in first second-with-a-much-longer-directory-name; do
    mkdir -p "$tmp/$where/src" "$tmp/$where/out"
    git -C "$root" archive HEAD signer | tar -x -C "$tmp/$where/src"
    for p in $products; do
        sh "$here/build-swift.sh" "$p" "$tmp/$where/src/signer/apple" "$tmp/$where/scratch" "$tmp/$where/out/$p" >"$tmp/$where.$p.log" 2>&1 || {
            echo "FAIL: building $p in $where"
            tail -n 20 "$tmp/$where.$p.log"
            exit 1
        }
    done
done
for p in $products; do
    checks=$((checks + 1))
    if cmp -s "$tmp/first/out/$p" "$tmp/second-with-a-much-longer-directory-name/out/$p"; then
        :
    else
        failures=$((failures + 1))
        printf 'FAIL: %s differs between two build directories\n' "$p"
    fi
done
printf '%s checks, %s failed\n' "$checks" "$failures"
[ "$failures" = 0 ]
