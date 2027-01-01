#!/bin/sh
# Judges a published release again with today's vulnerability database, by the release's own gate.
#
#   sh tools/release/rescan-published.sh [TAG]
#
# TAG defaults to the latest release. Its assets are downloaded and checked against the digests GitHub lists, and the
# tools/release/vuln-gate.sh of that tag, with the installer of that tag, judges the Linux set and the macOS set. The
# tag has to be in this clone, and the trivy on PATH has to be the version tools/release/trivy-pin names.
#
# stdout holds only `rescan: ` lines: the release, the scanner, and what came of each platform. Everything else goes to
# stderr. Exit 0: both sets are clean. Exit 1: the release's gate refused at least one set; the gate exits 1 for a
# finding and also when it cannot run, so its reason is quoted. Exit 2: wrong arguments. Exit 3: could not scan.
#
# Needs: gh (signed in, or with GH_TOKEN), git, tar, trivy, and what the gate needs.
set -eu
# The ranges in the patterns below mean the ASCII characters only, whatever the caller's locale.
export LC_ALL=C

work=
step='1 (release)'
verdict=

say() { printf 'rescan: %s\n' "$*"; }

# The exit status is a statement about the release, so only `end` decides it. Any other way out (a command that fails
# under set -e, an unset variable, a signal) leaves `verdict` empty and means the release could not be scanned: the
# status 1 of a command that happens to fail must never read as "refused".
end() {
    verdict=$1
    exit "$1"
}
finish() {
    set +e
    [ -n "$verdict" ] || say "could not scan: step $step: a command failed"
    [ -z "$work" ] || rm -rf "$work" || say "could not remove $work" >&2
    exit "${verdict:-3}"
}
trap finish EXIT
trap 'exit 130' INT HUP TERM

repository=Daily-Nerd/handsal
here=$(cd "$(dirname "$0")" && pwd)
# The repository that holds this script, fixed before anything changes directory.
clone=$(cd "$here/../.." && pwd)

usage() {
    say "usage: rescan-published.sh [TAG]" >&2
    end 2
}
cannot() {
    say "could not scan: step $step: $1"
    end 3
}

# A tag as this project writes one: v, a digit, then letters, digits, dots, underscores and dashes.
is_tag() {
    case $1 in
        v[0-9]*) ;;
        *) return 1 ;;
    esac
    case $1 in
        *[!A-Za-z0-9._-]*) return 1 ;;
    esac
}

# The line is taken whole before it is cut, so that a hash tool that fails is not lost in a pipe.
sha256_of() {
    if [ -x /usr/bin/sha256sum ]; then hashed=$(/usr/bin/sha256sum "$1"); else hashed=$(/usr/bin/shasum -a 256 "$1"); fi
    hashed=${hashed%% *}
}

[ $# -le 1 ] || usage
[ $# -eq 0 ] || is_tag "$1" || usage
asked=${1:-}

work=$(mktemp -d "${TMPDIR:-/tmp}/handsal-rescan.XXXXXX")
work=$(cd "$work" && pwd)
# From here on every program the re-scan starts runs in a directory of its own, so that no ignore file or configuration
# of the caller's directory applies to any of them. Their temporary files go there too: a relative TMPDIR of the caller
# would name nothing from inside it.
cd "$work"
export TMPDIR="$work"

step='1 (release)'
gh release view ${asked:+"$asked"} -R "$repository" --json tagName,assets \
    --jq '.tagName, (.assets[] | "\(.name) \(.digest)")' >"$work/release" ||
    cannot "gh could not show the release"

# The first line of the answer is the tag, then one `<name> <digest>` line per asset. It is data from the network and
# it is checked here, once: everything below takes its names and digests as they are.
{
    read -r tag
    is_tag "$tag" || cannot "the release's tag '$tag' does not pass the rule for a tag"
    : >"$work/assets.list"
    while read -r name digest; do
        case $name in
            */* | .* | -*) cannot "the release has an asset with the name $name" ;;
        esac
        case $digest in
            sha256:*) hex=${digest#sha256:} ;;
            *) hex= ;;
        esac
        case $hex in
            *[!0-9a-f]*) hex= ;;
        esac
        [ "${#hex}" -eq 64 ] || cannot "the asset $name has no SHA-256 digest"
        printf '%s %s\n' "$name" "$hex" >>"$work/assets.list"
    done
} <"$work/release"
tarball=handsal-$tag-linux-amd64.tar
for name in SHA256SUMS "$tarball"; do
    awk -v n="$name" '$1 == n { found = 1 } END { exit !found }' "$work/assets.list" || cannot "$tag has no asset $name"
done
say "release $tag"

step='2 (download)'
mkdir "$work/assets"
gh release download "$tag" -R "$repository" -D "$work/assets" >&2 || cannot "gh could not download the assets of $tag"
while read -r name hex; do
    [ -f "$work/assets/$name" ] || cannot "$name is listed and was not downloaded"
    sha256_of "$work/assets/$name"
    [ "$hashed" = "$hex" ] || cannot "$name differs from the digest the release lists"
done <"$work/assets.list"

step='3 (arrange)'
mkdir "$work/linux"
tar -xf "$work/assets/$tarball" -C "$work/linux" || cannot "$tarball does not unpack"
# The macOS set is published as loose files with no hash file of its own, so its lines come from the digests.
mkdir "$work/macos"
: >"$work/macos.published"
while read -r name hex; do
    case $name in
        SHA256SUMS | *.tar | install-*.sh) continue ;;
    esac
    mv "$work/assets/$name" "$work/macos/$name"
    printf '%s  %s\n' "$hex" "$name" >>"$work/macos.published"
done <"$work/assets.list"

# The release is judged by the gate and the installer of its own tag, never by the ones of this checkout. No pipe, so
# the status of git is kept.
step='4 (gate)'
git -C "$clone" archive -o "$work/gate.tar" "refs/tags/$tag" tools/release tools/install ||
    cannot "git could not read tools/release and tools/install at the tag $tag (is the tag in this clone?)"
mkdir "$work/gate"
tar -xf "$work/gate.tar" -C "$work/gate"
gate=$work/gate/tools/release/vuln-gate.sh
[ -f "$gate" ] || cannot "the tag $tag holds no tools/release/vuln-gate.sh"

step='5 (scanner)'
# Trivy takes every one of its settings from a TRIVY_<SETTING> variable as well, so the caller's environment could
# change the judgment. None of them is passed on, neither to the checks below nor to the gate.
awk 'BEGIN { for (name in ENVIRON) if (name ~ /^TRIVY_/) print name }' >"$work/settings"
while read -r name; do
    unset "$name"
    say "ignoring $name from the environment" >&2
done <"$work/settings"
command -v trivy >/dev/null 2>&1 || cannot "trivy is not installed"
pinned=$(sed -n 's/^version=//p' "$here/trivy-pin")
trivy --version >"$work/version" || cannot "trivy --version failed"
found=$(sed -n 's/^Version: *//p' "$work/version")
[ "$found" = "$pinned" ] || cannot "trivy is version '$found' and the pinned version is '$pinned'"

# The database is fetched over the network, which is known to fail: this one step is tried 3 times. Nothing else is.
step='5 (database)'
attempt=1
until trivy image --download-db-only --no-progress >&2; do
    [ "$attempt" -lt 3 ] || cannot "the vulnerability database did not download in 3 attempts"
    attempt=$((attempt + 1))
    sleep 30
done
# `trivy --version` has a block of its own for each database, each with a date. Only the vulnerability one counts.
trivy --version >"$work/version" || cannot "trivy --version failed"
updated=$(awk '/^[^ ]/ { block = $0 == "Vulnerability DB:" }
    block && $1 == "UpdatedAt:" { sub(/^ *UpdatedAt: */, ""); print; exit }' "$work/version")
[ -n "$updated" ] || cannot "trivy reports no date for its vulnerability database"
case $updated in
    [0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]\ [0-9][0-9]:[0-9][0-9]:[0-9][0-9]*\ +0000\ UTC) ;;
    *) cannot "the date of the vulnerability database is not one in UTC: $updated" ;;
esac
# The age is computed from the fields of the date: `date -d` is GNU only, and this runs on macOS too. The count of
# days is the one of the proleptic Gregorian calendar, with March as the first month so the leap day falls last.
now=$(date -u +%s)
age=$(awk -v now="$now" -v stamp="$updated" 'BEGIN {
    split(stamp, f, /[-: .]/)
    year = f[1] - (f[2] <= 2); month = (f[2] + 9) % 12
    days = 365 * year + int(year / 4) - int(year / 100) + int(year / 400) + int((153 * month + 2) / 5) + f[3] - 1
    printf "%d\n", now - ((days - 719468) * 86400 + f[4] * 3600 + f[5] * 60 + f[6])
}')
[ "$age" -le 172800 ] || cannot "the vulnerability database is more than 2 days old (updated $updated)"
say "scanner trivy $found, vulnerability database updated $updated"

step='6 (run)'
refused=
unscanned=
# judge PLATFORM DIR PUBLISHED: the release's gate on one set. All it says goes to stderr. Its status 1 is a refusal;
# it uses it both for a finding and for a gate that could not run, so its own reason is quoted and nothing is claimed.
judge() {
    : >"$work/gate.out"
    gate_status=0
    sh "$gate" "$1" "$2" "$3" >>"$work/gate.out" 2>&1 || gate_status=$?
    cat "$work/gate.out" >&2
    case $gate_status in
        0) say "$1: clean" ;;
        1)
            refused=yes
            # The gate ends every refusal with the same closing line, which names no cause: the reason is the line
            # before it. A gate that stopped without that line is quoted by its last line.
            reason=$(awk '$0 == "vuln-gate: the release is not to be published" { exit } { last = $0 }
                END { print last }' "$work/gate.out")
            say "$1: refused by the release's gate"
            say "$1: gate said: $reason"
            ;;
        *)
            unscanned=yes
            say "could not scan: step $step: the gate ended with status $gate_status on $1"
            ;;
    esac
}
# Both sets are always judged, and a refusal of one wins over a gate that broke on the other.
judge linux-x86_64 "$work/linux" "$work/assets/SHA256SUMS"
judge macos-arm64 "$work/macos" "$work/macos.published"
[ -z "$refused" ] || end 1
[ -z "$unscanned" ] || end 3
end 0
