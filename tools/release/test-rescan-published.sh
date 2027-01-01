#!/bin/sh
# Tests of the re-scan of a published release (tools/release/rescan-published.sh). The script under test is a copy in a
# throwaway repository whose tags hold the release's gate: the real vuln-gate.sh and installer. gh, trivy and sleep are
# stand-ins first on PATH that log what they were asked and answer as the control files say. The release they serve is
# built here, for both platforms. Nothing reaches the network. Run:  sh tools/release/test-rescan-published.sh
set -u

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
tmp=$(mktemp -d "${TMPDIR:-/tmp}/handsal-rescan-test.XXXXXX") || exit 2
tmp=$(cd "$tmp" && pwd -P)
trap 'chmod -R u+rwx "$tmp" 2>/dev/null; rm -rf "$tmp"' EXIT HUP INT TERM

export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.invalid GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.invalid
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null

failures=0
checks=0
check() { # name, then a command that must succeed
    name=$1
    shift
    checks=$((checks + 1))
    if "$@"; then
        :
    else
        failures=$((failures + 1))
        printf 'FAIL: %s\n' "$name"
    fi
}
has_fixed() { grep -qF -- "$1" "$2" 2>/dev/null; }
lacks_fixed() { ! grep -qF -- "$1" "$2" 2>/dev/null; }
has_line() { grep -qxF -- "$1" "$2" 2>/dev/null; }
is_empty() { [ ! -s "$1" ]; }
is_status() { [ "$status" = "$1" ]; }
py() { uv run --no-project python -I "$@"; }
sha() {
    if [ -x /usr/bin/sha256sum ]; then /usr/bin/sha256sum "$1" | cut -d' ' -f1; else /usr/bin/shasum -a 256 "$1" | cut -d' ' -f1; fi
}

# The versions of the fixture: what its trivy-pin holds, and a scanner that is not that one.
fixture_version=0.77.0
wrong_version=0.69.3

log=$tmp/calls.log
ctl=$tmp/ctl
stubs=$tmp/stubs
served=$tmp/served
repo=$tmp/repo
scratch=$tmp/scratch
script=$repo/tools/release/rescan-published.sh
mkdir -p "$ctl" "$stubs" "$served" "$scratch"

# An ignore file and a configuration file in the directory the re-scan is started from. The scanner must not run where
# it can see either one.
printf 'anything\n' >"$tmp/.trivyignore"
printf 'db:\n  repository: example.invalid/db\n' >"$tmp/trivy.yaml"

# --- the stand-ins ----------------------------------------------------------------------------------------------
{
    printf "#!/bin/sh\nLOG='%s'\nCTL='%s'\nSERVED='%s'\n" "$log" "$ctl" "$served"
    cat <<'SH'
printf 'gh %s\n' "$*" >>"$LOG"
[ -z "${TMPDIR:-}" ] || [ -d "$TMPDIR" ] || echo 'TMPDIR names no directory' >>"$LOG"
what="$1 $2"
shift 2
tag=v9.9.9
case ${1:-} in
    -* | '') ;;
    *) tag=$1 ;;
esac
[ ! -f "$CTL/tag" ] || tag=$(cat "$CTL/tag")
into=
while [ $# -gt 0 ]; do
    [ "$1" != -D ] || into=$2
    shift
done
control() { [ ! -f "$CTL/$1" ] || cat "$CTL/$1"; }
asset() {
    case $1 in
        *.tar) printf 'handsal-%s-linux-amd64.tar\n' "$tag" ;;
        *) printf '%s\n' "$1" ;;
    esac
}
case $what in
    'release view')
        [ ! -f "$CTL/unknown" ] || { echo 'release not found' >&2; exit 1; }
        printf '%s\n' "$tag"
        for f in "$SERVED"/*; do
            n=${f##*/}
            [ "$n" != "$(control unlisted)" ] || continue
            if [ -x /usr/bin/sha256sum ]; then h=$(/usr/bin/sha256sum "$f"); else h=$(/usr/bin/shasum -a 256 "$f"); fi
            digest=sha256:${h%% *}
            [ "$n" != "$(control nodigest)" ] || digest=null
            printf '%s %s\n' "$(asset "$n")" "$digest"
        done
        control extra
        ;;
    'release download')
        [ ! -f "$CTL/downloadfail" ] || { echo 'download failed' >&2; exit 1; }
        for f in "$SERVED"/*; do
            n=${f##*/}
            [ "$n" != "$(control undelivered)" ] || continue
            cp "$f" "$into/$(asset "$n")"
            [ "$n" != "$(control altered)" ] || printf 'altered' >>"$into/$(asset "$n")"
        done
        ;;
    *) exit 1 ;;
esac
SH
} >"$stubs/gh"

{
    printf "#!/bin/sh\nLOG='%s'\nCTL='%s'\nPINNED='%s'\n" "$log" "$ctl" "$fixture_version"
    cat <<'SH'
printf 'trivy %s\n' "$*" >>"$LOG"
awk 'BEGIN { for (n in ENVIRON) if (n ~ /^TRIVY_/) print "trivy saw " n }' >>"$LOG"
[ ! -f trivy.yaml ] || echo 'a configuration file is in the working directory' >>"$LOG"
[ -z "${TMPDIR:-}" ] || [ -d "$TMPDIR" ] || echo 'TMPDIR names no directory' >>"$LOG"
db_block() { # TITLE UPDATED
    printf '%s:\n  Version: 2\n  UpdatedAt: %s\n  NextUpdate: %s\n  DownloadedAt: %s\n' "$1" "$2" "$2" "$2"
}
# The layout of `trivy --version`: a database has a block only once it is on the machine.
if [ "${1:-}" = --version ]; then
    if [ -f "$CTL/version" ]; then printf 'Version: %s\n' "$(cat "$CTL/version")"; else printf 'Version: %s\n' "$PINNED"; fi
    [ -f "$CTL/downloaded" ] || exit 0
    [ -f "$CTL/nodbblock" ] || db_block 'Vulnerability DB' "$(cat "$CTL/updated")"
    db_block 'Java DB' "$(cat "$CTL/fresh")"
    exit 0
fi
if [ "${1:-}" = image ]; then
    left=0
    [ ! -f "$CTL/dbfail" ] || left=$(cat "$CTL/dbfail")
    if [ "$left" -gt 0 ]; then
        echo $((left - 1)) >"$CTL/dbfail"
        echo 'FATAL failed to download vulnerability DB' >&2
        exit 1
    fi
    : >"$CTL/downloaded"
    exit 0
fi
for last in "$@"; do :; done
platform=linux-x86_64
[ ! -f "$last/bin/handsal-pin" ] || platform=macos-arm64
printf 'scanned %s\n' "$platform" >>"$LOG"
[ ! -f .trivyignore ] || echo 'an ignore file is in the working directory' >>"$LOG"
[ ! -f "$CTL/refuse-$platform" ] || { echo 'Total: 1 (HIGH: 1, CRITICAL: 0)' >&2; exit 1; }
exit 0
SH
} >"$stubs/trivy"

printf "#!/bin/sh\nprintf 'sleep %%s\\\\n' \"\$*\" >>'%s'\n" "$log" >"$stubs/sleep"
chmod +x "$stubs/gh" "$stubs/trivy" "$stubs/sleep"

# --- the served release: the closed list of each platform, as a release publishes it ------------------------------
mk_interpreter() { # TRIPLE
    b=$tmp/fx/build-$1
    mkdir -p "$b/python/bin"
    printf 'interpreter' >"$b/python/bin/python3.13"
    mkdir -p "$tmp/fx/notes/python/licenses"
    printf 'licence text' >"$tmp/fx/notes/python/licenses/LICENSE.txt"
    (cd "$b" && tar -czf "$tmp/fx/cpython-3.13.18+20261110-$1-install_only.tar.gz" python)
    # shellcheck disable=SC2016
    py -c 'import sys; sys.path.insert(0, sys.argv[1]); import pack_licenses; pack_licenses.pack_tree(sys.argv[2], sys.argv[3])' \
        "$root/tools" "$tmp/fx/notes" "$tmp/fx/handsal-python-licenses-3.13.18+20261110-$1.tar.gz" || { echo "cannot build the licences fixture (needs uv)"; exit 2; }
}
mk_interpreter x86_64-unknown-linux-gnu
mk_interpreter aarch64-apple-darwin

linux_tar=handsal-v9.9.9-linux-amd64.tar
mkdir -p "$tmp/linuxset"
for n in vitni-verify handsal-check-server handsal-check-server.pyz; do printf 'linux %s' "$n" >"$tmp/linuxset/$n"; done
cp "$tmp"/fx/*x86_64-unknown-linux-gnu*.tar.gz "$tmp/linuxset/"
(cd "$tmp/linuxset" && tar -cf "$served/$linux_tar" -- *)
# The loose files are the macOS set. Its vitni-verify is not the one in the tar.
for n in vitni-verify handsal-pin handsal-sign handsal-ceremony handsal-link handsal-check handsal-check.pyz; do
    printf 'macos %s' "$n" >"$served/$n"
done
cp "$tmp"/fx/*aarch64-apple-darwin*.tar.gz "$served/"
cp "$root/tools/install/install-lib.sh" "$served/install-lib.sh"
printf '#!/bin/sh\n' >"$served/install-linux-server.sh"
for f in "$tmp"/linuxset/* "$served/install-lib.sh" "$served/install-linux-server.sh" "$served/$linux_tar"; do
    printf '%s  %s\n' "$(sha "$f")" "${f##*/}"
done >"$tmp/SHA256SUMS"
cp "$tmp/SHA256SUMS" "$served/SHA256SUMS"

# --- the throwaway repository: a tag with the gate, one without it, one whose gate breaks ------------------------
mkdir -p "$repo/tools/release" "$repo/tools/install"
[ ! -f "$here/rescan-published.sh" ] || cp "$here/rescan-published.sh" "$script"
cp "$here/vuln-gate.sh" "$repo/tools/release/vuln-gate.sh"
cp "$root/tools/install/install-lib.sh" "$repo/tools/install/install-lib.sh"
printf 'version=%s\n' "$fixture_version" >"$repo/tools/release/trivy-pin"
commit_as() { # TAG
    git -C "$repo" add -A && git -C "$repo" commit -q -m "$1" && git -C "$repo" tag "$1"
}
git -C "$repo" init -q
commit_as v9.9.9 || exit 2
git -C "$repo" rm -q tools/release/vuln-gate.sh
commit_as v9.9.8 || exit 2
printf '#!/bin/sh\nexit 2\n' >"$repo/tools/release/vuln-gate.sh"
commit_as v9.9.7 || exit 2
cat >"$repo/tools/release/vuln-gate.sh" <<'SH'
#!/bin/sh
[ "$1" != linux-x86_64 ] || exit 2
printf 'vuln-gate: %s\n' 'this set is refused' 'the release is not to be published' >&2
exit 1
SH
commit_as v9.9.6 || exit 2
printf '#!/bin/sh\necho "a command of the gate failed" >&2\nexit 1\n' >"$repo/tools/release/vuln-gate.sh"
commit_as v9.9.5 || exit 2
cp "$here/vuln-gate.sh" "$repo/tools/release/vuln-gate.sh"

# --- the run ----------------------------------------------------------------------------------------------------
hours_ago() { # HOURS: a database date as trivy prints one
    py -c 'import sys, datetime as d
t = d.datetime.now(d.timezone.utc) - d.timedelta(hours=float(sys.argv[1]))
print(t.strftime("%Y-%m-%d %H:%M:%S.763774809 +0000 UTC"))' "$1"
}
reset_controls() {
    rm -f "$ctl"/*
    hours_ago 1 >"$ctl/updated"
    cp "$ctl/updated" "$ctl/fresh"
}
reset_controls
run_path=$stubs:$PATH
run() {
    : >"$log"
    rm -f "$ctl/downloaded"
    (cd "$tmp" && TMPDIR="$scratch" PATH="$run_path" sh "$script" "$@") >"$tmp/out" 2>"$tmp/err"
    status=$?
}

# --- the arguments ----------------------------------------------------------------------------------------------
check "the script exists" test -f "$here/rescan-published.sh"
run v9.9.9 extra
check "two arguments are refused with status 2" is_status 2
run ""
check "an empty tag is refused with status 2" is_status 2
run '--help'
check "a tag that starts with a dash is refused with status 2" is_status 2
run 'v1/../x'
check "a tag with a slash is refused with status 2" is_status 2
check "a refused argument asks nothing of gh" lacks_fixed "gh release" "$log"
check "a refused argument prints nothing to stdout" is_empty "$tmp/out"
check "a refused argument says how it is used" has_line "rescan: usage: rescan-published.sh [TAG]" "$tmp/err"
run latest
check "a tag that does not start with v and a digit is refused with status 2" is_status 2
saved_lc_all=${LC_ALL:-}
export LC_ALL=en_US.UTF-8
run 'v1é'
if [ -n "$saved_lc_all" ]; then LC_ALL=$saved_lc_all; else unset LC_ALL; fi
check "a tag with a letter outside the list is refused with status 2, whatever the locale" is_status 2

# --- every way it cannot scan -----------------------------------------------------------------------------------
could_not() { # ROW STEP
    check "$1: status 3 (err: $(tail -n 3 "$tmp/err" 2>/dev/null))" is_status 3
    check "$1: names step $2" has_fixed "rescan: could not scan: step $2" "$tmp/out"
    check "$1: nothing is scanned" lacks_fixed "trivy rootfs" "$log"
}

reset_controls
: >"$ctl/unknown"
run v9.9.9
could_not "unknown tag" "1 (release)"

reset_controls
printf 'vitni-verify' >"$ctl/nodigest"
run v9.9.9
could_not "no digest" "1 (release)"
check "no digest: the asset is named" has_fixed "vitni-verify" "$tmp/out"

reset_controls
printf 'vitni-verify sha256:abc123\n' >"$ctl/extra"
run v9.9.9
could_not "short digest" "1 (release)"

reset_controls
printf 'nightly' >"$ctl/tag"
run
could_not "a latest release whose tag breaks the argument rule" "1 (release)"

zeros=0000000000000000000000000000000000000000000000000000000000000000
for bad in ../escape .hidden -option; do
    reset_controls
    printf '%s sha256:%s\n' "$bad" "$zeros" >"$ctl/extra"
    run v9.9.9
    could_not "asset name $bad" "1 (release)"
done

reset_controls
printf 'SHA256SUMS' >"$ctl/unlisted"
run v9.9.9
could_not "no SHA256SUMS" "1 (release)"

reset_controls
printf '%s' "$linux_tar" >"$ctl/unlisted"
run v9.9.9
could_not "no Linux tar" "1 (release)"

reset_controls
: >"$ctl/downloadfail"
run v9.9.9
could_not "download fails" "2 (download)"

reset_controls
printf 'vitni-verify' >"$ctl/altered"
run v9.9.9
could_not "digest mismatch" "2 (download)"
check "digest mismatch: the file is named" has_fixed "vitni-verify" "$tmp/out"

reset_controls
printf 'handsal-pin' >"$ctl/undelivered"
run v9.9.9
could_not "a listed file is not downloaded" "2 (download)"
check "a listed file is not downloaded: the file is named" has_fixed "handsal-pin" "$tmp/out"

reset_controls
cp "$served/$linux_tar" "$tmp/good.tar"
printf 'this is not a tar archive' >"$served/$linux_tar"
run v9.9.9
could_not "broken tar" "3 (arrange)"
cp "$tmp/good.tar" "$served/$linux_tar"

reset_controls
run v7.7.7
could_not "tag not in the clone" "4 (gate)"

reset_controls
run v9.9.8
could_not "no gate in the tag" "4 (gate)"

notrivy=$tmp/stubs-without-trivy
mkdir -p "$notrivy"
cp "$stubs/gh" "$stubs/sleep" "$notrivy/"
reset_controls
run_path=$notrivy:/usr/bin:/bin
run v9.9.9
run_path=$stubs:$PATH
could_not "no scanner" "5 (scanner)"

reset_controls
printf '%s' "$wrong_version" >"$ctl/version"
run v9.9.9
could_not "wrong version" "5 (scanner)"
check "wrong version: the one found is said" has_fixed "$wrong_version" "$tmp/out"
check "wrong version: the pinned one is said" has_fixed "$fixture_version" "$tmp/out"
check "wrong version: no database is asked for" lacks_fixed "--download-db-only" "$log"

reset_controls
echo 99 >"$ctl/dbfail"
run v9.9.9
could_not "no database" "5 (database)"
check "no database: the download is tried exactly 3 times" test "$(grep -c -- '--download-db-only' "$log")" -eq 3
check "no database: it waits 30 s between tries, and not after the last" test "$(grep -cxF 'sleep 30' "$log")" -eq 2

# The Java database has a fresh date of its own, which says nothing about the one the scan reads.
reset_controls
: >"$ctl/nodbblock"
run v9.9.9
could_not "no date" "5 (database)"

reset_controls
hours_ago 49 >"$ctl/updated"
run v9.9.9
could_not "stale database" "5 (database)"

# The age is worked out from the fields as UTC, so a date in another zone would be read wrong.
reset_controls
hours_ago 1 | sed 's/+0000 UTC$/+0200 CEST/' >"$ctl/updated"
run v9.9.9
could_not "a date that is not in UTC" "5 (database)"

# Failures no step names: a command that just fails. The status 1 of that command must not become the script's, because
# 1 says the release was refused. One fails before the first step, one in the middle.
for tool in mktemp date; do
    broken=$tmp/stubs-broken-$tool
    mkdir -p "$broken"
    printf '#!/bin/sh\nexit 1\n' >"$broken/$tool"
    chmod +x "$broken/$tool"
    reset_controls
    run_path=$broken:$stubs:$PATH
    run v9.9.9
    run_path=$stubs:$PATH
    check "unlisted failure of $tool: status 3" is_status 3
    check "unlisted failure of $tool: it says it could not scan" has_fixed "rescan: could not scan: step " "$tmp/out"
    check "unlisted failure of $tool: nothing is called refused" lacks_fixed "refused by" "$tmp/out"
done

# And one before the script knows where it is.
broken=$tmp/stubs-broken-dirname
mkdir -p "$broken"
printf '#!/bin/sh\necho /nonexistent\n' >"$broken/dirname"
chmod +x "$broken/dirname"
reset_controls
run_path=$broken:$stubs:$PATH
run v9.9.9
run_path=$stubs:$PATH
check "unlisted failure before the first line of work: status 3" is_status 3

# With stdout closed, printing fails too, also while the failure is being handled.
(cd "$tmp" && TMPDIR="$scratch" PATH="$stubs:$PATH" sh "$script" v9.9.9 >&- 2>/dev/null)
status=$?
check "nowhere to print: status 3, not the status 1 of the failed print" is_status 3

left_behind() { for d in "$scratch"/handsal-rescan.*; do [ ! -e "$d" ] || return 0; done; return 1; }
scratch_is_clean() { ! left_behind; }
check "no work directory is left behind by any run so far" scratch_is_clean

# --- a release that passes --------------------------------------------------------------------------------------
reset_controls
run v9.9.9
check "a clean release passes (err: $(tail -n 5 "$tmp/err" 2>/dev/null))" is_status 0
check "it names the release" has_line "rescan: release v9.9.9" "$tmp/out"
check "it names the scanner and the date of the database" has_line \
    "rescan: scanner trivy $fixture_version, vulnerability database updated $(cat "$ctl/updated")" "$tmp/out"
check "the Linux set is clean" has_line "rescan: linux-x86_64: clean" "$tmp/out"
check "the macOS set is clean" has_line "rescan: macos-arm64: clean" "$tmp/out"
printf '%s\n' "rescan: release v9.9.9" \
    "rescan: scanner trivy $fixture_version, vulnerability database updated $(cat "$ctl/updated")" \
    "rescan: linux-x86_64: clean" "rescan: macos-arm64: clean" >"$tmp/expected"
check "stdout is these lines, in this order, and no other" cmp -s "$tmp/expected" "$tmp/out"
check "stdout holds only rescan lines" test "$(grep -vc '^rescan: ' "$tmp/out")" -eq 0
check "what the gate says goes to stderr" has_fixed "vuln-gate: clean:" "$tmp/err"
check "both sets are scanned" test "$(grep -c '^trivy rootfs ' "$log")" -eq 2
check "one scan is of the Linux set" has_line "scanned linux-x86_64" "$log"
check "one scan is of the macOS set" has_line "scanned macos-arm64" "$log"
check "the scanner does not run where the caller's ignore file applies" lacks_fixed "an ignore file is in the working" "$log"
check "the scanner does not run where the caller's configuration file applies" \
    lacks_fixed "a configuration file is in the working" "$log"
check "the database is not left stale by a flag" lacks_fixed "--skip-db-update" "$log"
check "unfixed findings are not hidden" lacks_fixed "--ignore-unfixed" "$log"
check "gh is asked for this repository" has_fixed "-R Daily-Nerd/handsal" "$log"

# The re-scan changes directory, and what it starts after that, the gate among them, makes files under TMPDIR.
reset_controls
: >"$log"
mkdir -p "$tmp/relative-scratch"
(cd "$tmp" && TMPDIR=relative-scratch PATH="$stubs:$PATH" sh "$script" v9.9.9) >"$tmp/out" 2>"$tmp/err"
status=$?
check "a relative TMPDIR does not read as a refusal (err: $(tail -n 3 "$tmp/err" 2>/dev/null))" is_status 0
check "with a relative TMPDIR, gh and the scanner are given a directory that exists" \
    lacks_fixed "TMPDIR names no directory" "$log"

run
check "no argument means the latest release" is_status 0
check "gh is then asked for no tag" has_fixed "gh release view -R Daily-Nerd/handsal " "$log"
check "the release gh answered is named" has_line "rescan: release v9.9.9" "$tmp/out"

reset_controls
hours_ago 47 >"$ctl/updated"
run v9.9.9
check "a database 47 hours old passes" is_status 0

reset_controls
echo 2 >"$ctl/dbfail"
run v9.9.9
check "a download that fails twice and then works passes" is_status 0
check "it waited 30 s twice" test "$(grep -cxF 'sleep 30' "$log")" -eq 2

reset_controls
mkdir -p "$tmp/stubs-broken-rm"
# It fails for the re-scan's own work directory only, told by its name: the gate's directory is inside that one.
cat >"$tmp/stubs-broken-rm/rm" <<'SH'
#!/bin/sh
for last in "$@"; do :; done
case ${last##*/} in handsal-rescan.*) exit 1 ;; esac
exec /bin/rm "$@"
SH
chmod +x "$tmp/stubs-broken-rm/rm"
run_path=$tmp/stubs-broken-rm:$stubs:$PATH
run v9.9.9
run_path=$stubs:$PATH
check "a work directory that cannot be removed does not change the verdict" is_status 0
rm -rf "$scratch"/handsal-rescan.*

# --- the caller's scanner settings do not reach the scanner ------------------------------------------------------
reset_controls
export TRIVY_SKIP_DB_UPDATE=true TRIVY_DB_REPOSITORY=example.invalid/db
run v9.9.9
unset TRIVY_SKIP_DB_UPDATE TRIVY_DB_REPOSITORY
check "with the caller's scanner settings a clean release still passes" is_status 0
check "the scanner saw none of them" lacks_fixed "trivy saw " "$log"
check "the first one is named" has_line "rescan: ignoring TRIVY_SKIP_DB_UPDATE from the environment" "$tmp/err"
check "the second one is named" has_line "rescan: ignoring TRIVY_DB_REPOSITORY from the environment" "$tmp/err"
check "stdout still holds only rescan lines" test "$(grep -vc '^rescan: ' "$tmp/out")" -eq 0
check "stdout does not name them" lacks_fixed "TRIVY_" "$tmp/out"

# --- a release that is refused ----------------------------------------------------------------------------------
said='vuln-gate: trivy exited with status 1'
for pair in 'linux-x86_64 macos-arm64' 'macos-arm64 linux-x86_64'; do
    bad=${pair% *} good=${pair#* }
    reset_controls
    : >"$ctl/refuse-$bad"
    run v9.9.9
    check "$bad refused: status 1 (err: $(tail -n 5 "$tmp/err" 2>/dev/null))" is_status 1
    check "$bad refused: it is said in the script's words" has_line "rescan: $bad: refused by the release's gate" "$tmp/out"
    check "$bad refused: the gate's reason is quoted" has_fixed "rescan: $bad: gate said: $said" "$tmp/out"
    check "$bad refused: $good is still scanned and clean" has_line "rescan: $good: clean" "$tmp/out"
    check "$bad refused: $bad is not called clean" lacks_fixed "rescan: $bad: clean" "$tmp/out"
    check "$bad refused: the whole gate output is on stderr" has_fixed "vuln-gate: the release is not to be published" "$tmp/err"
    check "the closing line of the gate is not repeated" lacks_fixed "is not to be published" "$tmp/out"
    check "$bad refused: stdout holds only rescan lines" test "$(grep -vc '^rescan: ' "$tmp/out")" -eq 0
    check "the script does not call it a finding" test "$(grep -v ': gate said: ' "$tmp/out" | grep -ci finding)" -eq 0
    check "$bad refused: the lines are in the order of the platforms" test \
        "$(sed -n 's/^rescan: \([a-z0-9_-]*-[a-z0-9_]*\): .*/\1/p' "$tmp/out" | uniq | tr '\n' ' ')" = "linux-x86_64 macos-arm64 "
done

reset_controls
: >"$ctl/refuse-linux-x86_64"
: >"$ctl/refuse-macos-arm64"
run v9.9.9
check "both refused: status 1" is_status 1
check "both refused: Linux is named" has_line "rescan: linux-x86_64: refused by the release's gate" "$tmp/out"
check "both refused: macOS is named" has_line "rescan: macos-arm64: refused by the release's gate" "$tmp/out"

# The checkout's gate is not the released one: it would pass anything.
reset_controls
: >"$ctl/refuse-linux-x86_64"
printf '#!/bin/sh\nexit 0\n' >"$repo/tools/release/vuln-gate.sh"
run v9.9.9
cp "$here/vuln-gate.sh" "$repo/tools/release/vuln-gate.sh"
check "the gate of the tag judges, not the one of the checkout" is_status 1

reset_controls
run v9.9.7
check "a gate that breaks: status 3" is_status 3
for platform in linux-x86_64 macos-arm64; do
    check "a gate that breaks: $platform is reported" has_line \
        "rescan: could not scan: step 6 (run): the gate ended with status 2 on $platform" "$tmp/out"
done
check "a gate that breaks: nothing is called refused or clean" test "$(grep -cE 'refused by|: clean' "$tmp/out")" -eq 0

run v9.9.6
check "a refusal wins over a platform that could not be scanned" is_status 1
check "the platform that could not be scanned is still shown" has_line \
    "rescan: could not scan: step 6 (run): the gate ended with status 2 on linux-x86_64" "$tmp/out"
check "and so is the refusal" has_line "rescan: macos-arm64: gate said: vuln-gate: this set is refused" "$tmp/out"

run v9.9.5
check "a gate that ends 1 without its closing line is still a refusal" is_status 1
check "its last line is what is quoted" has_line "rescan: linux-x86_64: gate said: a command of the gate failed" "$tmp/out"

check "no work directory is left behind after the scans" scratch_is_clean

printf '%s checks, %s failed\n' "$checks" "$failures"
[ "$failures" = 0 ]
