#!/bin/sh
# Sign the pending owner-signed vectors with production keys that live only in the memory of one process (PRODK,
# CF-08, T8.6, T15.10). One command from a clean checkout of the commit to be tagged:
#
#   sh tools/release/prodk.sh [--task ID] OUT
#
# OUT must not exist or be empty, and must be outside the repository. It receives, and keeps for the vault, everything the run makes outside the
# repository: the two vitni verifiers (OUT/vitni), the staged vectors (OUT/stage, until they are installed), the logs
# (OUT/logs), the two proofs (OUT/proof-before, OUT/proof) and the public report and evidence note (OUT/evidence). ID is the task row the note
# names (for example a ticket number); without it the note names none. This script never commits, tags or pushes: the signed files
# and the rewritten spec/MANIFEST.json are left in the working tree for the owner to review and commit.
#
# What it does, in order. Nothing here needs elevated rights, a password or Touch ID.
#   0 refusals            before anything runs: no argument but OUT, an OUT inside the repository, a tree with tracked changes or
#                         untracked build inputs, an OUT that holds anything, production vectors already there
#   1 verifiers           pl_build_verifiers of proof-lib.sh (the same build as proof-verifiers.sh): the Go verifier through
#                         tools/release/build-vitni.sh for this machine, the TypeScript verifier from the same pinned
#                         source, installed from its lock file: both judge every signed act
#   2 preflight           the catalog shows no hole and every owner-signed id pending, the manifest and the pins hold
#   3 proof before        final-proof.sh --before-prodk OUT: the whole list of checks (15 to 25 minutes), on the clean tree,
#                         BEFORE any key exists. Every check that does not read the drawn vectors can fail only here.
#   4 confirmation        you type one phrase
#   5 sign                ONE python process draws the production signing keys from the operating system's random
#                         source, in memory only, has both verifiers judge every act, signs the vectors into OUT/stage,
#                         scans for the scalars, and ends. THE KEYS EXIST ONLY INSIDE THAT PROCESS.
#   6 harness             the staged vectors, the checker, both verifiers: all must pass or the stage is removed
#   7 install             the files into conformance/vectors/prod, then spec/MANIFEST.json
#   8 proof after         final-proof.sh --after-draw OUT: only the steps that read the drawn vectors (the catalog, the
#                         manifest, the pins, the harness of the checker and both signers over the installed files, the
#                         tests that read them): a few minutes, not the whole list again
#   9 evidence            OUT/evidence/prodk-evidence.md (public values only), to file with the release records
# Step 3 is the long wait, and it is spent before the irreversible step. A failure of the proof before the draw costs
# no key. OUT/proof-before and OUT/proof hold the two proofs.
#
# After a failure past step 7 the files are in the tree: do not commit, run tools/release/prodk-undo.sh, then run this
# script again with a new OUT (new keys). Allowed until the files are committed.
# Needs: git, go, node, npm, uv, and what final-proof.sh needs.
set -eu
umask 077
ulimit -c 0

pl_tool=prodk
here=$(cd "$(dirname "$0")" && pwd)
. "$here/proof-lib.sh"
repo=$(cd "$here/../.." && pwd -P)

task=
out=
while [ $# -gt 0 ]; do
    case $1 in
        --task)
            [ $# -ge 2 ] || pl_refuse "--task needs an id"
            task=$2
            shift 2
            ;;
        -*) pl_refuse "unknown option: $1" ;;
        *)
            [ -z "$out" ] || pl_refuse "one output directory only"
            out=$1
            shift
            ;;
    esac
done
[ -n "$out" ] || pl_refuse "usage: prodk.sh [--task ID] OUT"
if [ -n "$task" ]; then
    printf '%s\n' "$task" | grep -Eq '^[A-Za-z0-9.]+$' || pl_refuse "the task id is not letters, digits and dots: $task"
fi
prod=$repo/conformance/vectors/prod
if [ -d "$prod" ] && [ -n "$(ls -A "$prod")" ]; then
    pl_refuse "$prod already holds files: the production keys sign once. Remove them only if you mean to sign again (sh tools/release/prodk-undo.sh)."
fi
pl_new_out "$out" "$repo"
out=$pl_out
stage=$out/stage
evid=$out/evidence
logs=$out/logs
mkdir -p "$evid" "$logs"
cd "$repo"
head=$(git rev-parse HEAD)
branch=$(git rev-parse --abbrev-ref HEAD)
pl_say "repo     $repo"
pl_say "branch   $branch   commit $head"
pl_say "output   $out"

pl_hdr "1 the two vitni verifiers, built from the pinned source"
pl_build_verifiers "$out"

pl_hdr "2 preflight"
$pl_uv sync --project checker/python >/dev/null 2>&1 || pl_die "uv sync of the checker failed"
count=$(pl_owner_signed_count "$repo")
# only the holes are compared (the catalog's pending ids are listed apart);
# that no owner-signed id has a file yet is the empty production directory
catalog_line=$($pl_uv run python -I tools/check_catalog.py | tail -n 1)
pl_expect "catalog before: no hole" "0 holes" "${catalog_line%%,*}"
pl_expect "no owner-signed vector exists yet" "0" "$(ls "$repo/conformance/vectors/prod" 2>/dev/null | wc -l | tr -d ' ')"
pl_expect "bundle manifest matches the tree" "bundle manifest: ok" "$($pl_uv run python -I tools/manifest.py --check | tail -n 1)"
pl_expect "pins match the core files" "pins ok" "$($pl_uv run python -I tools/repin.py --check | tail -n 1)"
pl_say "production profile the vectors will name: $($pl_uv run python -I tools/manifest.py | sed -n 's/^production  *//p')"
pl_finish || pl_die "preflight failed; nothing was signed"

pl_hdr "3 proof before the draw (the whole list; 15 to 25 minutes; no key exists yet)"
before_rc=0
sh "$here/final-proof.sh" --before-prodk "$out" || before_rc=$?
[ "$before_rc" -eq 0 ] || pl_die "The proof before the draw failed (read $out/proof-before). Nothing was signed and no key exists. Fix the cause, then run this script again with a new output directory."

pl_hdr "4 confirmation"
cat <<MSG
You are about to draw the production keys and sign the $count vectors.

  - The private scalars will exist only in memory of one process and vanish when it ends. They are
    written nowhere: no file, no log, no argument.
  - The vector files and a public report are the only results.
  - The keys can never sign again. Running this again draws NEW keys and needs the files removed
    first (prodk-undo.sh). Doing that is allowed until you commit or tag; after a tag it would change the
    published bundle.
  - Run it in this Terminal, not under a recorder, screen share or session logger.

MSG
printf 'Type exactly   sign production vectors   and press Return: '
answer=
read -r answer || :
[ "$answer" = "sign production vectors" ] || pl_die "not confirmed; nothing was done"

pl_hdr "5 sign (one process, keys in memory only)"
(cd "$repo" && $pl_uv run --project conformance/vectors/_gen python -I conformance/vectors/_gen/make_prodk.py \
    --out "$stage" --evidence "$evid/prodk-evidence.json" \
    --scan-root "$repo/conformance" --scan-root "$repo/spec" --scan-root "$logs" \
    --vitni-go "$pl_go" --vitni-ts "$pl_node $pl_cli") || pl_die "signing failed; no vector was written and no key exists"
pl_say "the signing process has ended: the production signing keys no longer exist anywhere"

pl_hdr "6 harness over the staged vectors"
pl_expect "files staged" "$count" "$(ls "$stage" | wc -l | tr -d ' ')"
pl_harness "$repo" "$stage" "$logs/harness-stage.log"
pl_expect "checker, both vitni verifiers, staged vectors" "$count vectors, 0 not passing" "$pl_harness_line"
staged_line=$pl_harness_line
if [ "$pl_fails" -ne 0 ]; then
    rm -rf "$stage" "$evid/prodk-evidence.json"
    pl_die "the staged vectors did not pass. They were removed. No key exists; run prodk.sh again (new keys, a new output directory)."
fi

pl_hdr "7 install into the working tree"
mkdir -p "$prod"
chmod 755 "$prod"
cp "$stage"/*.json "$prod"/
chmod 644 "$prod"/*.json
$pl_uv run python -I tools/manifest.py --write
pl_say "installed: $(ls "$prod" | wc -l | tr -d ' ') files in $prod; spec/MANIFEST.json rewritten"

pl_hdr "8 proof after the draw (the steps that read the drawn vectors)"
proof_rc=0
sh "$here/final-proof.sh" --after-draw "$out" || proof_rc=$?
proof_line=$(tail -n 1 "$out/proof/summary.txt" 2>/dev/null || :)
[ "$proof_rc" -eq 0 ] || pl_die "The proof after the draw failed (read $out/proof). The vectors are in the tree. Do not commit. If the cause is the signed vectors, run sh tools/release/prodk-undo.sh and run this script again with a new output directory; if it is not, fix that first."

pl_hdr "9 evidence"
set -- "$evid/prodk-evidence.json" "$evid/prodk-evidence.md" --commit "$head" --branch "$branch" --harness "$staged_line" --proof "$proof_line"
[ -z "$task" ] || set -- "$@" --task "$task"
$pl_uv run --no-project python -I "$repo/conformance/vectors/_gen/prodk_evidence.py" "$@"
pl_say "public report   $evid/prodk-evidence.json"
pl_say "note for vault  $evid/prodk-evidence.md"
pl_say
pl_say "DONE. The production signing keys have been destroyed (see the note for how, and what cannot be promised)."
pl_say "Next: review 'git status' (the vector files and spec/MANIFEST.json), file the note in the vault, then commit and open the PR."
