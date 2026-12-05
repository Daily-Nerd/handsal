"""What the guards that compare with a release compare with: the last release, and the edition waiting for its tag.

`LAST_RELEASE` is the tag of the newest row of the catalog, so it moves when the edition cut appends a row and nothing
else is edited. `PENDING_EDITION` is the label of the edition after it, the one a list scoped to an edition may name.
Every guard that reads a release (`identity_guards`, `test_fold_identity`, `test_fold_differential`, `sync_worlds`)
imports them from here; a second name for the same thing is a test failure (`test_release_base`).

`ANSWER_CHANGES` is the one place an answer may differ from the last release while the edition that changes it waits
for its tag. It is None outside such an edition. An entry names the command, the requirement of the spec that says the
new answer, the reason, and the edit of the release's source that states the change (`release_tree.load_rewritten`):
the differential then holds the current tree to the release with those edits applied (`admitted`), on every seed, and
the entry cannot outlive its tag (`answer_change_problems`). A list of seeds or of outputs is never an allowance.
"""
import json
import re
from collections import namedtuple
from pathlib import Path

from . import release_tree
from .fold_commands import COMMAND_MODULES

SPEC = Path(__file__).resolve().parents[3] / "spec"
CATALOG = Path(__file__).resolve().parents[1] / "src" / "handsal_check" / "data" / "profiles" / "catalog.json"


def pending_edition(rows):
    """The label of the edition after the catalog `rows`: `edition-N` with N one more than the number of rows. A row
    whose label is not `edition-N` in its place is an error, never a guess."""
    for position, row in enumerate(rows, 1):
        if row["label"] != "edition-%d" % position:
            raise ValueError("row %d of the catalog is %r, not 'edition-%d'" % (position, row["label"], position))
    if not rows:
        raise ValueError("the catalog has no row: there is no last release (labels are 'edition-N')")
    return "edition-%d" % (len(rows) + 1)


_ROWS = json.loads(CATALOG.read_text(encoding="utf-8"))
LAST_RELEASE = _ROWS[-1]["tag"]
PENDING_EDITION = pending_edition(_ROWS)


AnswerChange = namedtuple("AnswerChange", "edition command spec_id reason edits")   # edits: (module, old, new) of the release

# The release counted the leaves under the candidates of an unresolved fork without applying a current resolve below
# them (the text of `agreepoints._leaves` of the release). CF-16 counts the nodes the walk reaches from each candidate.
# `LEAVES_BY_THE_WALK` states that as a work-list over `resolve.Resolves`, with none of the code of `fork.frontier`.
LEAVES_AT_RELEASE = """    below = []
    for top in (found.nodes[child] for child in walked.fork.candidates):
        below.extend(node for node in [top] + tree.subtree(top) if not node.children)
    return below
"""
LEAVES_BY_THE_WALK = """    from . import resolve
    resolves, below, work = resolve.Resolves(found), [], [found.nodes[child] for child in walked.fork.candidates]
    while work:
        node = work.pop()
        if not node.children:
            below.append(node)
        elif len(node.children) == 1:
            work.append(node.children[0])
        else:
            chosen = resolves.chosen(node)
            if chosen:
                work.extend(found.nodes[child] for child in chosen)
            else:
                work.extend(node.children)
    return below
"""

# None outside an edition that moves an answer on purpose; at the tag of its edition it must be None again.
ANSWER_CHANGES = (
    AnswerChange(PENDING_EDITION, "agree-points", "CF-16",
                 "a device added only on a branch a current resolve discarded below an unresolved fork is `pool` and "
                 "not `active`: the walk applies the current resolves at every depth",
                 (("agreepoints", LEAVES_AT_RELEASE, LEAVES_BY_THE_WALK),)),
)


def spec_ids():
    """The ids the spec defines: the `### XX-n` headings of the files of `spec/`."""
    found = set()
    for path in sorted(SPEC.glob("*.md")):
        found.update(re.findall(r"^### ([A-Z]+-\d+)\b", path.read_text(encoding="utf-8"), re.M))
    return found


def answer_change_problems(changes, catalog, ids):
    """What is wrong with the list `changes` given the `catalog` rows and the spec ids `ids`: an entry of an edition
    that has a tag (the list outlived it), of an edition that is not the pending one, for a command no fold command
    answers, for a requirement the spec does not define, without a reason or without edits, and an empty list (which
    is None). None is no list."""
    if changes is None:
        return []
    if not changes:
        return ["the list is empty: it is None"]
    pending, wrong = pending_edition(catalog), []
    for change in changes:
        if change.edition in [row["label"] for row in catalog]:
            wrong.append("%s has a tag: set ANSWER_CHANGES to None" % change.edition)
        elif change.edition != pending:
            wrong.append("%s is not the pending edition %s" % (change.edition, pending))
        if change.command not in COMMAND_MODULES:
            wrong.append("%s is no fold command of COMMAND_MODULES" % change.command)
        if change.spec_id not in ids:
            wrong.append("%s is no requirement of the spec" % change.spec_id)
        if not change.reason.strip():
            wrong.append("%s: no reason" % change.command)
        if not change.edits:
            wrong.append("%s: no edit" % change.command)
    return wrong


def admitted():
    """The base the current tree must equal: the last release with the edits of `ANSWER_CHANGES` applied, or the
    release itself when there are none."""
    edits = [edit for change in ANSWER_CHANGES or () for edit in change.edits]
    if edits:
        return release_tree.load_rewritten(LAST_RELEASE, edits)
    return release_tree.load(LAST_RELEASE)


# The one edition that changes code of the fold closure while its tag does not exist yet: `files` are modules of the
# last release it rewrites (each must differ from it), `new_files` the modules it adds (none may be at it). Every other
# file of the closure is byte-identical to the last release (`test_fold_identity`). The list vouches for no behavior
# itself: its authority is `test_fold_differential` (every answer of the package equals the answer of the last release
# with `ANSWER_CHANGES` applied, over generated stores) and the checker's conformance logs, byte-identical on every
# vector of an earlier edition. It is None when no edition is waiting for its tag, and at the tag of `edition` it must
# be None again (`test_the_evaluation_change_lasts_only_until_the_tag_of_its_edition`).
EVALUATION_CHANGE = {
    "edition": PENDING_EDITION,
    "files": ("state", "tree", "head", "pinned", "rules_time"),
    "new_files": ("personpoints",),
    "authority": "test_fold_differential (every answer equals the last release with ANSWER_CHANGES applied) and the "
                 "checker conformance logs, byte-identical on every vector of an earlier edition",
}
