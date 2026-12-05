"""What the guards that compare with a release compare with: the last release, and the edition waiting for its tag.

`LAST_RELEASE` is the tag of the newest row of the catalog, so it moves when the edition cut appends a row and nothing
else is edited. `PENDING_EDITION` is the label of the edition after it, the one a list scoped to an edition may name.
Every guard that reads a release (`identity_guards`, `test_fold_identity`, `test_fold_differential`, `sync_worlds`)
imports them from here; a second name for the same thing is a test failure (`test_release_base`).
"""
import json
import re
from pathlib import Path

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
