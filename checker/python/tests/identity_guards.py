"""The named exceptions of `test_fold_identity`, built so that two of them on one file compose.

A file of the fold's closure that differs from the tag must be named, either in `EXCEPTIONS` with a tuple of maskers
or in the one edition-scoped `EVALUATION_CHANGE` of `test_fold_identity`. A masker is `mask(tree, side)`: it takes the
syntax tree of the old text (`side` is "old") or of the new (`side` is "new"), removes or evens out exactly the one
change it names, and says whether it found that change in the new tree. The check applies every masker of the file to
both trees in turn and requires the two to be equal, so a file with two changes passes only with both maskers, each
change adds its own to the tuple and nothing has to be merged by hand, and a masker that finds nothing in the new tree
fails (a guard for a change that is gone is stale). The first docstring line of a masker says what it admits and why.

A module that is new is not a change to a file of the tag: `NEW_FILES` maps it to `guard(new_text)`, which compares it
with the tag itself and raises AssertionError on anything else.

`LAST_RELEASE` (`release_base`, read from the catalog) is the last release, the base every closure file is compared
with. Every masker and guard that named a change now inside the tag was removed with the move to it: a guard for a change the tag already holds is a no-op.
"""
import ast

from .release_base import LAST_RELEASE   # re-exported: the one name of the last release


def check_exception(maskers, old, new):
    """Raise AssertionError unless `new` is `old` plus exactly the changes of `maskers` (texts of one module)."""
    old_tree, new_tree = ast.parse(old), ast.parse(new)
    for mask in maskers:
        if not mask(new_tree, "new"):
            raise AssertionError("%s finds nothing to remove" % mask.__name__)
        mask(old_tree, "old")
    if ast.dump(old_tree) != ast.dump(new_tree):
        raise AssertionError("more than %s" % ", ".join(mask.__name__ for mask in maskers))
