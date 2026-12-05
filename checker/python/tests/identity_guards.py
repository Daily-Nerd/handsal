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


def _drop_docstring(tree):
    """Remove the module docstring, the prose of a change that has none of its own behaviour."""
    if tree.body and isinstance(tree.body[0], ast.Expr) and isinstance(getattr(tree.body[0], "value", None), ast.Constant) \
            and isinstance(tree.body[0].value.value, str):
        tree.body = tree.body[1:]


def frontier_in_fork(tree, side):
    """fork.py: `fork.frontier` and the optional `start` of `walk`, nothing else. Edition-5 brings agree-points in line
    with CF-16 S7 (vector `agp/added-on-branch-a-nested-resolve-discarded`): it counts the nodes the walk reaches from
    each candidate, and the answers change only as `ANSWER_CHANGES` states. The new tree loses `frontier` and `walk`
    goes back to its one parameter and `epoch.root`; both lose the module docstring."""
    _drop_docstring(tree)
    if side == "old":
        return True
    found = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "frontier"]
    tree.body = [node for node in tree.body if node not in found]
    walks = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "walk"]
    if not found or len(walks) != 1:
        return False
    args = walks[0].args
    if [arg.arg for arg in args.args] != ["epoch", "start"] or len(args.defaults) != 1:
        return False
    args.args, args.defaults = args.args[:1], []
    starts = [stmt for stmt in walks[0].body if isinstance(stmt, ast.Assign) and isinstance(stmt.value, ast.IfExp)]
    if len(starts) != 1:
        return False
    starts[0].value = starts[0].value.body
    return True


def frontier_in_agreepoints(tree, side):
    """agreepoints.py: `active` takes the nodes of `fork.frontier` where it took those of `_leaves`, which applied no
    resolve below a fork (CF-16 S7, edition-5; the answers change only as `ANSWER_CHANGES` states). The old tree loses
    `_leaves` and calls `fork.frontier(found)`; both lose the module docstring."""
    _drop_docstring(tree)
    replacement = ast.parse("fork.frontier(found)", mode="eval").body

    class Swap(ast.NodeTransformer):
        def visit_Call(self, node):
            if isinstance(node.func, ast.Name) and node.func.id == "_leaves":
                return replacement
            self.generic_visit(node)
            return node

    if side == "old":
        tree.body = [node for node in tree.body if not (isinstance(node, ast.FunctionDef) and node.name == "_leaves")]
        Swap().visit(tree)
        return True
    return any(ast.dump(node) == ast.dump(replacement) for node in ast.walk(tree)) \
        and not any(isinstance(node, ast.FunctionDef) and node.name == "_leaves" for node in tree.body)
