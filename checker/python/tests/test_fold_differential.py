"""The answers of the fold commands are the answers of the last release, over generated stores.

The package at the last release (`release_base.LAST_RELEASE`) is imported next to the current one (`release_tree`) and both answer the same inputs, line for
line: over `random_store(seed)` as the store is and as one full compaction leaves it, the commands `fold`, `head`,
`check-act`, `recheck-act`, `enrolled`, `pool`, `agree-points`, `compact`, `genesis-check` and `genesis-aids`, with one stand-in verifier class behind
each package's own memo. An answer that differs by one byte is a failure. Where `test_fold_identity` shows the
code of the fold is the code of the tag, this shows the answers are, and it is the one that covers a change outside
that code (a new import path, the data a rule reads, a command that wraps one).

A store holds the documents of one profile the release implements: seed `s` draws the production hash number
`s % n` of the release's `n` editions (`profile_of`), so a run of `n` seeds covers every edition at the cost of one
store each, and both packages accept every one of them. The default run covers `DEFAULT_SEEDS` stores; `HANDSAL_DIFF_SEEDS` names a larger count for the evidence run, and it
is the only place a count is set.
"""
import importlib.util
import json
import os
import random
import unittest
from collections import namedtuple
from unittest import mock

import handsal_check as current
from handsal_check import encoding, errors, genesis, schema, snapshot

from . import release_base, release_tree
from .release_base import LAST_RELEASE
from .act_builder import FakeVitni, head_of, kid_of
from .checkact_world import NOW, Scenario, probe_for
from .fold_commands import COMMAND_MODULES
from .fold_world import World
from .genesis_fixtures import point
from .store_world import compacted, random_store, snap_of

DEFAULT_SEEDS = 8
SEEDS = int(os.environ.get("HANDSAL_DIFF_SEEDS", DEFAULT_SEEDS))
CONTROL_SEEDS = (51, 54)   # plain stores in which the planted edit of `Control` changes answers and the edited tree still answers:
# about one in fifty (the edit more often lets two resolves choose different children, FO-24, and the edited tree raises)
OVERRIDE_SEEDS = (37, 47)   # `overrides` stores in which an override's effectiveness decides the answers: about one in ten
OPENING_FLOOR = 0.9   # of the store forms, at least this share must open: a generator that refused most would compare refusals
MODULES = COMMAND_MODULES   # the list `test_fold_identity` computes its closure from
OPEN_STORE = ("pool", "agree-points", "compact")   # these read a store of the profile whose documents it holds
TIMED = ("now", "seen", "synced_at", "tip_statement", "next")
UNLISTED = "zed"   # a member id no store lists
UNKNOWN_ID = encoding.hashstr(b"no such id")   # a hash string no store holds
DEVICES = ("alice", "alice2", "bob2", "alice3", "frank")   # a device of the original and keys the generator adds


class Side:
    """One package, asked through the `parse_input` and `run` of each command module."""

    def __init__(self, package):
        self.name = package.__name__
        self.modules = {command: release_tree.module(package, name) for command, name in MODULES.items()
                        if importlib.util.find_spec("%s.%s" % (package.__name__, name)) is not None}
        self.verifier = release_tree.module(package, "verifier")
        self.errors = release_tree.module(package, "errors")
        self.render_size = release_tree.module(package, "render_genesis").render_size
        profiles = release_tree.module(package, "profiles")
        self.profiles = profiles.ProfileSet([
            profiles.Edition(profiles.Version(v.position, v.label, v.reg, frozenset()), production, fixture)
            for v, production, fixture in profiles.load().editions()])

    def answer(self, command, value):
        """The line `command` answers for `value`: its output as sorted JSON, or the refusal that stopped it."""
        module = self.modules[command]
        memo = self.verifier.Memoized(FakeVitni())
        try:
            out = module.run(module.parse_input(value), self.profiles, command in OPEN_STORE, memo, self.render_size)
        except (self.errors.Malformed, self.errors.Refused) as err:
            return "%s %s" % (type(err).__name__, getattr(err, "code", err))
        return json.dumps(out, sort_keys=True)


def profile_of(package, seed):
    """The production hash seed `seed` draws among the editions `package` implements: the profile its store is built
    for. Every edition is drawn in turn, so the stores include those of the oldest organizations the release serves."""
    hashes = release_tree.module(package, "profiles").load().production_hashes()
    return hashes[seed % len(hashes)]


def members(path):
    """The member ids of the original of the pinned path, in the order it lists them."""
    return [m["id"] for m in path[0]["doc"]["members"]]


def places_asked(path, heads):
    """The ids `place` is asked of over the pinned `path`: the two real heads of the draw, the hash of the document that
    opens every epoch (position 0 of each, so a root of an earlier epoch is asked), and one id no store holds."""
    roots = [genesis.doc_hash(e["doc"]) for e in path]
    return list(dict.fromkeys([head for head in heads if schema.is_hashstr(head)] + roots + [UNKNOWN_ID]))


def inputs(snap, heads, scenario):
    """`(command, value)` for every command over the store `snap`: the store-level commands once, and the pin-level
    ones for every open document, with a view at each of `heads` (two real heads and one that is no node)."""
    out = []
    closed = {e["doc"].get("prev") for e in snap.docs}
    index = snapshot.by_hash(snap)
    base = {"acts": list(snap.acts), "docs": list(snap.docs), "org": snap.org}
    out.append(("compact", base))
    out.append(("pool", dict(base, agree=point("alice.agree"))))
    out.append(("agree-points", base))
    for key in index:
        if key in closed:
            continue
        path = snapshot.path_to(index, key)
        lineage = [{"doc": e["doc"], "sigs": e["sigs"]} for e in path]
        pin = probe_for(path[-1]["doc"], snap.org)
        out.append(("fold", {"acts": list(snap.acts), "lineage": lineage, "org": snap.org, "pin": pin}))
        out.append(("genesis-check", {"acts": list(snap.acts), "lineage": lineage}))
        out.append(("genesis-aids", {"acts": list(snap.acts), "lineage": lineage}))
        asked = {"acts": list(snap.acts), "lineage": lineage, "now": NOW, "org": snap.org, "next": "no", "pin": pin,
                 "synced_at": NOW, "tip_statement": None}
        out.append(("head", asked))
        for person in members(path) + [UNLISTED]:
            out.append(("person-points", dict(asked, person=person)))
        for node_id in places_asked(path, heads):
            out.append(("place", dict(asked, id=node_id)))
        for device in DEVICES:
            out.append(("enrolled", dict(asked, device_kid=kid_of(device))))
        for head in heads:
            value = scenario.value(scenario.verdict(head=head_of(head)), acts=list(snap.acts), lineage=lineage, pin=pin,
                                   next="no")
            out.append(("check-act", value))
            out.append(("recheck-act", {k: v for k, v in value.items() if k not in TIMED}))
    return out


def stores(seeds, old, shapes=(False, True)):
    """`(seed, form, snapshot, heads)` for each of the `seeds`: the store the generator draws under the profile
    `profile_of(old, seed)`, and the same seed with
    the `overrides` shape added (`shapes` says which of the two), each raw and compacted when a full compaction
    accepts it."""
    for seed in seeds:
        for overrides in shapes:
            store = random_store(seed, profile_of(old, seed), overrides=overrides)
            snap = snap_of(store.acts, store.docs, store.org)
            rng = random.Random(seed)
            heads = rng.sample(store.ids, min(2, len(store.ids))) + ["A" * 43]
            name = "overrides " if overrides else ""
            yield seed, name + "raw", snap, heads
            try:
                gone = compacted(snap)
            except errors.Refused:
                continue   # a store that compaction refuses has no compacted form: its raw form is all there is
            yield seed, name + "compacted", gone, heads


def answered(line):
    """Whether an `answer` line is an answer and not a refusal: a refused store does not raise, it answers JSON with
    a `reason` and a null `active`, where a store that opens answers a list (the answer of an open store carries the
    reason `ok`, so the reason alone does not tell)."""
    return not line.startswith(("Refused", "Malformed")) and json.loads(line).get("active") is not None


Compared = namedtuple("Compared", "answers differences forms opened skipped")


def compare(old, new, seeds, shapes=(False, True)):
    """The `Compared` of the packages `old` and `new` over the stores of the `seeds`: how many answers, the
    differences, how many store forms and how many of them `old` opened (its `agree-points` gave an answer, not a `reason`),
    and the `skipped` commands: those of `MODULES` that `old` has no module for, which are the edition's new commands and
    are not asked."""
    sides = Side(old), Side(new)
    skipped = frozenset(command for command in MODULES if command not in sides[0].modules)
    scenarios = {}
    compared, differences, forms, opened = 0, [], 0, 0
    for seed, form, snap, heads in stores(seeds, old, shapes):
        profile = profile_of(old, seed)
        scenario = scenarios.setdefault(profile, Scenario(World(profile=profile)))
        forms += 1
        for command, value in inputs(snap, heads, scenario):
            if command in skipped:
                continue
            then, now = (side.answer(command, value) for side in sides)
            compared += 1
            if command == "agree-points" and answered(then):
                opened += 1
            if then != now:
                differences.append({"seed": seed, "form": form, "command": command, "old": then[:160], "new": now[:160]})
    return Compared(compared, differences, forms, opened, skipped)


class Loading(unittest.TestCase):
    def test_the_tag_is_a_package_of_its_own_with_its_own_data(self):
        old = release_tree.load(LAST_RELEASE)
        self.assertEqual(old.__name__, release_tree.name_of(LAST_RELEASE))
        self.assertIsNot(release_tree.module(old, "verifier"), release_tree.module(current, "verifier"))
        self.assertNotEqual(release_tree.module(old, "coredata").DATA_DIR, release_tree.module(current, "coredata").DATA_DIR)
        self.assertEqual(release_tree.module(old, "coredata").PACKAGED.joinpath("core-manifest.json").read_bytes(),
                         (release_tree.module(old, "coredata").DATA_DIR / "core-manifest.json").read_bytes())


    def test_the_seeds_draw_every_edition_the_release_implements(self):
        old = release_tree.load(LAST_RELEASE)
        hashes = release_tree.module(old, "profiles").load().production_hashes()
        self.assertGreater(len(hashes), 1)
        self.assertEqual([profile_of(old, seed) for seed in range(len(hashes))], list(hashes))
        self.assertEqual({profile_of(old, seed) for seed in range(2 * len(hashes))}, set(hashes))

    def test_an_edit_that_matches_nothing_is_an_error(self):
        for old in ("no such text in the module", "def "):
            with self.subTest(old=old), self.assertRaises(ValueError):
                release_tree.load_edited(LAST_RELEASE, "resolve", old, "x")


def commands_of(modules):
    """The commands of `COMMAND_MODULES` that the modules `modules` implement."""
    return frozenset(command for command, name in MODULES.items() if name in modules)


def new_commands():
    """The commands the edition waiting for its tag adds: the base release has no module for them."""
    return commands_of((release_base.EVALUATION_CHANGE or {"new_files": ()})["new_files"])


class Inputs(unittest.TestCase):
    def test_person_points_is_asked_of_every_member_of_the_original_and_of_one_the_fold_does_not_list(self):
        """The command is compared from the tag that has it on: its input is `head`'s and a `person`."""
        store = random_store(0, profile_of(release_tree.load(LAST_RELEASE), 0))
        snap = snap_of(store.acts, store.docs, store.org)
        rows = inputs(snap, ["A" * 43], Scenario(World()))
        asked = [value for command, value in rows if command == "head"]
        persons = [value for command, value in rows if command == "person-points"]
        self.assertGreater(len(asked), 0)
        original = next(e["doc"] for e in snap.docs if e["doc"].get("prev") is None)
        members = {m["id"] for m in original["members"]}
        self.assertGreater(len(members), 1)
        for head_value in asked:
            got = [value["person"] for value in persons if {k: v for k, v in value.items() if k != "person"} == head_value]
            self.assertEqual(sorted(got), sorted(members | {UNLISTED}), "every member and one the fold does not list")


    def test_place_is_asked_of_every_head_of_the_draw_every_epoch_root_and_one_unknown_id(self):
        """The command is compared from the tag that has it on: its input is `head`'s and an `id`."""
        store = random_store(0, profile_of(release_tree.load(LAST_RELEASE), 0))
        snap = snap_of(store.acts, store.docs, store.org)
        real = {store.ids[0], store.ids[-1]}
        rows = inputs(snap, sorted(real) + ["A" * 43], Scenario(World()))
        asked = [value for command, value in rows if command == "head"]
        placed = [value for command, value in rows if command == "place"]
        self.assertGreater(len(asked), 0)
        for head_value in asked:
            got = [value["id"] for value in placed if {k: v for k, v in value.items() if k != "id"} == head_value]
            roots = {genesis.doc_hash(e["doc"]) for e in head_value["lineage"]}
            self.assertEqual(len(got), len(set(got)), "no id is asked twice")
            self.assertEqual(set(got), real | roots | {UNKNOWN_ID})
            self.assertTrue(all(schema.is_hashstr(i) for i in got), "an id that is no hash string is malformed_input")


class Differential(unittest.TestCase):
    def test_the_answers_of_the_tag_and_of_this_tree_are_the_same(self):
        result = compare(release_base.admitted(), current, range(SEEDS))
        self.assertGreater(result.answers, 0)
        self.assertEqual(result.skipped, new_commands(), "a command is skipped only because its module is new")
        self.assertEqual(result.differences, [], "%d of %d answers differ" % (len(result.differences), result.answers))
        self.assertGreaterEqual(result.opened, OPENING_FLOOR * result.forms,
                                "only %d of %d store forms open" % (result.opened, result.forms))

    def test_the_overrides_stores_in_which_effectiveness_decides_the_answers_are_the_same(self):
        """The default seeds hold no `overrides` store whose answers depend on whether an override is effective, so
        two that do are named: the control below shows the comparison reacts when that judgement is wrong."""
        result = compare(release_tree.load(LAST_RELEASE), current, OVERRIDE_SEEDS, shapes=(True,))
        self.assertEqual(result.differences, [], "%d of %d answers differ" % (len(result.differences), result.answers))


def effect_problems(change, seeds):
    """What is wrong with the effect of `change` (an `AnswerChange`) over `seeds`: its edits move no answer of the
    release (the entry says nothing), or move the answers of a command other than its own (the edit is wider than the
    change it states)."""
    base = release_tree.load(LAST_RELEASE)
    result = compare(base, release_tree.load_rewritten(LAST_RELEASE, change.edits), seeds)
    moved = {d["command"] for d in result.differences}
    if not moved:
        return ["%s: its edits change no answer over %d answers" % (change.command, result.answers)]
    if moved != {change.command}:
        return ["%s: its edits move %s" % (change.command, sorted(moved))]
    return []


class AnswerChanges(unittest.TestCase):
    """The answer changes of the edition waiting for its tag: what the list says is what it does, and it ends with the tag."""
    CHOSEN = "        return {x.choose for x in self.at(node) if self.current(x)}"

    def planted(self, command, edits):
        return release_base.AnswerChange(release_base.PENDING_EDITION, command, "CF-16", "planted for a control", edits)

    def test_each_change_moves_its_command_and_only_it(self):
        for change in release_base.ANSWER_CHANGES or ():
            with self.subTest(command=change.command):
                self.assertEqual(effect_problems(change, range(SEEDS)), [])

    def test_the_list_lasts_only_until_its_tag(self):
        catalog = json.loads(release_base.CATALOG.read_text(encoding="utf-8"))
        self.assertEqual(release_base.answer_change_problems(release_base.ANSWER_CHANGES, catalog,
                                                             release_base.spec_ids()), [])

    def test_an_entry_whose_edit_moves_one_command_and_only_it_passes(self):
        """No device counts in an open epoch: only `agree-points` reads the devices of `_active`."""
        change = self.planted("agree-points", (("agreepoints", "for leaf in fork.frontier(found)", "for leaf in []"),))
        self.assertEqual(effect_problems(change, range(DEFAULT_SEEDS)), [])

    def test_an_entry_whose_edit_moves_a_second_command_fails(self):
        change = self.planted("fold", (("resolve", self.CHOSEN, "        return {x.choose for x in self.at(node)}"),))
        problems = effect_problems(change, CONTROL_SEEDS)
        self.assertEqual(len(problems), 1)
        self.assertIn("its edits move", problems[0])
        self.assertIn("agree-points", problems[0])

    def test_an_entry_whose_edit_changes_nothing_fails(self):
        change = self.planted("fold", (("resolve", self.CHOSEN, self.CHOSEN),))
        self.assertEqual(len(effect_problems(change, CONTROL_SEEDS)), 1)
        self.assertIn("change no answer", effect_problems(change, CONTROL_SEEDS)[0])


class Skipping(unittest.TestCase):
    """A command whose module the base release lacks is not compared: it is the edition's new command."""

    def test_a_command_with_no_module_in_the_release_is_skipped_and_named(self):
        with mock.patch.dict(MODULES, {"no-such-command": "no_such_module"}):
            old = release_tree.load(LAST_RELEASE)
            self.assertNotIn("no-such-command", Side(old).modules)
            result = compare(old, current, [0], shapes=(False,))
        self.assertEqual(result.skipped, frozenset({"no-such-command"}) | new_commands())   # and the edition's own new ones
        self.assertGreater(result.answers, 0)
        self.assertEqual(result.differences, [])

    def test_a_release_that_has_every_module_skips_nothing(self):
        self.assertEqual(compare(current, current, [0], shapes=(False,)).skipped, frozenset())

    def test_the_last_release_skips_the_new_commands_of_the_edition_and_no_other(self):
        self.assertEqual(compare(release_tree.load(LAST_RELEASE), current, [0], shapes=(False,)).skipped, new_commands())


class Control(unittest.TestCase):
    """A comparison is real if a changed rule makes it fail."""

    def test_a_copy_of_the_tag_whose_resolves_ignore_whether_they_are_current_gives_different_answers(self):
        edited = release_tree.load_edited(LAST_RELEASE, "resolve", "{x.choose for x in self.at(node) if self.current(x)}",
                                       "{x.choose for x in self.at(node)}")
        result = compare(release_tree.load(LAST_RELEASE), edited, CONTROL_SEEDS)
        self.assertGreater(len(result.differences), 0, "no answer of %d changed" % result.answers)
        self.assertIn("fold", {d["command"] for d in result.differences})

    def test_a_copy_of_the_tag_in_which_no_override_is_effective_gives_different_answers_on_the_overrides_stores(self):
        """`_effective` always empty: a resolve that overturns another is then never current. Only a store whose
        resolve names its overrides and has no other resolve at its fork reacts, and the draw makes about one in ten."""
        edited = release_tree.load_edited(LAST_RELEASE, "resolve", "        return named\n", "        return set()\n")
        result = compare(release_tree.load(LAST_RELEASE), edited, OVERRIDE_SEEDS, shapes=(True,))
        self.assertGreater(len(result.differences), 0, "no answer of %d changed" % result.answers)
        self.assertIn("fold", {d["command"] for d in result.differences})


if __name__ == "__main__":
    unittest.main()
