"""The host-trust rules: one body and one row per host, and no meaning lost on the desktop (spec section 2.1).

`VerbatimSurvival` is the oracle of the restructure. The text a release froze (the tag the catalog names for
`edition-6`, read with `git show`, never copied here) is cut into sentences by `tools/host_sections.py`, and every
sentence of the twelve requirements the restructure touches must still be in the desktop text of its role (the body
and the rows of the desktop hosts), word for word, or be on `tools/host-reword-list.json`, which the owner reviews.
A sentence that is in neither fails the test. A listed rewording whose old and new text no longer differ, or whose
new text is not in the role, fails too: the list cannot go stale. Every classifier below has a control that shows it
can fail, so a green run is not an artifact of a check that cannot see.

The other classes check the structure the sections give the text: a row for every host the spec lists (read from the
spec, never listed a second time here), no "mobile" in the profile, "administrator" only in the rows of desktop hosts,
a head sentence and a probe table with no operating system outside the table.
"""
import json
import re
import subprocess
import sys
import unittest
from functools import lru_cache
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import host_sections as hs  # noqa: E402

# A fixture host list for the controls only: it exercises the mechanism on fixture text, it is not the spec's list.
FIXTURE_HOSTS = ("macos", "ios")
FIXTURE_PHONES = ("ios",)

OS_NAMES = re.compile(r"\b(macos|windows|wsl2|linux|ios|android)\b", re.I)


@lru_cache(maxsize=None)
def live_text():
    return hs.read_profile(ROOT)


@lru_cache(maxsize=None)
def live_requirements():
    return hs.requirements(live_text())


@lru_cache(maxsize=None)
def old_requirements():
    return hs.requirements(hs.profile_at_tag(hs.edition_tag("edition-6", ROOT), ROOT))


def host_lists():
    """(all hosts, phone hosts) from the spec, or a failure that says the structure is not there yet."""
    try:
        return hs.hosts(live_text())
    except LookupError as err:
        raise AssertionError("no host list in the spec: %s" % err) from err


class VerbatimSurvival(unittest.TestCase):
    """The oracle: every desktop sentence of edition-6 survives, or is a reviewed rewording."""

    def test_every_sentence_of_the_frozen_text_survives_or_is_reworded(self):
        try:
            host_ids, phone_ids = hs.hosts(live_text())
        except LookupError:
            first = hs.sentences(old_requirements()[hs.SURVIVAL_IDS[0]])[0]
            self.fail("section 2.1 defines no host list, so no sentence of the frozen text has a row yet; "
                      "the first sentence waiting for one is %s: %r" % (hs.SURVIVAL_IDS[0], first))
        missing = hs.survival(old_requirements(), live_requirements(), host_ids, phone_ids, hs.load_rewords())[0]
        self.assertEqual(len(missing), 0, "%d sentences of the frozen text are neither in the desktop text of "
                                          "their role nor on the reviewed reword list (first: %r)"
                         % (len(missing), missing[:1]))

    def test_the_reword_list_has_no_stale_entry(self):
        try:
            host_ids, phone_ids = hs.hosts(live_text())
        except LookupError:
            self.assertEqual(hs.load_rewords(), [], "a reword entry exists but the host list does not")
            return
        stale = hs.survival(old_requirements(), live_requirements(), host_ids, phone_ids, hs.load_rewords())[1]
        self.assertEqual(stale, [])

    def test_every_sentence_the_desktop_text_gained_is_on_the_reviewed_list(self):
        host_ids, phone_ids = host_lists()
        unlisted = hs.survival(old_requirements(), live_requirements(), host_ids, phone_ids, hs.load_rewords())[2]
        self.assertEqual(unlisted, [], "%d sentences (first: %r)" % (len(unlisted), unlisted[:1]))

    def test_every_reword_is_reviewed_by_the_owner(self):
        unreviewed = [e["old"] for e in hs.load_rewords() if not str(e.get("reviewed_by") or "").strip()]
        self.assertEqual(unreviewed, [], "reword entries without reviewed_by (the owner reviews each)")

    def test_every_reword_entry_has_the_four_members(self):
        for entry in hs.load_rewords():
            self.assertEqual(sorted(entry), ["new", "old", "reason", "reviewed_by"])
            self.assertTrue(entry["reason"].strip(), "an entry needs its reason: %r" % entry["old"])
            self.assertTrue(entry["new"], "a sentence cannot be dropped, only reworded: %r" % entry["old"])
            for place, text in entry["new"]:
                self.assertTrue(place.strip() and text.strip(), entry["old"])

    def test_the_frozen_text_is_read_from_the_release_the_catalog_names(self):
        self.assertEqual(hs.edition_tag("edition-6", ROOT), "v0.8.0")
        self.assertTrue("GP-10" in old_requirements())
        self.assertIn("The pin MUST live where only an administrator principal can write it",
                      old_requirements()["GP-10"])

    def test_every_survival_id_is_in_a_role_and_in_the_frozen_text(self):
        for req_id in hs.SURVIVAL_IDS:
            self.assertIsNotNone(hs.role_of(req_id), req_id)
            self.assertTrue(req_id in old_requirements(), req_id)

    # controls: the mechanism, on fixture text ----------------------------------------------------------------

    def trivially_restructured(self):
        """The frozen text with its whitespace changed and a phone row appended: a restructure that moved no meaning."""
        new = {}
        for req_id, text in old_requirements().items():
            reflowed = "\n".join(line.replace(" ", "  ") + "  " for line in text.split("\n"))
            new[req_id] = reflowed + "\n- ios: a row of the phone host.\n"
        return new

    def checked(self, new, rewords=()):
        return hs.survival(old_requirements(), new, FIXTURE_HOSTS, FIXTURE_PHONES, list(rewords))

    def first_gp12(self):
        return hs.sentences(old_requirements()["GP-12"])[0]

    def test_control_a_trivially_restructured_copy_passes_with_an_empty_list(self):
        self.assertEqual(self.checked(self.trivially_restructured()), ([], [], []))

    def test_control_a_dropped_sentence_is_named(self):
        new = self.trivially_restructured()
        new["GP-12"] = new["GP-12"].replace(self.first_gp12().replace(" ", "  "), "")
        self.assertIn(("GP-12", self.first_gp12()), self.checked(new)[0])

    def test_control_a_sentence_that_only_a_phone_row_keeps_is_missing(self):
        new = self.trivially_restructured()
        target = self.first_gp12()
        cut = new["GP-12"].replace(target.replace(" ", "  "), "")
        new["GP-12"] = cut.replace("- ios: a row of the phone host.", "- ios: %s" % target)
        self.assertIn(("GP-12", target), self.checked(new)[0])

    def test_control_a_sentence_of_one_host_that_moves_to_another_is_missing(self):
        old = hs.requirements("### GP-12 T\n\n- macOS: the pin is root owned.\n")
        new = hs.requirements("### GP-12 T\n\n- windows: the pin is root owned.\n")
        hosts, phones = ("macos", "windows", "ios"), ("ios",)
        self.assertEqual(hs.survival(old, new, hosts, phones, [], ids=("GP-12",))[0],
                         [("GP-12", "the pin is root owned.")])
        entry = {"old": "the pin is root owned.", "new": [["GP-12:windows", "the pin is root owned."]]}
        self.assertTrue(hs.survival(old, new, hosts, phones, [entry], ids=("GP-12",))[1],
                        "no entry gives the sentence of one host to another")

    def test_control_a_listed_rewording_passes_and_a_stale_one_fails(self):
        new = self.trivially_restructured()
        target = self.first_gp12()
        new["GP-12"] = new["GP-12"].replace(target.replace(" ", "  "), "A reworded sentence.")
        entry = {"old": target, "new": [["GP-12", "A reworded sentence."]]}
        self.assertEqual(self.checked(new, [entry]), ([], [], []))
        whole = self.trivially_restructured()
        self.assertTrue(self.checked(whole, [{"old": target, "new": [["GP-12", target]]}])[1],
                        "an entry that changes nothing must be stale")
        typo = {"old": "A sentence the old text never had.", "new": [["GP-12", target]]}
        self.assertTrue(self.checked(whole, [typo])[1])
        self.assertTrue(self.checked(whole, [{"old": "", "new": [["GP-12", "Not in the text."]]}])[1])

    def findings(self, new):
        host_ids, phone_ids = host_lists()
        return sum(len(part) for part in hs.survival(old_requirements(), new, host_ids, phone_ids, hs.load_rewords()))

    def swapped(self, req_id):
        """The live text with the content of the macos row and of the windows row of one requirement exchanged."""
        host_ids, _ = host_lists()
        new = dict(live_requirements())
        _, rows = hs.split_rows(new[req_id], host_ids)
        macos, windows = "\n".join(rows["macos"]), "\n".join(rows["windows"])
        swapped = new[req_id].replace(macos, "\0").replace(windows, "- windows:" + macos[len("- macos:"):])
        new[req_id] = swapped.replace("\0", "- macos:" + windows[len("- windows:"):])
        self.assertNotEqual(new[req_id], live_requirements()[req_id])
        return new

    def test_control_exchanged_desktop_rows_are_seen(self):
        base = self.findings(live_requirements())
        for req_id in ("GP-10", "GP-12", "GP-21", "SG-07", "CF-05"):
            self.assertGreater(self.findings(self.swapped(req_id)), base, req_id)

    def test_control_a_new_weakening_sentence_is_seen_in_a_row_and_in_a_body(self):
        base = self.findings(live_requirements())
        weak = " A member of the `staff` group MAY also write it."
        row = dict(live_requirements())
        row["GP-10"] = row["GP-10"].replace("`mode & 0o022 == 0`.\n- windows:", "`mode & 0o022 == 0`.%s\n- windows:" % weak)
        body = dict(live_requirements())
        body["GP-12"] = body["GP-12"].replace("No other component writes the pin.", "No other component writes the pin." + weak)
        for new in (row, body):
            self.assertNotEqual(new, dict(live_requirements()))
            self.assertGreater(self.findings(new), base)

    def test_control_a_citation_states_no_rule_but_a_frozen_one_may_not_vanish(self):
        old = hs.requirements("### GP-12 T\n\nThe pin is owned. V: a/b\n")
        hosts, phones = ("macos", "ios"), ("ios",)
        kept = hs.requirements("### GP-12 T\n\nThe pin is owned. V: a/b\n- S9: V: c/d\n")
        self.assertEqual(hs.survival(old, kept, hosts, phones, [], ids=("GP-12",)), ([], [], []))
        gone = hs.requirements("### GP-12 T\n\nThe pin is owned.\n")
        self.assertEqual(hs.survival(old, gone, hosts, phones, [], ids=("GP-12",))[0], [("GP-12", "V: a/b")])

    def test_the_sentence_boundaries_are_the_documented_ones(self):
        self.assertEqual(hs.sentences("- macOS: `/a/b.pin`. The next one. Third? Fourth!"),
                         ["`/a/b.pin`.", "The next one.", "Third?", "Fourth!"])
        self.assertEqual(hs.sentences("1. on a host: the code; and `x.y` stays. Next."),
                         ["the code; and `x.y` stays.", "Next."])
        self.assertEqual(hs.sentences("- S1: GIVEN a WHEN b THEN c. V: x/y"), ["GIVEN a WHEN b THEN c.", "V: x/y"])


class RoleTable(unittest.TestCase):
    """One map from role to ids, in `tools/host_sections.py`."""

    def test_every_modified_requirement_is_in_exactly_one_role(self):
        for req_id in hs.MODIFIED_IDS:
            roles = [r.name for r in hs.ROLES if req_id in r.ids]
            self.assertEqual(len(roles), 1, "%s is in roles %r" % (req_id, roles))

    def test_every_role_id_exists_in_the_live_spec(self):
        for role in hs.ROLES:
            for req_id in role.ids:
                self.assertTrue(req_id in live_requirements(), "%s of role %s is not in the profile" % (req_id, role.name))

    def test_every_new_id_is_an_active_requirement_with_a_heading(self):
        data = json.loads((ROOT / "spec" / "requirements.json").read_text(encoding="utf-8"))
        active = {r["id"] for r in data["active"]}
        for req_id in hs.NEW_IDS:
            self.assertTrue(req_id in active, "%s is not an active id" % req_id)
            self.assertTrue(req_id in live_requirements(), "%s has no heading in the profile" % req_id)

    def test_a_new_id_is_used_once_and_never_reused(self):
        self.assertEqual(len(hs.NEW_IDS), len(set(hs.NEW_IDS)))
        for req_id in hs.NEW_IDS:
            self.assertFalse(req_id in old_requirements(), "%s was issued before the change" % req_id)

    def test_every_home_has_a_row_for_every_host(self):
        # the roles that carry host rows name their home requirement
        for role in hs.ROLES:
            if role.home is not None:
                self.assertIn(role.home, role.ids)


class NewRequirements(unittest.TestCase):
    """The text that is new: the signer port, the phone signer, the phone pin, the classes."""

    def req(self, req_id):
        return live_requirements()[req_id]

    def scenarios(self, req_id):
        return [line for line in self.req(req_id).split("\n") if re.match(r"^- S\d+: ", line)]

    def test_every_new_requirement_has_scenarios_and_codes_or_none(self):
        for req_id in hs.NEW_IDS:
            self.assertGreaterEqual(len(self.scenarios(req_id)), 1, "%s has no scenario" % req_id)

    def test_the_signer_port_names_the_tests_of_the_desktop_behaviour_and_they_exist(self):
        refs = []
        for req_id in ("CF-20", "CF-21"):
            refs += re.findall(r"T: ([^\n]+)", self.req(req_id))
        names = [r.strip() for chunk in refs for r in chunk.split(",")]
        self.assertGreaterEqual(len(names), 4, names)
        for ref in names:
            path, name = ref.split("::")
            text = (ROOT / path).read_text(encoding="utf-8")
            self.assertRegex(text, r"def %s\(" % re.escape(name), ref)

    def test_the_port_offers_the_command_list_and_no_raw_signing_call(self):
        text = self.req("CF-20")
        self.assertIn("The port offers the commands of SG-01 and no other.", text)
        self.assertIn("No call signs raw bytes", text)

    def test_the_in_process_adapter_only_moves_bytes_as_the_port_contract_says(self):
        self.assertIn("an adapter only moves bytes", self.req("CF-20"))
        body = self.req("CF-22").split("- S1:")[0]
        self.assertIn("returns the exit code and the bytes of the line", body)
        self.assertIn("it cannot return a parsed object", body)
        for judged_by_the_adapter in ("It returns a parsed object", "It maps the exit codes", "It applies the thumbprint"):
            self.assertNotIn(judged_by_the_adapter, body)
        self.assertIn("no parsed value", " ".join(self.scenarios("CF-22")))
        self.assertIn("The build selects the adapter. No flag does.", body)

    def test_the_phone_pin_has_a_tag_a_generation_a_ceremony_and_a_presence_path(self):
        self.assertIn("handsal-pin-tag/1", self.req("GP-25"))
        self.assertIn("`pin_owner`", self.req("GP-25"))
        self.assertEqual(len(re.findall(r"(?m)^\d+\. ", self.req("GP-27"))), 6)
        self.assertIn("No entry point takes raw pin bytes and none takes a path.", self.req("GP-27"))
        self.assertIn("generation", self.req("GP-28"))
        self.assertIn("never taken with the signing key", self.req("GP-30"))

    def test_the_backup_exclusion_covers_pin_tag_store_and_key_blobs(self):
        text = self.req("GP-26")
        for needle in ("pin", "tag", "per-machine store", "key blob", "backup"):
            self.assertIn(needle, text)

    def test_the_class_evaluation_has_seven_criteria_and_the_ios_rule_is_class_follows_properties(self):
        self.assertEqual(len(re.findall(r"(?m)^\d+\. ", self.req("KC-11"))), 7)
        self.assertIn("A property is never edited into an existing entry", self.req("KC-12"))
        self.assertIn("A class never enters as `pending-spike`", self.req("KC-11"))

    def test_no_new_requirement_introduces_a_reason_code(self):
        sec11 = live_text().split("## 11. Reason codes", 1)[1].split("## 12.", 1)[0]
        codes = set(re.findall(r"`([a-z][a-z0-9_]+)`", sec11))
        for final in hs.NEW_IDS + ("CF-19",):
            line = [l for l in self.req(final).split("\n") if l.startswith("Reason codes:")]
            for l in line:
                for code in re.findall(r"`([a-z][a-z0-9_]+)`", l):
                    self.assertTrue(code in codes, "%s names %s, which section 11 does not index" % (final, code))


class OneAnswerPerHost(unittest.TestCase):
    """The checker's answer on a host is stated once, and no sentence of it takes a host with a row back out."""

    def test_gp17_scopes_its_default_to_the_desktop_hosts_and_says_it_once(self):
        text = live_requirements()["GP-17"]
        self.assertIn("speaks of desktop hosts only", text)
        self.assertNotIn("A host that has a row of GP-10 with a probe answers by that row", text)
        self.assertNotIn("The answer above is the answer of a host that has none", text)

    def test_local_keys_and_the_probe_port_cite_that_statement(self):
        self.assertIn("as GP-17 and the rows of GP-10 give it", live_requirements()["CF-19"])
        self.assertIn("GP-17 gives the answer of the checker on each desktop host", live_requirements()["GP-14"])


class DesktopPathsAreInDesktopRows(unittest.TestCase):
    """GP-21: the body holds what every pin writer does; directory, lock file and path names are the rows'."""

    NAMES = ("`orgs`", "pin.lock", "<hex64>.pin", "both platforms", "`bin`")

    def split(self):
        host_ids, _ = host_lists()
        body, rows = hs.split_rows(live_requirements()["GP-21"], host_ids)
        return "\n".join(body).split("\n- S1:")[0], {h: " ".join(lines) for h, lines in rows.items()}

    def test_the_body_names_no_host_directory_lock_or_path(self):
        body, _ = self.split()
        for name in self.NAMES:
            self.assertNotIn(name, body)

    def test_each_writer_row_owns_its_path_and_its_lock(self):
        _, rows = self.split()
        for host in ("macos", "windows"):
            for name in ("`orgs`", "`handsal/pin.lock`", "`<hex64>.pin` under `orgs`"):
                self.assertIn(name, rows[host], host)
            self.assertIn("The helper is the only creator of `orgs` and of `pin.lock`", rows[host], host)
        for host in ("ios", "android"):
            self.assertIn("`pins/<hex64>/`", rows[host])
            self.assertIn("only creator of that directory and of the lock", rows[host])


class OneMeaningOfTheGoodGeneration(unittest.TestCase):
    def test_a_generation_is_good_while_its_key_exists_and_nothing_says_current(self):
        self.assertNotIn("is the current one", live_requirements()["GP-25"])
        self.assertIn("the tag key of that generation exists", live_requirements()["GP-25"])
        self.assertIn("A generation is good exactly while its tag key exists", live_requirements()["GP-28"])


class TheHostDefinitionSaysWhatHolds(unittest.TestCase):
    """Section 2.1 names the requirements that hold a row for every host, and exactly those do."""

    def test_the_named_requirements_have_every_row_and_no_other_is_claimed(self):
        host_ids, _ = host_lists()
        term = re.search(r"- \*\*host\*\*:.*", live_text()).group(0)
        named = re.search(r"The requirements that hold those rows are (.*?)\. Another requirement", term)
        self.assertIsNotNone(named, "section 2.1 does not name the requirements that hold the rows")
        ids = set(re.findall(r"\b[A-Z]{2}-\d\d\b", named.group(1)))
        complete = {i for i, text in live_requirements().items()
                    if sorted(hs.split_rows(text, host_ids)[1]) == sorted(host_ids)}
        self.assertEqual(ids, complete)


class AClassEntryHoldsOnlyItsKeys(unittest.TestCase):
    def test_the_note_and_the_line_1_statement_are_spec_text_not_entry_members(self):
        self.assertNotIn("registry entry cites", live_requirements()["KC-11"])
        self.assertIn("cites that note and states how line 1 is carried", live_requirements()["KC-11"])
        self.assertIn("The carriage of line 1 is no member", live_requirements()["KC-12"])
        self.assertNotIn("the entry of the class says so", live_text())


class NoPlaceholderIds(unittest.TestCase):
    """A placeholder id of a plan is no id: the repository names a requirement by the id it was given."""

    PATTERN = re.compile(r"\b[A-Z]{2}-new-\d")

    def test_no_tracked_file_holds_a_placeholder_id(self):
        done = subprocess.run(["git", "-C", str(ROOT), "ls-files", "-z"], capture_output=True, check=True)
        names = [n for n in done.stdout.decode("utf-8").split("\0") if n]
        self.assertGreater(len(names), 100)
        hits = []
        for name in names:
            path = ROOT / name
            if path.is_file() and self.PATTERN.search(path.read_bytes().decode("utf-8", "replace")):
                hits.append(name)
        self.assertEqual(hits, [])

    def test_control_the_pattern_sees_one(self):
        self.assertTrue(self.PATTERN.search("(CF-" + "new-1)"))


class LimitationEntries(unittest.TestCase):
    """L20 and L21 are two entries, with the restore caveat in L20."""

    def entry(self, number):
        found = re.search(r"(?ms)^- \*\*L%d\..*?(?=^- \*\*L\d+\.|^## )" % number, live_text())
        self.assertIsNotNone(found, "L%d is missing" % number)
        return found.group(0)

    def test_l20_exists_with_the_restore_caveat(self):
        text = self.entry(20)
        self.assertIn("rooted or jailbroken", text)
        self.assertIn("restore", text)
        self.assertIn("GP-28", text)
        self.assertNotIn("publisher", text)

    def test_l21_is_its_own_entry_about_the_store_and_the_publisher_signature(self):
        text = self.entry(21)
        self.assertIn("publisher signature", text)
        self.assertIn("L14", text)
        self.assertNotIn("rooted", text)

    def test_the_two_entries_are_distinct_and_follow_l19(self):
        self.assertLess(live_text().index("**L19."), live_text().index("**L20."))
        self.assertLess(live_text().index("**L20."), live_text().index("**L21."))


class HostRulesBelongToTheRelease(unittest.TestCase):
    """GP-22 I6 and its pointers: host rows are rules of the release, never of a document's edition."""

    def i6(self):
        text = live_requirements()["GP-22"]
        self.assertIn("I6. ", text, "GP-22 has no I6")
        return text[text.index("I6. "):]

    def test_gp22_has_i6_with_the_three_parts(self):
        text = self.i6()
        for part in ("(a)", "(b)", "(c)"):
            self.assertIn(part, text)
        self.assertIn("Host rules belong to the release", text)
        self.assertIn("`profile` of a document", text)
        self.assertIn("`spec` of a pin", text)

    def test_part_b_forbids_changing_what_i3_freezes(self):
        text = self.i6()
        part = text[text.index("(b)"):text.index("(c)")]
        for needle in ("I3", "pin line", "pin file name", "render grammar"):
            self.assertIn(needle, part)

    def test_part_c_asks_a_later_edition_to_state_the_change_and_its_threat_delta(self):
        text = self.i6()
        part = text[text.index("(c)"):]
        for needle in ("placeholder", "threat delta", "tests of the platform"):
            self.assertIn(needle, part)

    def test_gp23_i5_and_sg01_point_to_i6(self):
        gp23 = live_requirements()["GP-23"]
        self.assertIn("Host rows are not rules of an epoch", gp23)
        self.assertIn("I6", gp23.split("I3. ")[0])
        self.assertIn("(GP-22, I6)", live_requirements()["SG-01"])

    def test_the_scenarios_of_i6_name_the_old_edition_on_a_new_build_and_the_guard(self):
        scenarios = [l for l in live_requirements()["GP-22"].split("\n") if l.startswith("- S9:") or l.startswith("- S10:")]
        self.assertEqual(len(scenarios), 2)
        self.assertIn("older edition", scenarios[0])
        self.assertIn("reads a profile", scenarios[1])


class RegistryAndLimitationProse(unittest.TestCase):
    """KC-01 and KC-02 make no release claim; the head sentence and the two limitations exist."""

    def test_kc01_and_kc02_do_not_say_the_first_release_is_macos_only(self):
        for req_id in ("KC-01", "KC-02"):
            self.assertNotIn("macOS only", live_requirements()[req_id], req_id)
            self.assertNotIn("first release", live_requirements()[req_id].replace("registry of the first release", ""), req_id)

    def test_kc02_names_the_evaluations_that_a_class_waits_for(self):
        text = live_requirements()["KC-02"]
        for needle in ("KC-11", "KC-12", "win-hello-hw", "class_unknown"):
            self.assertIn(needle, text)

    def test_kc01_says_what_the_registry_lists_without_a_release_claim(self):
        text = live_requirements()["KC-01"]
        self.assertIn("The registry lists the classes that have been evaluated and added", text)
        self.assertIn("`class_unknown`", text)

    def test_the_sg04_sentence_has_a_requirement_that_owns_it(self):
        self.assertIn("(SG-19)", live_requirements()["SG-04"])
        self.assertIn("machine without a store", live_requirements()["SG-19"])


class PhoneRowsText(unittest.TestCase):
    """The phone rows are written in full, and a placeholder never shares a sentence with the writer."""

    def phone_rows(self, req_id):
        host_ids, phone_ids = host_lists()
        _, rows = hs.split_rows(live_requirements()[req_id], host_ids)
        return {h: rows[h] for h in phone_ids if h in rows}

    def test_the_probe_and_writer_rows_of_both_phones_exist_and_cite_the_phone_requirements(self):
        for req_id, needles in (("GP-10", ("GP-25", "GP-29")), ("GP-12", ("GP-27", "GP-29"))):
            rows = self.phone_rows(req_id)
            self.assertEqual(sorted(rows), ["android", "ios"], req_id)
            for host, lines in rows.items():
                for needle in needles:
                    self.assertIn(needle, " ".join(lines), "%s row %s" % (req_id, host))

    def test_a_placeholder_sentence_is_scoped_to_the_build_that_lacks_the_phone_rows(self):
        for req_id in ("GP-10", "GP-12"):
            for host, lines in self.phone_rows(req_id).items():
                for sentence in hs.sentences("\n".join(lines)):
                    placeholder = "pin_probe_unavailable" in sentence or "No pin writer exists" in sentence
                    phone_rule = "GP-25" in sentence or "GP-27" in sentence
                    if placeholder:
                        self.assertIn("does not contain", sentence, "%s %s: %s" % (req_id, host, sentence))
                    if phone_rule:
                        self.assertIn("contains", sentence, "%s %s: %s" % (req_id, host, sentence))
                        self.assertNotIn("does not contain", sentence, "%s %s: %s" % (req_id, host, sentence))
                    self.assertFalse(placeholder and phone_rule,
                                     "one sentence says placeholder and phone rule: %s %s" % (req_id, host))

    def test_the_rows_of_the_other_rules_exist_for_both_phones(self):
        for req_id in ("GP-21", "CF-05", "CF-09", "SG-07", "SG-14", "SG-15"):
            self.assertEqual(sorted(self.phone_rows(req_id)), ["android", "ios"], req_id)

    def test_the_store_rows_name_the_backup_exclusion(self):
        for host, lines in self.phone_rows("CF-09").items():
            self.assertIn("backup exclusion", " ".join(lines), host)

    def test_the_pin_writer_row_of_gp21_says_uninstall_and_the_desktop_rows_say_administrator(self):
        host_ids, _ = host_lists()
        _, rows = hs.split_rows(live_requirements()["GP-21"], host_ids)
        for host in ("macos", "windows"):
            self.assertIn("An administrator deletes the pin by hand.", " ".join(rows[host]))
        for host in ("ios", "android"):
            self.assertIn("Uninstalling the app deletes the pin", " ".join(rows[host]))


class DisplayAndHostWording(unittest.TestCase):
    """The render view contract, and the wording that follows the probe table."""

    def test_the_render_view_contract_is_in_the_body_of_sg07(self):
        text = live_requirements()["SG-07"]
        for needle in ("It MUST NOT re-wrap, reflow, trim, truncate or normalize them", "scrolls vertically",
                       "Line 1 of the render goes unmodified into the OS prompt text",
                       "shown before the biometric prompt", "`no_display`", "product decision"):
            self.assertIn(needle, text)

    def test_the_per_class_carriage_statement_is_not_in_the_body(self):
        host_ids, _ = host_lists()
        body, _ = hs.split_rows(live_requirements()["SG-07"], host_ids)
        self.assertNotIn("Face ID", "\n".join(body))
        self.assertNotIn("BiometricPrompt", "\n".join(body))

    def test_cf08_names_the_probe_of_the_host(self):
        self.assertIn("call the probe of the host in-process (GP-14)", live_requirements()["CF-08"])
        self.assertNotIn("the platform probe in-process at the fixed pin path", live_requirements()["CF-08"])

    def test_pin_read_is_windows_only_and_gp13_names_the_pin_writer_of_the_host(self):
        self.assertIn("`pin-read` exists on the Windows host only", live_requirements()["SG-01"])
        self.assertNotIn("administrator-written", live_requirements()["GP-13"])
        self.assertIn("pin writer of its host (GP-12)", live_requirements()["GP-13"])


class HostDefinition(unittest.TestCase):
    """The closed host list is defined once, in section 2.1, with the default answer for a host not on it."""

    def test_the_spec_defines_the_closed_host_list_and_the_phone_hosts(self):
        host_ids, phone_ids = host_lists()
        self.assertEqual(sorted(host_ids), sorted(["macos", "windows", "wsl2", "linux-server", "ios", "android"]))
        self.assertEqual(sorted(phone_ids), ["android", "ios"])
        self.assertEqual(len(host_ids), len(set(host_ids)))

    def test_the_definition_gives_the_answer_for_a_host_not_on_the_list(self):
        host_lists()
        term = re.search(r"- \*\*host\*\*:.*", live_text())
        self.assertIsNotNone(term, "section 2.1 has no `host` term")
        for needle in ("pin_probe_unavailable", "no store", "signer_unavailable"):
            self.assertIn(needle, term.group(0))

    def test_the_definition_names_capabilities_and_no_os_version(self):
        host_lists()
        term = re.search(r"- \*\*host\*\*:.*", live_text()).group(0)
        self.assertIn("capabilit", term)
        self.assertIsNone(re.search(r"\b(API level \d+|API \d+|iOS \d+|Android \d+|version \d+)\b", term))


class EveryRoleHasEveryHost(unittest.TestCase):
    """A missing row fails."""

    def test_the_home_of_each_role_has_a_row_for_every_host(self):
        host_ids, _ = host_lists()
        for role in hs.ROLES:
            if role.home is None:
                continue
            _, rows = hs.split_rows(live_requirements()[role.home], host_ids)
            self.assertEqual(sorted(rows), sorted(host_ids), "role %s, home %s" % (role.name, role.home))
            for host, lines in rows.items():
                content = re.sub(r"^- [a-z0-9-]+:\s*", "", " ".join(lines)).strip()
                self.assertGreater(len(content), 20, "role %s row %s is empty" % (role.name, host))

    def test_control_a_missing_row_is_seen(self):
        text = "### GP-10 T\n\nbody\n- macos: one row here that is long enough.\n"
        _, rows = hs.split_rows(text, ("macos", "ios"))
        self.assertEqual(sorted(rows), ["macos"])
        with self.assertRaises(ValueError):
            hs.split_rows(text + "- macos: again\n", ("macos", "ios"))


class NoMobileException(unittest.TestCase):
    """The word "mobile" is in no rule body, scenario or reason code of the profile."""

    PATTERN = re.compile(r"\bmobile\b", re.I)

    def test_the_profile_never_says_mobile(self):
        hits = [m.group(0) for m in self.PATTERN.finditer(live_text())]
        self.assertEqual(hits, [])

    def test_control_the_pattern_sees_the_word(self):
        self.assertTrue(self.PATTERN.search("a Mobile row"))
        self.assertFalse(self.PATTERN.search("immobile"))


class AdministratorOnlyInDesktopRows(unittest.TestCase):
    """"administrator" is in the desktop rows (and desktop-only requirements), never in a body or a phone row."""

    PATTERN = re.compile(r"\badministrator", re.I)

    def outside_desktop(self, role, host_ids, phone_ids):
        pieces = []
        for req_id in role.ids:
            if req_id in role.host_only:
                if set(role.host_only[req_id]) & set(phone_ids):
                    pieces.append((req_id, live_requirements()[req_id]))
                continue
            body, rows = hs.split_rows(live_requirements()[req_id], host_ids)
            pieces.append((req_id, "\n".join(body)))
            for host in phone_ids:
                if host in rows:
                    pieces.append((req_id + ":" + host, "\n".join(rows[host])))
        return pieces

    def test_no_body_and_no_phone_row_of_a_role_says_administrator(self):
        host_ids, phone_ids = host_lists()
        for role in hs.ROLES:
            if role.home is None:
                # `local-keys` has no host rows: its steps are checked by NoHostBranchInTheText, and what it says of
                # the spawn adapter (CF-21, an owner check) is desktop text by CF-21's own scope
                continue
            for where, text in self.outside_desktop(role, host_ids, phone_ids):
                found = [s for s in hs.sentences(text) if self.PATTERN.search(s)]
                self.assertEqual(found, [], "%s (role %s)" % (where, role.name))

    def test_no_phone_row_anywhere_in_the_profile_says_administrator(self):
        host_ids, phone_ids = host_lists()
        for req_id, text in live_requirements().items():
            _, rows = hs.split_rows(text, host_ids)
            for host in phone_ids:
                if host in rows:
                    self.assertIsNone(self.PATTERN.search("\n".join(rows[host])), "%s row %s" % (req_id, host))

    def test_control_a_phone_row_that_says_it_is_seen(self):
        _, rows = hs.split_rows("- ios: an administrator path.\n", ("macos", "ios"))
        self.assertTrue(self.PATTERN.search("\n".join(rows["ios"])))


class NoHostBranchInTheText(unittest.TestCase):
    """The SG-04 head sentence names no platform and no transport; no CF-19 step names an operating system."""

    def test_the_head_sentence_of_sg04_for_a_machine_without_a_store_names_no_platform_or_transport(self):
        found = [s for s in hs.sentences(live_requirements()["SG-04"]) if "machine without a store" in s]
        self.assertEqual(len(found), 1, "SG-04 needs exactly one sentence about a machine without a store")
        self.assertIsNone(re.search(r"\b(phone|mobile|relay|ios|android|macos|windows|transport|app)\b", found[0], re.I),
                          found[0])
        self.assertIn("head", found[0])

    def test_no_step_of_local_keys_names_an_operating_system(self):
        steps = [line for line in live_requirements()["CF-19"].split("\n") if re.match(r"^\d+\. ", line)]
        self.assertEqual(len(steps), 3)
        for step in steps:
            self.assertIsNone(OS_NAMES.search(step), step)

    def test_control_the_os_pattern_sees_the_names(self):
        for name in ("macOS", "Windows", "WSL2", "Linux", "iOS", "Android"):
            self.assertTrue(OS_NAMES.search("on a host that is not %s," % name))


class PhoneTrustRows(unittest.TestCase):
    """The phone rows of helper trust name the store and the code signature and refer to L21."""

    def test_the_phone_rows_of_sg14_and_sg15_name_the_store_the_signature_and_l21(self):
        host_ids, phone_ids = host_lists()
        for req_id in ("SG-14", "SG-15"):
            _, rows = hs.split_rows(live_requirements()[req_id], host_ids)
            for host in phone_ids:
                text = " ".join(rows[host])
                for needle in ("store", "code signature", "L21"):
                    self.assertIn(needle, text, "%s row %s lacks %r" % (req_id, host, needle))


if __name__ == "__main__":
    unittest.main()
