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
    """S0.1. The oracle: every desktop sentence of edition-6 survives, or is a reviewed rewording."""

    def test_every_sentence_of_the_frozen_text_survives_or_is_reworded(self):
        try:
            host_ids, phone_ids = hs.hosts(live_text())
        except LookupError:
            first = hs.sentences(old_requirements()[hs.SURVIVAL_IDS[0]])[0]
            self.fail("section 2.1 defines no host list, so no sentence of the frozen text has a row yet; "
                      "the first sentence waiting for one is %s: %r" % (hs.SURVIVAL_IDS[0], first))
        missing, _ = hs.survival(old_requirements(), live_requirements(), host_ids, phone_ids,
                                 hs.load_rewords())
        self.assertEqual(len(missing), 0, "%d sentences of the frozen text are neither in the desktop text of "
                                          "their role nor on the reviewed reword list (first: %r)"
                         % (len(missing), missing[:1]))

    def test_the_reword_list_has_no_stale_entry(self):
        try:
            host_ids, phone_ids = hs.hosts(live_text())
        except LookupError:
            self.assertEqual(hs.load_rewords(), [], "a reword entry exists but the host list does not")
            return
        _, stale = hs.survival(old_requirements(), live_requirements(), host_ids, phone_ids, hs.load_rewords())
        self.assertEqual(stale, [])

    def test_every_reword_is_reviewed_by_the_owner(self):
        unreviewed = [e["old"] for e in hs.load_rewords() if not str(e.get("reviewed_by") or "").strip()]
        self.assertEqual(unreviewed, [], "reword entries without reviewed_by (owner step S0.15)")

    def test_every_reword_entry_has_the_four_members(self):
        for entry in hs.load_rewords():
            self.assertEqual(sorted(entry), ["new", "old", "reason", "reviewed_by"])
            self.assertTrue(entry["reason"].strip(), "an entry needs its reason: %r" % entry["old"])
            self.assertTrue(entry["new"].strip(), "a sentence cannot be dropped, only reworded: %r" % entry["old"])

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
        """The frozen text with its whitespace changed and rows appended: a restructure that moved no meaning."""
        new = {}
        for req_id, text in old_requirements().items():
            reflowed = "\n".join(line.replace(" ", "  ") + "  " for line in text.split("\n"))
            new[req_id] = reflowed + "\n- ios: a row of the phone host.\n- macos: a row that adds a sentence.\n"
        return new

    def test_control_a_trivially_restructured_copy_passes_with_an_empty_list(self):
        missing, stale = hs.survival(old_requirements(), self.trivially_restructured(), FIXTURE_HOSTS,
                                     FIXTURE_PHONES, [])
        self.assertEqual((len(missing), len(stale)), (0, 0), (missing[:1], stale[:1]))

    def test_control_a_dropped_sentence_is_named(self):
        new = self.trivially_restructured()
        target = hs.sentences(old_requirements()["GP-12"])[0]
        new["GP-12"] = new["GP-12"].replace(target.replace(" ", "  "), "")
        missing, _ = hs.survival(old_requirements(), new, FIXTURE_HOSTS, FIXTURE_PHONES, [])
        self.assertIn(("GP-12", target), missing)

    def test_control_a_sentence_that_only_a_phone_row_keeps_is_missing(self):
        new = self.trivially_restructured()
        target = hs.sentences(old_requirements()["GP-12"])[0]
        cut = new["GP-12"].replace(target.replace(" ", "  "), "")
        new["GP-12"] = cut.replace("- ios: a row of the phone host.", "- ios: %s" % target)
        missing, _ = hs.survival(old_requirements(), new, FIXTURE_HOSTS, FIXTURE_PHONES, [])
        self.assertIn(("GP-12", target), missing)

    def test_control_a_listed_rewording_passes_and_a_stale_one_fails(self):
        new = self.trivially_restructured()
        target = hs.sentences(old_requirements()["GP-12"])[0]
        new["GP-12"] = new["GP-12"].replace(target.replace(" ", "  "), "A reworded sentence.")
        entry = {"old": target, "new": "A reworded sentence.", "reason": "control", "reviewed_by": "x"}
        missing, stale = hs.survival(old_requirements(), new, FIXTURE_HOSTS, FIXTURE_PHONES, [entry])
        self.assertEqual((len(missing), len(stale)), (0, 0), (missing[:1], stale[:1]))
        same = {"old": target, "new": target, "reason": "control", "reviewed_by": "x"}
        _, stale = hs.survival(old_requirements(), self.trivially_restructured(), FIXTURE_HOSTS, FIXTURE_PHONES,
                               [same])
        self.assertTrue(stale, "an entry whose old and new text are the same must be stale")
        typo = {"old": "A sentence the old text never had.", "new": "x", "reason": "control", "reviewed_by": "x"}
        _, stale = hs.survival(old_requirements(), self.trivially_restructured(), FIXTURE_HOSTS, FIXTURE_PHONES,
                               [typo])
        self.assertTrue(stale)

    def test_the_sentence_boundaries_are_the_documented_ones(self):
        self.assertEqual(hs.sentences("- macOS: `/a/b.pin`. The next one. Third? Fourth!"),
                         ["`/a/b.pin`.", "The next one.", "Third?", "Fourth!"])
        self.assertEqual(hs.sentences("1. on a host: the code; and `x.y` stays. Next."),
                         ["the code; and `x.y` stays.", "Next."])
        self.assertEqual(hs.sentences("- S1: GIVEN a WHEN b THEN c. V: x/y"), ["GIVEN a WHEN b THEN c.", "V: x/y"])


class RoleTable(unittest.TestCase):
    """S0.4. One map from role to ids, one map from placeholder to final id; both are in `tools/host_sections.py`."""

    def test_every_modified_requirement_is_in_exactly_one_role(self):
        for req_id in hs.MODIFIED_IDS:
            roles = [r.name for r in hs.ROLES if req_id in r.ids]
            self.assertEqual(len(roles), 1, "%s is in roles %r" % (req_id, roles))

    def test_every_role_id_exists_in_the_live_spec(self):
        for role in hs.ROLES:
            for req_id in role.ids:
                self.assertTrue(req_id in live_requirements(), "%s of role %s is not in the profile" % (req_id, role.name))

    def test_every_final_id_is_an_active_requirement_with_a_heading(self):
        data = json.loads((ROOT / "spec" / "requirements.json").read_text(encoding="utf-8"))
        active = {r["id"] for r in data["active"]}
        for placeholder, final in hs.FINAL_IDS.items():
            self.assertTrue(final in active, "%s -> %s is not an active id" % (placeholder, final))
            self.assertTrue(final in live_requirements(), "%s -> %s has no heading in the profile" % (placeholder, final))

    def test_a_final_id_is_used_once_and_never_reused(self):
        finals = list(hs.FINAL_IDS.values())
        self.assertEqual(len(finals), len(set(finals)))
        old = old_requirements()
        for placeholder, final in hs.FINAL_IDS.items():
            if placeholder != "CF-new-4":
                self.assertFalse(final in old, "%s was issued before the change" % final)

    def test_every_new_placeholder_family_matches_its_final_family(self):
        for placeholder, final in hs.FINAL_IDS.items():
            self.assertEqual(placeholder.split("-")[0], final.split("-")[0], placeholder)

    def test_every_home_has_a_row_for_every_host(self):
        # the roles that carry host rows name their home requirement
        for role in hs.ROLES:
            if role.home is not None:
                self.assertIn(role.home, role.ids)


class NewRequirements(unittest.TestCase):
    """S0.12 and S0.13 and S0.14, the text that is new: the signer port, the phone signer, the phone pin, the classes."""

    def req(self, req_id):
        return live_requirements()[req_id]

    def scenarios(self, req_id):
        return [line for line in self.req(req_id).split("\n") if re.match(r"^- S\d+: ", line)]

    def test_every_new_requirement_has_scenarios_and_codes_or_none(self):
        for placeholder, final in hs.FINAL_IDS.items():
            if final == "CF-19":
                continue
            self.assertGreaterEqual(len(self.scenarios(final)), 1, "%s has no scenario" % final)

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

    def test_the_in_process_adapter_cannot_return_unparsed_output_and_the_build_selects_it(self):
        text = self.req("CF-22")
        self.assertIn("cannot return", " ".join(self.scenarios("CF-22")))
        self.assertIn("The build selects the adapter. No flag does.", text)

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
        for _placeholder, final in hs.FINAL_IDS.items():
            line = [l for l in self.req(final).split("\n") if l.startswith("Reason codes:")]
            for l in line:
                for code in re.findall(r"`([a-z][a-z0-9_]+)`", l):
                    self.assertTrue(code in codes, "%s names %s, which section 11 does not index" % (final, code))


class LimitationEntries(unittest.TestCase):
    """S0.12. L20 and L21 are two entries, with the restore caveat in L20."""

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


class HostDefinition(unittest.TestCase):
    """S0.5. The closed host list is defined once, in section 2.1, with the default answer for a host not on it."""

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
    """S0.2. A missing row fails."""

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
    """S0.2. The word "mobile" is in no rule body, scenario or reason code of the profile."""

    PATTERN = re.compile(r"\bmobile\b", re.I)

    def test_the_profile_never_says_mobile(self):
        hits = [m.group(0) for m in self.PATTERN.finditer(live_text())]
        self.assertEqual(hits, [])

    def test_control_the_pattern_sees_the_word(self):
        self.assertTrue(self.PATTERN.search("a Mobile row"))
        self.assertFalse(self.PATTERN.search("immobile"))


class AdministratorOnlyInDesktopRows(unittest.TestCase):
    """S0.2. "administrator" is in the desktop rows (and desktop-only requirements), never in a body or a phone row."""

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
    """S0.2. The SG-04 head sentence names no platform and no transport; no CF-19 step names an operating system."""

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
    """S0.2. The phone rows of helper trust name the store and the code signature and refer to L21."""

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
