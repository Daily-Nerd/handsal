"""RN-13: the render of a person statement (ACT-15), through the `render` command (CF-03).

The expected texts are written out here from the spec, not computed by the code under test: line 1 is `SOLO ...`, the third
line is the scope line, the profile is shown whole, and there is no `Org`, `Parent`, `Head` or `Sender` line. An organization's
render is the same bytes it was before the scope line became a parameter of the frame.
"""
import base64
import json
import unittest

from handsal_check import encoding, profiles, render, render_attach

from . import person_builder as pb
from .profile_sets import fixture_of

PROFILES = profiles.load()
FIXTURE = fixture_of(PROFILES)


def value_of(made, content=pb.CONTENT, **attachments):
    payload = json.loads(encoding.b64u_decode(made.jws.split(".")[1]))
    attached = {"decision_b64": base64.b64encode(content).decode("ascii")}
    attached.update(attachments)
    return {"attachments": attached, "kid": made.kid, "method": payload["method"], "payload": payload}


def rendered(made, **kw):
    return render_attach.command(value_of(made, **kw), PROFILES)


def numbered(text):
    return text.split("\n")[:-1]


class TheText(unittest.TestCase):
    def test_a_person_statement_renders_to_the_text_the_spec_gives(self):
        made = pb.statement("alice", FIXTURE)
        h12 = render.hash12(encoding.hashstr(pb.CONTENT))
        want = ["SOLO notes: ratify ruling ruling-0001 (%s, 44B)" % h12,
                "Method: local:handsal.person.decision",
                "Scope: one person, no organization",
                "Signer: alice key " + render.kid12(made.kid),
                "Consumer: notes",
                "Action: ratify ruling",
                "Subject: ruling-0001",
                "Profile: " + FIXTURE,
                "Decision hash: " + h12,
                "----- decision (44 bytes, sha256 %s) -----" % h12,
                "| Ruling 0001: keep the retry limit at three.",
                "----- end -----",
                "Signed at: " + pb.TS,
                "Expires: " + pb.shift(pb.TS, pb.HOUR)]
        got = rendered(made)
        self.assertEqual(got["first_line"], want[0])
        self.assertEqual(numbered(got["text"]), want)

    def test_no_line_names_an_organization_a_parent_a_head_or_a_sender(self):
        text = rendered(pb.statement("alice", FIXTURE))["text"]
        for lead in ("Org:", "Parent:", "Head:", "Sender:"):
            self.assertFalse(any(line.startswith(lead) for line in numbered(text)), lead)

    def test_an_empty_decision_has_no_content_line_and_line_one_says_zero(self):
        made = pb.statement("alice", FIXTURE, content=b"")
        got = rendered(made, content=b"")
        self.assertTrue(got["first_line"].endswith(", 0B)"))
        lines = numbered(got["text"])
        self.assertTrue(lines[lines.index("----- end -----") - 1].startswith("----- decision (0 bytes, sha256 "))

    def test_line_one_is_at_most_eighty_bytes_at_maximum_lengths(self):
        made = pb.statement("alice", FIXTURE, consumer="c" * 31, action="ratify ruling and record",
                            subject="s" * 63, content=b"x" * 2048)
        got = rendered(made, content=b"x" * 2048)
        self.assertEqual(len(got["first_line"]), 80)
        self.assertTrue(got["first_line"].startswith("SOLO " + "c" * 11 + "~: ratify ruling and record " + "s" * 11 + "~ ("))
        self.assertTrue(got["first_line"].endswith(", 2048B)"))

    def test_the_longest_render_is_forty_five_lines(self):
        content = b"a\n" * 32   # 32 block lines, the most the block holds
        got = rendered(pb.statement("alice", FIXTURE, content=content), content=content)
        self.assertEqual(len(numbered(got["text"])), 45)


class TheRefusals(unittest.TestCase):
    def test_an_org_key_in_the_statement_is_schema(self):
        made = pb.statement("alice", FIXTURE, edit_statement=lambda s: s.__setitem__("org", "x"))
        self.assertEqual(rendered(made), {"error": "schema"})

    def test_the_person_ext_with_another_method_is_method_unknown(self):
        made = pb.statement("alice", FIXTURE, method="local:handsal.decision")
        self.assertEqual(rendered(made), {"error": "method_unknown"})

    def test_a_method_that_is_not_the_payloads_is_schema(self):
        made = pb.statement("alice", FIXTURE)
        value = dict(value_of(made), method="local:handsal.decision")
        self.assertEqual(render_attach.command(value, PROFILES), {"error": "schema"})

    def test_the_body_is_checked_like_the_commands_body(self):
        made = pb.statement("alice", FIXTURE, edit_body=lambda b: b.__setitem__("action", "Ratify"))
        self.assertEqual(rendered(made), {"error": "body_schema"})

    def test_the_attachment_is_bound_to_inputs_hash(self):
        made = pb.statement("alice", FIXTURE)
        self.assertEqual(rendered(made, content=b"other bytes"), {"error": "attachment_mismatch"})
        value = value_of(made)
        del value["attachments"]["decision_b64"]
        self.assertEqual(render_attach.command(value, PROFILES), {"error": "attachment_missing"})

    def test_a_block_over_the_limit_is_refused_and_never_truncated(self):
        content = b"x" * 2049
        self.assertEqual(rendered(pb.statement("alice", FIXTURE, content=content), content=content),
                         {"error": "render_refused"})

    def test_a_payload_with_both_scope_keys_or_another_key_takes_the_act_path_and_is_schema(self):
        made = pb.statement("alice", FIXTURE)
        value = value_of(made)
        value["payload"]["ext"]["dev.handsal/act"] = {}
        self.assertEqual(render_attach.command(value, PROFILES), {"error": "schema"})


if __name__ == "__main__":
    unittest.main()
