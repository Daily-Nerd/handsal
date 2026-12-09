"""Host sections of the host-trust rules: the role table, the section parser and the sentence extractor.

A host-trust rule has one body and one row per host (spec section 2.1, "host"). This module is the one owner of
three things that `tools/tests/test_host_sections.py` and nothing else needs:

* `ROLES`, the map from a role (pin probe, pin writer, helper trust, display channel, store location, `local-keys`)
  to the requirement ids that carry it, and `FINAL_IDS`, the map from the placeholder ids of the change to the ids
  that were assigned. A requirement-to-role fact is written here once.
* the parser: the text of one requirement, its rows and its host list. The host list is read from the spec
  (section 2.1), never listed a second time.
* the sentence extractor and the survival check: every sentence of the text a release froze for a role must appear
  verbatim in the desktop text of the same role in the live spec, or on the reviewed reword list.

Sentence boundaries (documented here because the survival check is only as good as they are). The text is read line
by line, a line being a paragraph, a bullet or a numbered step. A leading bullet marker or step number is dropped,
and so is a leading label of at most 48 characters that ends in a colon and holds no backtick (`macOS:`, `S1:`,
`macos:`): a label names a row or a scenario, it is not a sentence of the rule. A host name and a colon at the start
of a sentence (`macOS: ...` in a paragraph) is a label too, and is dropped the same way, so that a sentence that moves
from a paragraph into a row of its host is the same sentence. Whitespace is collapsed to single
spaces. A line is cut after a full stop, a question mark or an exclamation mark that is followed by a space and then
a capital letter, a backtick, a quote, an opening parenthesis, a digit or a host label (`macOS: `). Nothing else cuts: a colon, a semicolon and
a full stop inside a path or a code span stay inside their sentence.
"""
import json
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# The reviewed list of sentences that do not survive verbatim (owner sign-off, `reviewed_by`).
REWORD_LIST = ROOT / "tools" / "host-reword-list.json"

# Placeholder id of the change -> the id it was given. A placeholder never becomes an id by accident: it is here.
# Existing ids keep their role (HT-new-1..4, 6); `HT-new-5` became GP-22 I6; `HT-new-7` is a structural test.
# `CF-new-4` is CF-19 itself (modified): the other seven CF placeholders give CF-20 to CF-26.
FINAL_IDS = {
    "GP-new-1": "GP-25",
    "GP-new-2": "GP-26",
    "GP-new-3": "GP-27",
    "GP-new-4": "GP-28",
    "GP-new-5": "GP-29",
    "GP-new-6": "GP-30",
    "KC-new-1": "KC-10",
    "KC-new-2": "KC-11",
    "KC-new-3": "KC-12",
    "CF-new-1": "CF-20",
    "CF-new-2": "CF-21",
    "CF-new-3": "CF-22",
    "CF-new-4": "CF-19",
    "CF-new-5": "CF-23",
    "CF-new-6": "CF-24",
    "CF-new-7": "CF-25",
    "CF-new-8": "CF-26",
    "SG-new-1": "SG-18",
    "SG-new-2": "SG-19",
}


class Role:
    """One host-trust role: the requirement ids that carry it and how each id relates to the host rows.

    `ids`        every id whose text belongs to the role (the survival check reads these)
    `home`       the id that carries one row for every host, or None for a role with no host rows
    `host_only`  ids whose whole text is the row of the named hosts ("desktop" means every desktop host)
    """

    def __init__(self, name, ht, ids, home=None, host_only=None):
        self.name = name
        self.ht = ht
        self.ids = tuple(ids)
        self.home = home
        self.host_only = dict(host_only or {})


ROLES = (
    Role("pin-probe", "HT-new-1", ("GP-10", "GP-11", "GP-14", "GP-17"), home="GP-10",
         host_only={"GP-11": ("windows",), "GP-17": ("wsl2",)}),
    Role("pin-writer", "HT-new-2", ("GP-12", "GP-21"), home="GP-12"),
    Role("helper-trust", "HT-new-3", ("SG-14", "SG-15", "CF-05"), home="SG-14"),
    Role("display", "HT-new-4", ("SG-07",), home="SG-07"),
    Role("store-location", "HT-new-6", ("CF-09",), home="CF-09"),
    Role("local-keys", "CF-new-4", ("CF-19", "CF-20", "CF-21"), host_only={"CF-21": ("desktop",)}),
)

# The requirement ids section 3 of the spec delta lists as modified: every one belongs to a role above.
MODIFIED_IDS = ("GP-10", "GP-11", "GP-12", "GP-14", "GP-17", "GP-21", "SG-07", "SG-14", "SG-15", "CF-05", "CF-09", "CF-19")

# Whose text the survival check proves: the roles' old ids that section 3 names.
SURVIVAL_IDS = MODIFIED_IDS


def role_of(req_id):
    for role in ROLES:
        if req_id in role.ids:
            return role
    return None


def profile_files():
    import sys
    sys.path.insert(0, str(ROOT / "tools"))
    import manifest
    return manifest.PROFILE_FILES


def read_profile(root=ROOT):
    import sys
    sys.path.insert(0, str(ROOT / "tools"))
    import manifest
    return manifest.read_profile(root)


def edition_tag(label="edition-6", root=ROOT):
    """The tag the catalog names for an edition: the frozen release the text is read from."""
    rows = json.loads((Path(root) / "profiles" / "catalog.json").read_text(encoding="utf-8"))
    for row in rows:
        if row["label"] == label:
            return row["tag"]
    raise LookupError("the catalog has no edition %r" % label)


def profile_at_tag(tag, root=ROOT):
    """The profile text of a release, as `manifest.read_profile` joins it: read with `git show`, never copied."""
    parts = []
    for rel in profile_files():
        done = subprocess.run(["git", "-C", str(root), "show", "%s:%s" % (tag, rel)], capture_output=True)
        if done.returncode != 0:
            raise RuntimeError("git show %s:%s failed: %s" % (tag, rel, done.stderr.decode("utf-8", "replace")))
        parts.append(done.stdout.decode("utf-8"))
    return "\n".join(parts)


_HEADING = re.compile(r"^(#{2,4}) (.*)$")
_REQ_HEADING = re.compile(r"^### ([A-Z]{2,3}-\d\d)\b")


def requirements(text):
    """Requirement id -> its text (heading line included), from `### ID` to the next heading of any level."""
    found = {}
    current = None
    lines = []
    for line in text.split("\n"):
        heading = _HEADING.match(line)
        if heading:
            if current is not None:
                found[current] = "\n".join(lines)
            req = _REQ_HEADING.match(line)
            current = req.group(1) if req else None
            lines = [line] if req else []
        elif current is not None:
            lines.append(line)
    if current is not None:
        found[current] = "\n".join(lines)
    return found


def hosts(text):
    """(all host ids, phone host ids) as section 2.1 defines them. Raises when the definition is absent."""
    listed = re.search(r"closed list of host ids is ((?:`[a-z0-9-]+`(?:, |, and | and )?)+)", text)
    if not listed:
        raise LookupError("section 2.1 has no 'closed list of host ids is ...' sentence")
    all_ids = re.findall(r"`([a-z0-9-]+)`", listed.group(1))
    phone = re.search(r"((?:`[a-z0-9-]+`(?:, |, and | and )?)+) (?:is|are) the phone hosts?", text)
    if not phone:
        raise LookupError("section 2.1 does not name the phone hosts")
    return tuple(all_ids), tuple(re.findall(r"`([a-z0-9-]+)`", phone.group(1)))


def split_rows(req_text, host_ids):
    """(body lines, {host: [row lines]}) of one requirement. A row starts at `- <host id>: ` and runs over the lines
    that follow it with two leading spaces. A host that has two rows in one requirement is an error of the text."""
    row_start = re.compile(r"^- (%s): " % "|".join(re.escape(h) for h in host_ids))
    body = []
    rows = {}
    current = None
    for line in req_text.split("\n"):
        start = row_start.match(line)
        if start:
            host = start.group(1)
            if host in rows:
                raise ValueError("two rows for %s in one requirement" % host)
            rows[host] = [line]
            current = host
        elif current is not None and line.startswith("  "):
            rows[current].append(line)
        else:
            current = None
            body.append(line)
    return body, rows


_LABEL = re.compile(r"^(?:- |\d+\. )(?:[^`:\n]{1,48}:\s+)?")
_HOST_LABEL = re.compile(r"^(?:macOS|Windows|WSL2|Linux|iOS|Android|macos|windows|wsl2|linux-server|ios|android):\s+")
_CUT = re.compile(r"(?<=[.?!])\s+(?=[A-Z`\"(\d]|(?:macOS|iOS|macos|ios|android|wsl2|windows|linux-server): )")


def sentences(text):
    """The sentences of a text, by the boundaries in the module docstring."""
    out = []
    for line in text.split("\n"):
        line = re.sub(r"\s+", " ", line).strip()
        if not line or line.startswith("#"):
            continue
        line = _LABEL.sub("", line, count=1)
        for piece in _CUT.split(line):
            piece = _HOST_LABEL.sub("", piece.strip(), count=1)
            if piece:
                out.append(piece)
    return out


def normal(text):
    return re.sub(r"\s+", " ", text).strip()


def desktop_text(role, texts, host_ids, phone_ids):
    """The text of a role that a desktop reader has: each id's body and rows of desktop hosts. An id that is a row
    of desktop hosts counts whole. Rows of a phone host are left out, so a sentence cannot survive in one."""
    pieces = []
    for req_id in role.ids:
        if req_id not in texts:
            continue
        if req_id in role.host_only:
            if set(role.host_only[req_id]) & set(phone_ids):
                continue
            pieces.append(texts[req_id])
            continue
        body, rows = split_rows(texts[req_id], host_ids)
        pieces.append("\n".join(body))
        for host, lines in rows.items():
            if host not in phone_ids:
                pieces.append("\n".join(lines))
    return "\n".join(pieces)


def in_pool(new, pool_joined):
    """A reworded sentence may be split over the body and the rows of its role: `new` holds the fragments, joined by
    ' || ', and every fragment must be in the desktop text of the role, word for word."""
    fragments = [normal(f) for f in new.split(" || ")]
    return all(f and f in pool_joined for f in fragments)


def load_rewords(path=REWORD_LIST):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return data["entries"]


def survival(old_texts, new_texts, host_ids, phone_ids, rewords, ids=SURVIVAL_IDS):
    """The result of the survival check, as two lists.

    missing  (id, sentence) of the old text that is neither in the desktop text of its role nor reworded on the list
    stale    reword entries that are wrong: `old` is no sentence of the old text, `old` equals `new`, or `new` is not in
             the desktop text of the role (a listed rewording that is not the text)
    """
    missing = []
    stale = []
    needed = set()
    pools = {}
    by_old = {normal(e["old"]): e for e in rewords}
    for req_id in ids:
        role = role_of(req_id)
        if role is None:
            raise LookupError("%s is in no role" % req_id)
        if role.name not in pools:
            pool = desktop_text(role, new_texts, host_ids, phone_ids)
            pools[role.name] = (set(sentences(pool)), normal(" ".join(sentences(pool))))
        pool_sentences, pool_joined = pools[role.name]
        for sentence in sentences(old_texts[req_id]):
            if sentence in pool_sentences:
                continue
            entry = by_old.get(sentence)
            if entry is not None and in_pool(entry["new"], pool_joined):
                needed.add(sentence)
                continue
            missing.append((req_id, sentence))
    old_sentences = {s for req_id in ids for s in sentences(old_texts[req_id])}
    for entry in rewords:
        old = normal(entry["old"])
        new = normal(entry["new"])
        if old not in old_sentences:
            stale.append((old, "old is no sentence of the old text"))
        elif old == new:
            stale.append((old, "old equals new"))
        else:
            role = role_of(next(i for i in ids if old in sentences(old_texts[i])))
            if not in_pool(entry["new"], pools[role.name][1]):
                stale.append((old, "new is not in the text of the role"))
            elif old in {s for s in pools[role.name][0]}:
                stale.append((old, "the old sentence is still in the text, so it is not reworded"))
    return missing, stale
