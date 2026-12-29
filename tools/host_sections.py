"""Host sections of the host-trust rules: the role table, the section parser and the sentence extractor.

A host-trust rule has one body and one row per host (spec section 2.1, "host"). This module is the one owner of
three things that `tools/tests/test_host_sections.py` and nothing else needs:

* `ROLES`, the map from a role (pin probe, pin writer, helper trust, display channel, store location, `local-keys`)
  to the requirement ids that carry it. A requirement-to-role fact is written here once.
* the parser: the text of one requirement, its rows and its host list. The host list is read from the spec
  (section 2.1), never listed a second time.
* the sentence extractor and the survival check. It holds one claim, that nothing changed for a desktop host: every
  sentence of the text a release froze for a role is in the desktop text of the same role in the live spec for the same
  hosts it spoke of, and every sentence of that desktop text that the frozen text does not have is accounted for. What
  does not hold by itself is on the reviewed list (`host-reword-list.json`).

A sentence speaks of one host when its line is labelled with it (`macOS:`, `- Windows:`), when it is in that host's
row, or when it is in a requirement that is one host's alone; otherwise it speaks of every desktop host. The check does
not read host names in the running text of a sentence, and it compares sentences, not their order. A citation (`V:`,
`T:`, `O:`, `P:`, `C:`) says where a claim is tested and states no rule: a frozen one must still be in the text of its
role, and neither its place nor a new one is judged.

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

# The requirement ids this restructure issued. CF-19 is not among them: it existed and is in MODIFIED_IDS.
NEW_IDS = ("GP-25", "GP-26", "GP-27", "GP-28", "GP-29", "GP-30", "KC-10", "KC-11", "KC-12", "CF-20", "CF-21", "CF-22",
           "CF-23", "CF-24", "CF-25", "CF-26", "SG-18", "SG-19")


class Role:
    """One host-trust role: the requirement ids that carry it and how each id relates to the host rows.

    `ids`        every id whose text belongs to the role (the survival check reads these)
    `home`       the id that carries one row for every host, or None for a role with no host rows
    `host_only`  ids whose whole text is the row of the named hosts ("desktop" means every desktop host)
    """

    def __init__(self, name, ids, home=None, host_only=None):
        self.name = name
        self.ids = tuple(ids)
        self.home = home
        self.host_only = dict(host_only or {})


ROLES = (
    Role("pin-probe", ("GP-10", "GP-11", "GP-14", "GP-17"), home="GP-10",
         host_only={"GP-11": ("windows",), "GP-17": ("wsl2",)}),
    Role("pin-writer", ("GP-12", "GP-21"), home="GP-12"),
    Role("helper-trust", ("SG-14", "SG-15", "CF-05"), home="SG-14"),
    Role("display", ("SG-07",), home="SG-07"),
    Role("store-location", ("CF-09",), home="CF-09"),
    Role("local-keys", ("CF-19", "CF-20", "CF-21"), host_only={"CF-21": ("desktop",)}),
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


_SCOPE_LABEL = re.compile(r"^(?:- |\d+\. )?(macOS|Windows|WSL2|Linux|iOS|Android|macos|windows|wsl2|linux-server|ios|android)"
                          r"(?: \([^)`]*\))?:\s+")
_HOST_OF_LABEL = {"macos": "macos", "windows": "windows", "wsl2": "wsl2", "linux": "linux-server",
                  "linux-server": "linux-server", "ios": "ios", "android": "android"}
EVERY = "every"
_CITATION = re.compile(r"^[VTOPC]: ")


def scoped_sentences(text, default=EVERY):
    """(host, sentence) of a text, by the boundaries in the module docstring. A host label holds to the end of its
    line; a sentence under no label speaks of `default`."""
    out = []
    for line in text.split("\n"):
        line = re.sub(r"\s+", " ", line).strip()
        if not line or line.startswith("#"):
            continue
        label = _SCOPE_LABEL.match(line)
        scope = _HOST_OF_LABEL[label.group(1).lower()] if label else default
        line = _LABEL.sub("", line, count=1)
        for piece in _CUT.split(line):
            piece = piece.strip()
            label = _SCOPE_LABEL.match(piece)
            if label:
                scope = _HOST_OF_LABEL[label.group(1).lower()]
            piece = _HOST_LABEL.sub("", piece, count=1)
            if piece:
                out.append((scope, piece))
    return out


def sentences(text):
    """The sentences of a text."""
    return [sentence for _host, sentence in scoped_sentences(text)]


def normal(text):
    return re.sub(r"\s+", " ", text).strip()


def _own_host(role, req_id):
    """The host a whole requirement belongs to, or EVERY."""
    only = role.host_only.get(req_id, ())
    return only[0] if len(only) == 1 and only[0] != "desktop" else EVERY


def desktop_places(role, texts, host_ids, phone_ids):
    """(place, host, sentence) of the text of a role that a desktop reader has. A place is a requirement id (its body,
    or its whole text where it is one host's) or `<id>:<host>` (a row). Phone rows are no desktop text."""
    found = []
    for req_id in role.ids:
        if req_id not in texts or set(role.host_only.get(req_id, ())) & set(phone_ids):
            continue
        body, rows = split_rows(texts[req_id], host_ids)
        found += [(req_id, h, s) for h, s in scoped_sentences("\n".join(body), _own_host(role, req_id))]
        for host, lines in rows.items():
            if host not in phone_ids:
                first = lines[0][len("- %s: " % host):]
                found += [("%s:%s" % (req_id, host), host, s)
                          for _h, s in scoped_sentences("\n".join([first] + lines[1:]))]
    return found


def load_rewords(path=REWORD_LIST):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return data["entries"]


def survival(old_texts, new_texts, host_ids, phone_ids, rewords, ids=SURVIVAL_IDS):
    """The result of the survival check, as three lists.

    missing   (id, sentence) of the old text that the desktop text does not keep for the same hosts, and that no entry
              accounts for
    stale     (text, why) of each entry that is wrong: it names an old sentence that is not one, a sentence that is not
              at the place it says, a place of another host than the one the old sentence spoke of, or a change that
              did not happen
    unlisted  (place, sentence) of the desktop text that the old text does not have and no entry names

    An entry is `{old, new, ...}`: `new` is a list of `[place, text]`; `old` is empty for a sentence that is new.
    """
    desktop = {h for h in host_ids if h not in phone_ids}

    def whole(hosts_of):
        return {EVERY} if EVERY in hosts_of or desktop <= hosts_of else hosts_of

    old_of = {}   # role name -> {sentence: (id, hosts it spoke of)}
    new_of = {}   # role name -> [(place, host, sentence)]
    for req_id in ids:
        role = role_of(req_id)
        if role is None:
            raise LookupError("%s is in no role" % req_id)
        found = old_of.setdefault(role.name, {})
        for host, sentence in scoped_sentences(old_texts[req_id], _own_host(role, req_id)):
            found.setdefault(sentence, (req_id, set()))[1].add(host)
        if role.name not in new_of:
            new_of[role.name] = desktop_places(role, new_texts, host_ids, phone_ids)

    missing, stale, unlisted = [], [], []
    listed = set()   # (place, sentence) an entry accounts for
    accounted = {}   # (role name, old sentence) -> its entry holds
    for entry in rewords:
        old = normal(entry["old"])
        named = [(place, s) for place, text in entry["new"] for s in sentences(text)]
        listed.update(named)
        label = old or normal(entry["new"][0][1])
        roles = {role_of(place.split(":")[0]).name for place, _s in named}
        if len(roles) != 1:
            stale.append((label, "an entry names the places of one role"))
            continue
        name = roles.pop()
        places = {(place, s): host for place, host, s in new_of[name]}
        absent = [pair for pair in named if pair not in places]
        if absent:
            stale.append((label, "not in the text at %s: %r" % absent[0]))
            continue
        if not old:
            if any(s in old_of[name] for _place, s in named):
                stale.append((label, "listed as new, and the old text has it"))
            continue
        if old not in old_of[name]:
            stale.append((label, "old is no sentence of the old text"))
            continue
        was = whole(old_of[name][old][1])
        now = {places[pair] for pair in named}
        if was != {EVERY} and whole(now) != was:
            stale.append((label, "a sentence of %s is given to %s" % (sorted(was), sorted(now))))
            continue
        still = {(place, s) for place, s in places if s == old}
        if not still <= set(named):
            stale.append((label, "the old sentence is also in a place the entry does not name"))
            continue
        if all(s == old for _place, s in named) and whole(now) == was:
            stale.append((label, "nothing changed"))
            continue
        accounted[(name, old)] = True

    for name, found in old_of.items():
        for sentence, (req_id, was) in found.items():
            now = {host for _place, host, s in new_of[name] if s == sentence}
            if _CITATION.match(sentence):
                if not now:
                    missing.append((req_id, sentence))
                continue
            if (name, sentence) not in accounted and whole(now) != whole(was):
                missing.append((req_id, sentence))
    for name, places in new_of.items():
        unlisted += [(place, s) for place, _host, s in places if s not in old_of[name] and (place, s) not in listed
                     and not _CITATION.match(s)]
    return missing, stale, unlisted
