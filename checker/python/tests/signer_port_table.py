"""The shared signer-port case table, `conformance/fixtures/signer-port-cases.json`, and its loader.

One table of `(exit, line)` answers and the typed result each must give through the signer port. The Python and the Rust contract tests read the same file, so a test never copies a
value the table owns.
`load` refuses a table that is mis-shaped, so a case that cannot be run is a failure and never a skip.
"""
import json
from pathlib import Path
from typing import NamedTuple

TABLE = Path(__file__).resolve().parents[3] / "conformance" / "fixtures" / "signer-port-cases.json"
_TOP = {"version", "purpose", "results", "cases"}
_CASE = {"id", "command", "exit", "expect", "why"}


class TableError(Exception):
    """The table is not in the one form the contract tests read."""


class Case(NamedTuple):
    id: str
    command: str
    exit: int
    line: bytes
    expect: str


def _line(raw):
    if ("line" in raw) == ("line_hex" in raw):
        raise TableError("%s: exactly one of `line` and `line_hex`" % raw["id"])
    if "line" in raw:
        if type(raw["line"]) is not str:
            raise TableError("%s: `line` is text" % raw["id"])
        return raw["line"].encode("utf-8")
    try:
        return bytes.fromhex(raw["line_hex"])
    except (TypeError, ValueError):
        raise TableError("%s: `line_hex` is hex" % raw["id"]) from None


def parse(table):
    """The `Case` list of a decoded table, or `TableError`."""
    if type(table) is not dict or set(table) != _TOP or table["version"] != 1:
        raise TableError("the table is the closed object of version 1")
    results = table["results"]
    if type(results) is not list or not results or len(set(results)) != len(results):
        raise TableError("`results` is a non-empty list of distinct names")
    if type(table["cases"]) is not list or not table["cases"]:
        raise TableError("`cases` is a non-empty list")
    seen, found = set(), []
    for raw in table["cases"]:
        if type(raw) is not dict or type(raw.get("id")) is not str or not raw["id"]:
            raise TableError("every case has an id")
        if not (set(raw) - {"line", "line_hex"}) == _CASE:
            raise TableError("%s: the members of a case are %s and one of line, line_hex" % (raw["id"], sorted(_CASE)))
        if raw["id"] in seen:
            raise TableError("%s: the id is used twice" % raw["id"])
        seen.add(raw["id"])
        if type(raw["exit"]) is not int or type(raw["exit"]) is bool:
            raise TableError("%s: `exit` is an integer" % raw["id"])
        if raw["expect"] not in results:
            raise TableError("%s: `expect` is one of `results`" % raw["id"])
        if type(raw["command"]) is not str:
            raise TableError("%s: `command` is a command name" % raw["id"])
        found.append(Case(raw["id"], raw["command"], raw["exit"], _line(raw), raw["expect"]))
    return found


def load(path=TABLE):
    return parse(json.loads(Path(path).read_text(encoding="utf-8")))


def offered(port, cases):
    """The cases whose command `port` has a call for. The checker's port asks `pubkey` only; the rows of the other
    commands are judged by a port that offers them."""
    return [case for case in cases if hasattr(port, case.command)]


def outcome(call):
    """What `call()` gives, in the names of the table: `('object', obj)`, `('key_unavailable', None)` or
    `('signer_unavailable', None)`. Any other exception is a defect and goes on."""
    from handsal_check import signer_port
    try:
        return "object", call()
    except signer_port.KeyUnavailable:
        return "key_unavailable", None
    except signer_port.SignerUnavailable:
        return "signer_unavailable", None
