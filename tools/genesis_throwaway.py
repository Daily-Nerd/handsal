"""Make a throwaway genesis org for tests: software keys, a draft, and the receipts that sign it.

Usage: genesis_throwaway.py mint --signer PATH --keys KEYS DIR          (input JSON on stdin)
       genesis_throwaway.py add-device --signer PATH --link PATH --key HOME (input JSON on stdin)

PATH is the absolute path of the handsal-sign-software binary (swift build, signer/apple). KEYS and DIR must not
exist: KEYS gets one directory per software device (the signer's key directories), DIR gets the draft and the
receipts. The tool needs nothing beyond Python and this checkout; run it with the checker's interpreter:

  python -I tools/genesis_throwaway.py mint --signer /abs/handsal-sign-software --keys /abs/keys out < tmp-acme.json

What this is, in plain words:

  This makes a throwaway org for tests. It asks the software signer to make a key for each software device,
  builds the draft with the same code as genesis_build.py, asks the signer to sign one receipt per software key,
  and writes the draft and the receipts to DIR. It holds no key and signs nothing itself: the signer keeps each
  key in KEYS, so the same key signs again later, bound to this org and to no other.

  The key class is declared, not attested, so the keys do not prove a person or a device.

  The name prefix tmp- and the label phrase "throwaway software key" are a courtesy that readers can see.
  They are not a protection.

  Such an org must never be pinned on a real machine, because a pin is permanent.

add-device gives a throwaway org one more software key, through the org's own device.add:

  python -I tools/genesis_throwaway.py add-device --signer /abs/handsal-sign-software --link /abs/handsal-link \\
      --key /abs/new-home < add.json

HOME (--key) must not exist: the signer makes the new key in it. The input is one closed object,
{"original": the org's original genesis document, "parent": {"id", "performer"} of the act the new one follows
(performer null when that is the org's genesis), "person", "label" (starting with "throwaway software key"),
"signers": [absolute key directories]}. The first signer's key signs the device.add that names the new key; each
other signer's key signs one counted endorsement of it; the new key signs the last endorsement, the one that proves
it holds its key, and that is the act that binds the key to this org and to no other. The tool prints one line,
{"admit": {"act", "sigs"}, "kid", "link_code_hash"}: the act item that the checker's admit takes. It never decides
whether enough people agreed: admit does.

The link code is made and shown by handsal-link, never by this tool: the person sees the code on the terminal this
tool runs in, so run it from a terminal. Without one, handsal-link refuses and nothing is made.

The signer reads the attached device.add without any key, so it cannot tell who signed it. A caller that invents a
device.add naming a new key can bind that key to any tmp- org. The key then signs only for that throwaway org, where
its acts count for nothing. The binding guards against mistakes, not against someone who controls the caller.

The input of mint is the input of genesis_build.py with two changes. The name must start with tmp-. A device without a
pubkey is a software device: its label must start with "throwaway software key" and a key is made for it.
The tool refuses any signer that does not call itself handsal-sign-software, so it never drives the Touch ID one.
"""
import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path

# The directory of this file is not on sys.path under -I, and genesis_build pins the checker of this checkout
# before any checker module is imported: the order of these lines is the contract.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import genesis_build  # noqa: E402,F401

from handsal_check import chain, emit, encoding, errors, genesis, genesis_sigs, ijson, profiles  # noqa: E402

SOFTWARE_LABEL = "throwaway software key"
SIGNER_IMPL = "handsal-sign-software"
HOME_VARIABLE = "HANDSAL_SIGN_SOFTWARE_HOME"
DEVICE_ADD = "local:handsal.device.add"
ENDORSE = "local:handsal.act.endorse"


class Signer:
    """The software signer at `path`, called one command per process. Its environment holds only its key
    directory, its stderr is ours (the person sees each render), its stdout is one JCS line. No timeout and no
    retry: the signer's own lock never blocks."""

    def __init__(self, path):
        self.path = path

    def _run(self, command, home, value):
        if not os.path.isabs(self.path):
            raise genesis_build.Refusal("signer_unavailable")
        env = {} if home is None else {HOME_VARIABLE: home}
        stdin = b"" if value is None else emit.emit_result(value)
        try:
            done = subprocess.run([self.path, command], input=stdin, stdout=subprocess.PIPE, env=env, check=False)
        except OSError:
            raise genesis_build.Refusal("signer_unavailable") from None
        try:
            answer = ijson.loads(done.stdout)
        except ijson.Unparseable:
            answer = None
        return done.returncode, answer

    def version(self):
        status, answer = self._run("version", None, None)
        if status != 0 or type(answer) is not dict:
            raise genesis_build.Refusal("signer_unavailable")
        return answer

    def _call(self, command, home, value):
        status, answer = self._run(command, home, value)
        if status == 0 and type(answer) is dict:
            return answer
        if type(answer) is dict and set(answer) == {"error"} and type(answer["error"]) is str:
            raise genesis_build.Refusal("signer_refused", signer=answer["error"])
        raise RuntimeError("the signer answered %s with status %d and no result" % (command, status))

    def keygen(self, home, label, person):
        """The public key {agree, class, kid, sign} of a new key kept in the directory `home`."""
        return self._call("keygen", home, {"label": label, "person": person})

    def sign(self, home, sign_in):
        """The receipt {jws, receipt_id} of the key in `home` over `sign_in` ({attachments, draft})."""
        return self._call("sign", home, sign_in)

    def pubkey(self, home):
        """The public key {agree, class, kid, sign} of the key kept in the directory `home`."""
        return self._call("pubkey", home, None)


class Link:
    """The link tool at `path` (handsal-link): the one owner of the link code and of how it is shown. It is run
    with no argument, no stdin and an empty environment; its stderr and its controlling terminal are ours, which
    is where it draws the code. Its stdout is one JCS line, and the code itself never reaches it."""

    def __init__(self, path):
        self.path = path

    def code(self):
        """The hash of a fresh link code, as the tool prints it. A tool that cannot run is `link_unavailable`, one
        that refuses (no display, say) is `link_refused` with its word; any other answer is a bug, not a refusal."""
        if not os.path.isabs(self.path):
            raise genesis_build.Refusal("link_unavailable")
        try:
            done = subprocess.run([self.path], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, env={}, check=False)
        except OSError:
            raise genesis_build.Refusal("link_unavailable") from None
        try:
            answer = ijson.loads(done.stdout)
        except ijson.Unparseable:
            answer = None
        if done.returncode == 0 and type(answer) is dict and set(answer) == {"link_code_hash"}:
            code = answer["link_code_hash"]
            if type(code) is str and encoding.is_hashstr(code):
                return code
        if done.returncode != 0 and type(answer) is dict and set(answer) == {"error"} and type(answer["error"]) is str:
            raise genesis_build.Refusal("link_refused", link=answer["error"])
        raise RuntimeError("the link tool answered with status %d and no link code hash" % done.returncode)


def read_input(value, signer_class):
    """`(spec, slots)`: the builder's `read_input` of `value`, and the indexes of its software devices, the ones
    that have no pubkey. A software device is a `{person, label}` object; every other shape fault is the builder's.
    A software device stands in with a placeholder of the signer's class while the builder reads the shape of the
    input: its types are right, its values are never used (a key the signer made replaces it before anything is
    built)."""
    slot = {"agree": {}, "class": signer_class, "kid": "", "sign": {}}
    devices = value.get("devices") if type(value) is dict else None
    slots = [i for i, d in enumerate(devices) if type(d) is dict and "pubkey" not in d] if type(devices) is list else []
    filled = {**value, "devices": [{**d, "pubkey": slot} if i in slots else d for i, d in enumerate(devices)]} if slots else value
    return genesis_build.read_input(filled), slots


def mint(value, profile_set, signer, keys, directory):
    """The draft and the receipts of a throwaway org, written to the new directory `directory`, with the keys the
    signer made in the new directory `keys` (one subdirectory per software device index):
    `{document, draft_bytes, receipts: {kid: bytes}, result}`. Everything that can be refused is refused before
    a directory or a key exists. A failure after that removes what this run made and is raised again."""
    info = signer.version()
    if info.get("impl") != SIGNER_IMPL or type(info.get("class")) is not str:
        raise genesis_build.Refusal("signer_unavailable")
    spec, slots = read_input(value, info["class"])
    if not spec["name"].startswith(genesis_build.THROWAWAY_PREFIX):
        raise genesis_build.Refusal("name_not_throwaway")
    for index in slots:
        if not spec["devices"][index]["label"].startswith(SOFTWARE_LABEL):
            raise genesis_build.Refusal("label_not_throwaway", device=index)
    made = []   # the directories this run created, and so the only ones it may remove
    try:
        for path in (directory, keys):
            genesis_build.make_directory(path)
            made.append(path)
        os.chmod(keys, 0o700)
        homes = {index: os.path.join(keys, str(index)) for index in slots}
        for index, home in homes.items():
            device = spec["devices"][index]
            spec["devices"][index] = {**device, "pubkey": signer.keygen(home, device["label"], device["person"])}
        composed = genesis_build.compose(spec, profile_set)
        doc = composed["document"]
        sign_in = genesis_build.sign_input(doc)
        receipts, key_dirs = {}, {}
        for index, home in homes.items():
            kid = spec["devices"][index]["pubkey"]["kid"]
            signed = signer.sign(home, sign_in)
            act = genesis_sigs.read(signed["jws"], doc, genesis.doc_hash(doc), sign_in["draft"]["org"], profile_set.wire)
            if act is None or act.kid != kid or set(signed) != {"jws", "receipt_id"}:
                raise RuntimeError("the checker does not read this receipt as a genesis.sign of the document")
            receipts[kid] = emit.emit_result(signed) + b"\n"
            key_dirs[kid] = str(index)
        unsigned = sorted(d["kid"] for d in doc["devices"] if d["kid"] not in receipts)
        result = {"document_hash": composed["document_hash"], "draft_hash": composed["draft_hash"],
                  "hash12": composed["hash12"], "keys": key_dirs, "signed": sorted(receipts), "unsigned": unsigned}
        genesis_build.write_once(Path(directory) / "draft.json", composed["draft_bytes"])
        for kid, data in receipts.items():
            genesis_build.write_once(Path(directory) / ("receipt-%s.json" % kid), data)
    except BaseException:
        for path in reversed(made):
            shutil.rmtree(path)
        raise
    return {"document": doc, "draft_bytes": composed["draft_bytes"], "receipts": receipts, "result": result}


ADD_KEYS = {"label", "original", "parent", "person", "signers"}


def read_add_input(value):
    """The input of `add_device`: a closed object, types only. Every `signers` entry must be an absolute path."""
    malformed = genesis_build.Refusal("malformed_input")
    if type(value) is not dict or set(value) != ADD_KEYS:
        raise malformed
    parent, signers = value["parent"], value["signers"]
    if (type(value["original"]) is not dict or type(parent) is not dict or set(parent) != {"id", "performer"}
            or type(parent["id"]) is not str or type(parent["performer"]) not in (str, type(None))
            or type(value["person"]) is not str or type(value["label"]) is not str
            or type(signers) is not list or not signers or not all(type(path) is str for path in signers)):
        raise malformed
    for index, path in enumerate(signers):
        if not os.path.isabs(path):
            raise genesis_build.Refusal("key_not_absolute", signer=index)
    return value


def check_original(original, profile_set):
    """The refusal of an `original` that is not the original of a throwaway org: a document with a `prev`, one the
    checker refuses on its own (the rule the signer applies to an attached document), or one whose name is not
    tmp-."""
    if original.get("prev") is not None:
        raise genesis_build.Refusal("not_original")
    try:
        genesis.check_alone(original, genesis.Context(profile_set, True))
    except errors.Refused as refused:
        raise genesis_build.Refusal(refused.code) from None
    if not original["name"].startswith(genesis_build.THROWAWAY_PREFIX):
        raise genesis_build.Refusal("name_not_throwaway")


def _receipt(signer, home, draft, attachments, org, wire, kid, method):
    """The receipt of the key in `home` over `draft`, and the checker's reading of it. Only a receipt the checker
    reads as a chain act of this org, of this method, by this key, is returned."""
    signed = signer.sign(home, {"attachments": attachments, "draft": draft})
    act = chain.read(signed["jws"], wire, org)
    if (act is None or act.kid != kid or act.method != method or act.id != signed["receipt_id"]
            or set(signed) != {"jws", "receipt_id"}):
        raise RuntimeError("the checker does not read this receipt as the %s of this key" % method)
    return signed, act


def add_device(value, profile_set, signer, link, key):
    """`{admit, kid, link_code_hash}`: a new software key made in the new directory `key`, and the act group that
    adds it to the throwaway org of `value["original"]`. `admit` is the checker's act item `{act, sigs}`: the
    primary device.add by `signers[0]`, then one counted endorsement by each of `signers[1:]`, then the new key's
    own endorsement of the primary (its proof of possession), which carries the original. The builder computes no
    quorum: the checker's `admit` decides. Everything that can be refused is refused before the key exists. This
    run makes `key` itself, exclusively, before the signer is asked for a key (the signer uses a directory that
    exists), so a directory that is there already, whoever made it and whenever, is `key_exists` and is never
    touched. A failure after that removes `key`, the one directory this run made, and is raised again."""
    spec = read_add_input(value)
    info = signer.version()
    if info.get("impl") != SIGNER_IMPL or type(info.get("class")) is not str:
        raise genesis_build.Refusal("signer_unavailable")
    original = spec["original"]
    check_original(original, profile_set)
    if not spec["label"].startswith(SOFTWARE_LABEL):
        raise genesis_build.Refusal("label_not_throwaway")
    code = link.code()
    org, wire, parent = genesis.doc_hash(original), profile_set.wire, spec["parent"]
    homes = spec["signers"]
    try:
        os.makedirs(key, mode=0o700)
    except FileExistsError:
        raise genesis_build.Refusal("key_exists") from None
    try:
        pub = signer.keygen(key, spec["label"], spec["person"])
        body = {**pub, "label": spec["label"], "link_code_hash": code, "person": spec["person"]}
        primary_draft = {"body": body, "method": DEVICE_ADD, "org": org, "parent": parent}
        primary, act = _receipt(signer, homes[0], primary_draft, {}, org, wire, signer.pubkey(homes[0])["kid"], DEVICE_ADD)
        endorse = {"body": {"act": act.id}, "head": {"id": parent["id"], "kind": "chain"}, "method": ENDORSE, "org": org,
                   "parent": {"id": act.id, "performer": act.performer}}
        sigs = []
        for home in homes[1:]:
            signed, _ = _receipt(signer, home, endorse, {"act": primary["jws"]}, org, wire, signer.pubkey(home)["kid"], ENDORSE)
            sigs.append(signed["jws"])
        proof, _ = _receipt(signer, key, endorse, {"act": primary["jws"], "original": original}, org, wire, pub["kid"], ENDORSE)
        sigs.append(proof["jws"])
    except BaseException:
        shutil.rmtree(key)
        raise
    return {"admit": {"act": primary["jws"], "sigs": sigs}, "kid": pub["kid"], "link_code_hash": code}


def _add_device(args, stdin, stdout):
    if not os.path.isabs(args.key):
        raise genesis_build.Refusal("key_not_absolute")
    if os.path.lexists(args.key):
        raise genesis_build.Refusal("key_exists")
    value = genesis_build.read_text(stdin.read())
    out = add_device(value, profiles.load(), Signer(args.signer), Link(args.link), args.key)
    stdout.write(emit.emit_result(out) + b"\n")


def _mint(args, stdin, stdout):
    if not os.path.isabs(args.keys):
        raise genesis_build.Refusal("keys_not_absolute")
    value = genesis_build.read_text(stdin.read())
    out = mint(value, profiles.load(), Signer(args.signer), args.keys, args.dir)
    stdout.write(emit.emit_result(out["result"]) + b"\n")


def _parser():
    parser = argparse.ArgumentParser(prog="genesis_throwaway.py", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    minted = commands.add_parser("mint", help="write a throwaway draft and its receipts to a new directory")
    minted.add_argument("--signer", required=True, metavar="PATH",
                        help="absolute path of the handsal-sign-software binary; any other signer is refused")
    minted.add_argument("--keys", required=True, metavar="KEYS",
                        help="absolute path of a new directory: the signer keeps one key directory per software device in it")
    minted.add_argument("dir", metavar="DIR")
    minted.set_defaults(run=_mint)
    added = commands.add_parser("add-device", help="add a new software key to a throwaway org through its own device.add")
    added.add_argument("--signer", required=True, metavar="PATH",
                       help="absolute path of the handsal-sign-software binary; any other signer is refused")
    added.add_argument("--link", required=True, metavar="PATH",
                       help="absolute path of the handsal-link binary, which shows the link code on the terminal")
    added.add_argument("--key", required=True, metavar="HOME",
                       help="absolute path of a new directory: the signer keeps the new key in it")
    added.set_defaults(run=_add_device)
    return parser


def main(argv=None, stdin=None, stdout=None):
    """0 when the command did its job, 2 when it printed a refusal. A crash is never caught."""
    args = _parser().parse_args(argv)
    stdin = sys.stdin.buffer if stdin is None else stdin
    stdout = sys.stdout.buffer if stdout is None else stdout
    try:
        args.run(args, stdin, stdout)
    except genesis_build.Refusal as refusal:
        stdout.write(emit.emit_result({"error": refusal.code, **refusal.extra}) + b"\n")
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
