"""Make a throwaway genesis org for tests: software keys, a draft, and the receipts that sign it.

Usage: genesis_throwaway.py mint --signer PATH --keys KEYS DIR          (input JSON on stdin)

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

The input is the input of genesis_build.py with two changes. The name must start with tmp-. A device without a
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

from handsal_check import emit, genesis, genesis_sigs, ijson, profiles  # noqa: E402

SOFTWARE_LABEL = "throwaway software key"
SIGNER_IMPL = "handsal-sign-software"
HOME_VARIABLE = "HANDSAL_SIGN_SOFTWARE_HOME"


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
