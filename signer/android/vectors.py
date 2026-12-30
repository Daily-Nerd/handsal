"""Writes what the device test app carries from the repository, so that no value is copied by hand.

`vectors.bin`: the signer's conformance vectors (CF-04), framed by the harness's own loader, as a count and then per
vector: name, command, stdin, anchor and exit, each string as a 4-byte big-endian length and its bytes.
`agree.txt`: a context of the known answers of `agree` and the public fixture key it is asked against.

`run.json`: the guided run, the file verify.py judges a report by.

Run: uv run --no-project python -I signer/android/vectors.py <output directory>
"""
import json
import struct
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "conformance"))

import run  # noqa: E402

PEER = "X2.agree"


def framed(value):
    return struct.pack(">I", len(value)) + value


def main(out):
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    vectors = [v for v in run.load_vectors(REPO / "conformance" / "vectors") if run.role_selects("signer", v["command"])]
    with open(out / "vectors.bin", "wb") as bin_file:
        bin_file.write(struct.pack(">I", len(vectors)))
        for vector in vectors:
            for part in (vector["name"].encode(), vector["command"].encode(), run.build_stdin(vector),
                         vector["anchor"].encode(), str(vector.get("exit", 0)).encode()):
                bin_file.write(framed(part))
    fixtures = REPO / "conformance" / "fixtures"
    peer = json.loads((fixtures / "keys.json").read_text("utf-8"))["keys"][PEER]
    context = json.loads((fixtures / "agree-kat.json").read_text("utf-8"))["vectors"][0]["context"]
    (out / "run.json").write_bytes((REPO / "signer" / "android" / "shared" / "run.json").read_bytes())
    (out / "agree.txt").write_text("\n".join((context, PEER, peer["x"], peer["y"])) + "\n", "utf-8")


if __name__ == "__main__":
    main(sys.argv[1])
