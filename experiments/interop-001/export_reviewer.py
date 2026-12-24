"""Export an offline reviewer for the nine INTEROP submissions from HEAD."""
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import subprocess
import sys
from zipfile import ZipFile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import export_inputs as inputs
from kit import encode, unique

MATERIALS = (
    "docs/proposals/bcp-0.2/vectors.json",
    "docs/proposals/bcp-0.2/fixture-context.json",
    "experiments/name-001/vectors.json",
    "bcp/evidence/offline-checks.json",
)
CHECKS = ("boot", "link", "port", "recovery", "manual", "transit", "client", "sender")


def package(revision, read):
    files = {path: read(path) for path in MATERIALS}
    request = inputs.request_bytes(files.__getitem__)
    # Bind to every byte of the handout, including its notes and revision.
    handout = inputs.package(revision, read, request)
    digest = sha256(handout).hexdigest()
    files["experiments/interop-001/kit.py"] = read("experiments/interop-001/kit.py")
    checks = {"INTEROP-001": dict(cases=len(json.loads(request)["cases"]), sha256=inputs.DIGEST)}
    with ZipFile(BytesIO(handout)) as z:
        for index, name in enumerate(CHECKS, 2):
            folder = f"experiments/interop-{index:03}/"
            program = folder + f"check_{name}.py"
            files[program] = read(program)
            cases = files[folder+"cases.json"] = z.read(folder+"cases.json")
            reference = folder + ("expected.json" if name == "sender" else "oracle.json")
            raw = files[reference] = read(reference)
            oracle = json.loads(raw, object_pairs_hook=unique)
            field = "cases_sha256" if name in ("transit", "client", "sender") else "request_sha256"
            sha = sha256(cases).hexdigest()
            count = len(json.loads(cases)["cases"])
            if (oracle[field] != sha or len(oracle["answers"]) != count
                    or any(type(row["id"]) is not int or row["id"] != i
                           for i, row in enumerate(oracle["answers"], 1))):
                raise ValueError(f"unmatched oracle for {name}")
            checks[f"INTEROP-{index:03}"] = dict(cases=count, sha256=sha)
    files["review.json"] = encode(dict(schema=1, revision=revision, inputs_sha256=digest,
                                       comparisons=checks))
    template = read("experiments/interop-001/pack/reviewer.md.in")
    files["START.md"] = (template.replace(b"{{REVISION}}", revision.encode())
                         .replace(b"{{INPUTS_SHA256}}", digest.encode()))
    return inputs.archive(files)


def build():
    return package(*inputs.snapshot("export_reviewer.py"))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: export_reviewer.py NEW_OUTPUT.zip")
    try:
        inputs.write_new(Path(sys.argv[1]), build())
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError) as err:
        sys.exit("reviewer export failed: "+str(err))
