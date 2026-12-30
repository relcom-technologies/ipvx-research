"""Run one local experiment and check observations without exporting traces."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT))


def run(case):
    from audit import audit
    from probe import instrument, scenario
    with tempfile.TemporaryDirectory(prefix="ipvx-lab-",dir="/private/tmp" if sys.platform=="darwin" else "/tmp") as name:
        work = Path(name)
        original = ROOT/"ipvx-node.pyz"
        subprocess.run([sys.executable,"-IB",str(original),"doctor"],cwd=work,
                       check=True,stdout=subprocess.DEVNULL,timeout=10)
        app = work/"lab.pyz"
        instrument(original,app)
        result = scenario(work/"sample",app,case)
        report = audit(result)
        print("PASS",case," | ".join(("first block "+" -> ".join(report["first_block"]),
                                     "A "+str(report["confirmed"])+" B "+str(report["stored"]),
                                     report["result"])))
        print(json.dumps(report,indent=2,sort_keys=True))


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case",nargs="?",default="one",choices=(
        "clean","one","two","three","cap","withdraw","suspend","blocked","expired","restart","late"))
    args = parser.parse_args()
    try:
        for line in (ROOT/"SHA256SUMS").read_text().splitlines():
            checksum,name = line.split("  ",1)
            item = ROOT/name
            if (Path(name).name != name or item.is_symlink() or
                    hashlib.sha256(item.read_bytes()).hexdigest() != checksum):
                raise ValueError("integrity")
        run(args.case)
    except Exception as exc:
        print("INCONCLUSIVE",type(exc).__name__,"Check SHA256SUMS, Python, dependencies and local socket access.",
              file=sys.stderr)
        raise SystemExit(2)
