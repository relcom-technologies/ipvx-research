"""Drive four local child processes. Only a disposable archive has the relay probe."""
import argparse
from contextlib import contextmanager, ExitStack
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import zipfile

HERE = Path(__file__).resolve().parent

from verify_profile import need, digest, identifiers, cursor, sql, events, select, wait
ROLES = "ARSB"
CASES = ("clean","one","two","three","cap","withdraw","suspend","blocked","expired","restart","late")


def instrument(blob,path):
    with zipfile.ZipFile(blob) as z, zipfile.ZipFile(path,"x") as dest:
        for name in z.namelist():
            raw = z.read(name)
            if name == "__main__.py":
                raw = b"from test_adapter import install\ninstall()\n"+raw
            dest.writestr(name,raw)
        dest.write(HERE/"test_adapter.py","test_adapter.py")


def scenario(folder,app,case):
    folder.mkdir(mode=0o700)
    home = folder/"peer"
    command = [sys.executable,"-IB",str(app)]
    pin = None
    data = os.urandom(265)
    tid = os.urandom(16).hex()
    ids = list(identifiers(tid,data,2))
    source = folder/"input"
    source.write_bytes(data)
    def cli(verb,*args,code=0):
        opts = ["--pin",pin] if pin else []
        p = subprocess.run([*command,verb,"--home",str(home),*opts,*args],
                           timeout=15,capture_output=True,cwd=folder)
        if not (p.stdout or p.stderr).startswith(b"{"):
            raise ValueError(f"{verb} exited without a service response {p.returncode}")
        v = json.loads(p.stdout or p.stderr)
        need(p.returncode == code, f"{verb} {p.returncode} {v.get('status')}")
        return v
    pin = cli("init")["pin"]
    runs = []
    a,b = (home/r/"peer"/"network.sqlite" for r in "AB")
    def start(kind):
        env = dict(os.environ,IX_TRIAL=kind,IX_MESSAGE=ids[0])
        return subprocess.Popen([*command,"run","--home",str(home),"--pin",pin,"--seconds","36"],
                                stdout=subprocess.PIPE,cwd=folder,env=env)
    @contextmanager
    def launch(kind):
        proc = start(kind)
        try:
            status = json.loads(proc.stdout.readline())
            need(status["status"] == "READY" and status["pin"] == pin,"service startup")
            root = home/json.loads((home/"active.json").read_bytes())["directory"]
            with ExitStack() as stack:
                logs = {r:stack.enter_context((root/r/"events.jsonl").open("rb")) for r in ROLES}
                yield root
                final = cli("status")["nodes"]["A"]
                proc.send_signal(signal.SIGINT)
                need(proc.wait(timeout=10)==130,"controlled stop")
                records = events(root,logs)
                runs.append(dict(sessions=status["sessions"],events=records,final=final))
            need(not root.exists() and not (home/"active.json").exists(), "cleanup")
        finally:
            if proc.poll() is None:
                proc.send_signal(signal.SIGINT)
                proc.wait(timeout=10)

    def finish():
        def done():
            state = cursor(a)
            if state["base"] == len(data) or state["stopped"] or state["cancelled"]:
                return state
        current = wait(done,22)
        fail = case in ("three","withdraw","blocked","expired")
        progress = cli("progress","--id",tid,code=2 if fail else 0)
        if fail:
            need(progress["status"] in ("INCONCLUSIVE","POLICY_DENIED") and current["base"] == 0,
                 "missing completion")
            time.sleep(.28)
        else:
            need(progress["status"]=="COMPLETE" and progress["confirmed"] == len(data), "progress")
            need(cli("get","--id",tid,"--digest",digest(data),"saved")["status"]=="SAVED"
                 and (folder/"saved").read_bytes()==data, "received bytes")
        return progress["status"]

    with launch(case) as root:
        before = cli("status")["nodes"]["A"]["paths"]
        need(before == {"R":2,"S":4}, "both paths")
        need(cli("queue","--id",tid,"input")["status"] == "ACTIVE","queue")
        source.unlink()
        if case in ("restart","late"):
            wait(lambda:any(x.get("withheld") for x in events(root)),3)
            saved = cursor(a)
            need(saved["attempts"]==1 and saved["base"]==0 and saved["pending"],"pending state")
        else:
            result = finish()
    if case in ("restart","late"):
        if case == "late":
            time.sleep(6)
        with launch("after_restart"):
            result = finish()
    state = cursor(a)
    out = b.parent/"delivery"/"receiving"
    got = out.read_bytes()
    need(got == data[:128] if state["stopped"] else got == data,"receiver prefix")
    need(cursor(b)["prefix"] == len(got), "receiver cursor")
    credited = sql(a,"SELECT message FROM receipts WHERE phase=2")
    deliveries = sql(b,"SELECT message FROM deliveries")
    requests = sql(a,"SELECT message FROM requests")
    return dict(case=case,runs=runs,ids=ids,digest=digest(data),profile=pin,
                result=result,confirmed=state["base"],stored=len(got),attempts=state["attempts"],
                reason=state.get("reason"),ended=state.get("ended"),hint=state.get("last_router"),
                delivered=sorted(v.hex() for v, in deliveries),credited=sorted(v.hex() for v, in credited),
                requested=sorted(v.hex() for v, in requests))


