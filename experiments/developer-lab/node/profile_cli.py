"""NODE-002. Separate initial enrollment from later, bounded service launches."""
import argparse
from contextlib import ExitStack, contextmanager
import fcntl
import json
import os
from pathlib import Path
import signal
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time

from cryptography.exceptions import InvalidSignature
from console_api import APP, ROLES, body, doctor, download, stop, upload
from ipc_api import canonical, check, decode_hex, public, read, send, sha, verify
from local_service import Ed25519PrivateKey, IDS
from profile_node import actor
from storage import DOMAIN, clock, create, elapsed, private, profile
from stream_client import Client


@contextmanager
def locked(home):
    private(home,True)
    fd = os.open(home,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        # Child processes also hold this descriptor until their own exit.
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        yield fd
    finally:
        os.close(fd)


def access(role, manifest, ticket, pin):
    raw = decode_hex(ticket["proofs"][role])
    fields = json.loads(raw)[0][1]
    verify(manifest["peers"][role]["signer"],raw,["access/2",fields])
    check(fields["profile"] == pin and fields["role"] == role and
          fields["launch"] == ticket["launch"], "different activation")
    return fields


def disconnect(ch):
    try:
        ch.shutdown(socket.SHUT_WR)
    except OSError:
        pass


def spawn(stack,home,root,lock,first):
    jobs,channels = {},{}
    for r in ROLES:
        local,remote = socket.socketpair()
        channels[r] = stack.enter_context(local)
        with remote:
            cmd = [sys.executable,"-IB",str(APP),"_actor",str(remote.fileno())]
            p = subprocess.Popen(cmd,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
                                 pass_fds=(remote.fileno(),lock))
            jobs[r] = p
            stack.callback(stop,local,p)
            stack.callback(disconnect,local)
        send(local,dict(home=str(home),work=str(root/r),role=r,first=first))
    return jobs,channels


def wire(channels):
    # No link descriptors exist until all four roles have passed local validation.
    with ExitStack() as wires:
        ports = {r:{} for r in ROLES}
        for a,b in ("AR","AS","BR","BS"):
            left,right = socket.socketpair(socket.AF_UNIX,socket.SOCK_DGRAM)
            ports[a][b] = wires.enter_context(left).fileno()
            ports[b][a] = wires.enter_context(right).fileno()
        for r,ch in channels.items():
            peers = "RS" if r in "AB" else "AB"
            check(socket.send_fds(ch,[b"L"],[ports[r][p] for p in peers]) == 1, "fd transfer")
    sessions = {r:read(ch)["sessions"] for r,ch in channels.items()}
    for r,ch in channels.items():
        check(read(ch) == dict(active=r), "startup")
    pairs = []
    for a,b in ("AR","AS","BR","BS"):
        sid = sessions[a][str(IDS[b])]
        check(sid == sessions[b][str(IDS[a])], "different sessions")
        pairs.append(sid)
    check(len(set(pairs)) == 4, "shared session")
    return pairs


def start(home, supplied, seconds, stage):
    doctor()
    first = supplied is None
    if first:
        home.mkdir(mode=0o700)
    check(2 <= seconds <= 120, "lease")
    interrupted = False
    with locked(home) as lock:
        manifest = None if first else profile(home,supplied)
        check(not os.path.lexists(home/"active.json"),"stale active record")
        with ExitStack() as stack:
            root = Path(stack.enter_context(tempfile.TemporaryDirectory(dir=home,prefix="n")))
            check(len(os.fsencode(str(root/"A"/"api"))) <= 102, "shorter location required")
            jobs, channels = spawn(stack,home,root,lock,first)
            peers = {}
            for r,ch in channels.items():
                greet = read(ch)
                check(greet["role"] == r, "startup role")
                peers[r] = greet["info"]
            keys = [k for p in peers.values() for k in (*p["net"],p["signer"],p["application"]) if k]
            check(len(set(keys)) == 14, "repeated identity")
            if first:
                manifest = dict(domain=DOMAIN,origin=clock(),peers=peers)
            else:
                check(manifest["peers"] == peers, "unrecognized peer keys")
            check(elapsed(manifest["origin"])+seconds*1000 <= 1_780_000, "test epoch ending")
            pin = sha(canonical(manifest))
            ticket = dict(directory=root.name,launch=os.urandom(16).hex(),proofs={})
            for ch in channels.values():
                send(ch,dict(manifest=manifest,launch=ticket["launch"]))
            if first:
                for r,ch in channels.items():
                    check(read(ch) == {"created":r} and jobs[r].wait(timeout=4) == 0,"initialization")
                create(home/"enrollment.json",canonical(manifest))
                os.fsync(lock)
                return dict(status="ENROLLED",pin=pin,mode="ONE_HOST")
            for r,ch in channels.items():
                result = read(ch)
                check(result["role"] == r,"preflight")
                ticket["proofs"][r] = result["proof"]
                access(r,manifest,ticket,pin)
            stage["links"] = True
            sessions = wire(channels)
            active = home/"active.json"
            with active.open("xb") as f:
                stack.callback(active.unlink,missing_ok=True)
                f.write(canonical(ticket))
                f.flush()
                os.fsync(f.fileno())
            try:
                print(json.dumps(dict(status="READY",seconds=seconds,mode="ONE_HOST",pin=pin,
                                      sessions=sessions,processes={r:p.pid for r,p in jobs.items()})),
                      flush=True)
                end = time.monotonic()+seconds
                while time.monotonic() < end:
                    check(all(p.poll() is None for p in jobs.values()),"peer stopped")
                    time.sleep(.04)
            except KeyboardInterrupt:
                interrupted = True
            finally:
                for ch in channels.values():
                    try:
                        ch.sendall(b"Q")
                    except OSError:
                        pass
        check(all(p.returncode == 0 for p in jobs.values()), "abnormal exit")
    if interrupted:
        raise KeyboardInterrupt
    return dict(status="STOPPED")


def activation(home,pin):
    manifest = profile(home,pin)
    with ExitStack() as stack:
        fd = os.open(home,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        stack.callback(os.close,fd)
        try:
            fcntl.flock(fd,fcntl.LOCK_SH|fcntl.LOCK_NB)
        except BlockingIOError:
            pass
        else:
            raise ValueError("inactive launch")
    ticket = json.loads(private(home/"active.json").read_bytes())
    name = ticket["directory"]
    check(name.startswith("n") and Path(name).name == name, "runtime folder")
    root = private(home/name,True)
    proofs = {r:access(r,manifest,ticket,pin) for r in ROLES}
    return root, proofs


def status(home,pin):
    root,proofs = activation(home,pin)
    observed = {}
    for r,proof in proofs.items():
        raw = private(root/r/"view.json").read_bytes()
        fields = json.loads(raw)[0][1]
        verify(proof["pin"],raw,["local-view/1",fields])
        check(fields["role"] == r, "stale view")
        observed[r] = fields
    return dict(status="LAST_REPORTED",nodes=observed,mode="ONE_HOST")


def client(home,pin,role):
    root,proofs = activation(home,pin)
    folder = private(root/role,True)
    key = Ed25519PrivateKey.from_private_bytes(private(folder/"client.key").read_bytes())
    check(public(key) == proofs[role]["app"], "not current local client")
    return Client(folder/"api",key,proofs[role]["pin"])


def perform(args,stage):
    op = args.op
    if op == "doctor":
        return doctor()
    home = args.home.absolute()
    if op == "init":
        return start(home,None,2,stage)
    pin = args.pin
    decode_hex(pin,32)
    if op == "run":
        return start(home,pin,args.seconds,stage)
    if op == "status":
        return status(home,pin)
    api = client(home,pin,"B" if op in ("get","receive") else "A")
    tid = args.id
    if op == "progress":
        value = api.status(tid)
    elif op == "queue":
        raw = body(args.file,4096)
        value = api._call("enqueue",tid,dict(body=raw.hex()))
        if value["status"] in ("ACTIVE","PENDING","COMPLETE"):
            value["digest"] = sha(raw)
    elif op in ("send","put"):
        raw = body(args.file,136 if op == "send" else 32768)
        value = api.send_datagram(tid,raw) if op == "send" else upload(api,tid,raw)
        if value["status"] in ("SENT","COMPLETE"):
            value["digest"] = sha(raw)
    else:
        if os.path.lexists(args.file):
            raise FileExistsError("destination exists")
        value = api.receive_datagram(tid) if op == "receive" else download(api,tid,args.digest)
        if value["status"] == "DATA":
            raw = value["body"]
            create(args.file,raw)
            value = dict(status="SAVED",bytes=len(raw),digest=sha(raw))
    value.pop("body",None)
    value["id"] = tid
    return value


def main():
    os.umask(0o077)
    if len(sys.argv) == 3 and sys.argv[1] == "_actor":
        signal.signal(signal.SIGINT,signal.SIG_IGN)
        try:
            actor(int(sys.argv[2]))
        except (OSError,ValueError,TypeError,KeyError,EOFError,sqlite3.Error,InvalidSignature):
            raise SystemExit(2)
        return
    parser = argparse.ArgumentParser(description="IPvX NODE-003 private restart profile")
    sub = parser.add_subparsers(dest="op",required=True)
    sub.add_parser("doctor")
    for op in ("init","run","status","queue","put","progress","get","send","receive"):
        p = sub.add_parser(op)
        p.add_argument("--home",type=Path,required=True)
        if op != "init":
            p.add_argument("--pin",required=True)
        if op == "run":
            p.add_argument("--seconds",type=int,default=90)
        if op not in ("run","status","init"):
            p.add_argument("--id",required=True)
        if op == "get":
            p.add_argument("--digest",required=True)
        if op in ("put","get","send","receive","queue"):
            p.add_argument("file",type=Path)
    args = parser.parse_args()
    if args.op == "run":
        signal.signal(signal.SIGTERM,signal.default_int_handler)
    stage = dict(links=False)
    try:
        result = perform(args,stage)
        print(json.dumps(result,sort_keys=True),flush=True)
        if result["status"] not in ("LOCAL_ONLY","LAST_REPORTED","STOPPED","COMPLETE",
                                     "ENROLLED","SENT","SAVED","ACTIVE","PENDING"):
            raise SystemExit(2)
    except KeyboardInterrupt:
        raise SystemExit(130)
    except (OSError,ValueError,TypeError,KeyError,EOFError,sqlite3.Error,InvalidSignature) as exc:
        print(json.dumps(dict(error=type(exc).__name__,status="INCONCLUSIVE",**stage)),file=sys.stderr)
        raise SystemExit(2)
