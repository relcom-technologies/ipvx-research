import json, os, subprocess, sys, time, zipfile
from pathlib import Path
from importlib.metadata import version
from ipc_api import check, decode_hex, sha
from transfer import CHUNK
APP = Path(sys.argv[0]).resolve()

ROLES = "ARSB"

def doctor():
    with zipfile.ZipFile(APP) as archive:
        deps = archive.read("requirements.lock").decode().splitlines()
        count = len(json.loads(archive.read("inventory.json")))
    for item in deps:
        if item:
            name, expected = item.split("==")
            check(version(name) == expected, "dependency mismatch "+name)
    check(sys.flags.isolated and sys.flags.dont_write_bytecode, "launch with python3 -IB")
    modules = ("bcp","adapters","integration","runners","ipc_api","stream_client",
               "select_path","local_service","neighbor_admission","local_node","durable",
               "fixture","transfer","file_transfer","bcp.core","bcp.state","bcp.wire",
               "adapters.bcp02.codec","integration.bcp02.runtime","runners.bcp02.runtime")
    for item in modules:
        check(sys.modules[item].__file__.startswith(str(APP)+os.sep), "external module "+item)
    return dict(status="LOCAL_ONLY",inputs=count, dependencies=deps,
                sha256=sha(APP.read_bytes()), seconds_limit=120, data_link="AF_UNIX")

def stop(channel, proc):
    try:
        channel.sendall(b"Q")
    except OSError:
        pass
    try:
        proc.wait(timeout=2)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()

def body(path, limit):
    with path.open("rb") as f:
        raw = f.read(limit+1)
    check(0 < len(raw) <= limit, "empty or oversized input")
    return raw

def upload(api, tid, data):
    value = api.open_stream(tid,len(data),sha(data))
    deadline = time.monotonic()+35
    while value["status"] in ("ACTIVE","PENDING"):
        check(time.monotonic() < deadline, "client timed out, outcome unknown")
        if value["status"] == "PENDING":
            time.sleep(.035)
            value = api.status(tid)
        else:
            pos = value["confirmed"]
            value = api.write(tid,pos,data[pos:pos+CHUNK])
    return value

def download(api, tid, expected):
    decode_hex(expected,32)
    raw = bytearray()
    while True:
        result = api.read(tid,len(raw))
        if result["status"] != "DATA":
            return result
        raw.extend(result["body"])
        check(len(raw) <= result["total"] <= 32768, "manifest bounds")
        if len(raw) == result["total"]:
            check(sha(raw) == expected, "file digest mismatch")
            return dict(status="DATA",body=bytes(raw))

