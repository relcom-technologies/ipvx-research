"""CONTENT-001. Fetch one local page over the private STACK-013 links."""
from contextlib import ExitStack
from hashlib import sha256
import json
from pathlib import Path
import re
from secrets import token_bytes
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/"stack-013"))
from wire_peer import (A, B, S, PORT, T, Circuit, Linked, Trial, check, drop_privileges,
                       equal, ethernet, load, mac, wire)
from gate import Gate
from peer import Peer
from transfer import CHUNK, Receiver, Sender, datagram, message_id, parse

OTHER = {A: B, B: A}
RESOURCE = b"one.lab/"


def navigation(case):
    record = Path("navigation.txt")
    check(not record.is_symlink(), "invalid navigation file")
    if record.exists():
        match = re.fullmatch(rb"(page|cut)\n([0-9a-f]{32})\n(one\.lab/)\n", record.read_bytes())
        check(match and match[1] == case.encode("ascii") and match[2] != b"0"*32, "invalid navigation")
        return bytes.fromhex(match[2].decode("ascii")), match[3]
    request = token_bytes(16)
    while not any(request):
        request = token_bytes(16)
    return request, RESOURCE


class Output:
    def __init__(self, fixture, peer):
        self.f, self.peer = fixture, peer

    def send(self, raw):
        check(not self.f.sent and raw[:14] == mac(self.peer)+mac(S)+b"\x88\xb5", "egress link")
        actual = self.f.circuit.hop(S, self.peer, raw)
        self.f.sent.append(actual)
        return len(actual)


def fetch(f, trial, source, send, case, request, resource):
    def admit(raw):
        peer = {mac(A): A, mac(B): B}[raw[6:12]]
        check(raw[:6] == mac(S) and raw[12:14] == b"\x88\xb5", "ingress link")
        result = Peer.receive(f.relay, peer, wire(S, raw))
        check(result["action"] == "FORWARD" and result["out"]["to"] == OTHER[peer], "relay path")
        return result["out"]

    gate = Gate(source, f.relay, admit, receipts=True)
    f.relay.ports = {peer: Output(f, peer) for peer in OTHER}

    def forward(peer, packet, kind, cut=False):
        equal((packet["to"], packet["destination"], packet["mode"], packet["kind"]),
              (S, mac(S).hex(), "full", kind))
        raw = ethernet(mac(S), mac(peer), bytes.fromhex(packet["body"]))
        code, key = gate.receive(send, f.circuit.hop(peer, S, raw))
        equal(code, "QUEUED")
        if cut:
            f.set_time(T+2)
            source.enqueue(T+2, proof=trial.fork)
            equal(gate.transmit(send, key), "WAIT_SYNC")
            check(not f.sent and not gate.tickets and not f.relay.queue, "pending egress")
            equal(source.deliver(send, T+2)["decision"], "CONFLICT")
            equal(gate.transmit(send, key), "REJECT")
            check(not f.sent and not gate.tickets and not f.relay.queue, "conflict egress")
            return None
        equal(gate.transmit(send, key), "SENT")
        actual, = f.sent
        f.sent.clear()
        check(not gate.tickets and not f.relay.queue and actual[:6] == mac(OTHER[peer]), "egress")
        return actual

    a, b = f.a, f.b
    equal((b.name, b.target, a.target), ("one.lab", A, B))
    equal(resource, b.name.encode("ascii")+b"/")

    # Peer.receive authenticates the resolved source. Bind its first stream
    # manifest to the outstanding request before accepting any response data.
    def requested(identity, total, checksum):
        check(identity == request and 1024 <= total <= 8192, "unexpected response")
        return Receiver(identity, total, checksum)

    b.new_receiver = requested
    raw = forward(B, b.packet(datagram(request, resource)), 5)
    decision = a.core.receive(raw, **a.clock())
    fields = decision.frame.fields
    check(decision.action == "DELIVER" and decision.disposition == "NEW" and decision.frame.kind == 5
          and fields["source"] == a.target and fields["path"] == (B, S, A)
          and fields["message"] == message_id(decision.plaintext), "request delivery")
    kind, identity, _, _, _, body = parse(decision.plaintext)
    equal((kind, identity, body), (1, request, RESOURCE))
    page = (HERE/"page.html").read_bytes()
    check(1024 <= len(page) <= 8192, "page size")
    a.sender = Sender(identity, page)
    delivered = receipts = 0
    refusal = ""
    while not a.sender.complete:
        end = min(len(page), a.sender.base+CHUNK)
        chunk, = a.sender.poll(a.ms, before=end)
        data = forward(A, a.packet(chunk), 5, cut=case == "cut" and delivered == 1)
        if data is None:
            refusal = "WAIT_SYNC/REJECT"
            break
        result = b.receive(S, wire(B, data))
        equal((result["action"], result["kind"], result["disposition"]), ("DELIVER", 5, "NEW"))
        delivered += 1
        ack = forward(B, result["out"], 6)
        result = a.receive(S, wire(A, ack))
        equal((result["action"], result["kind"], result["disposition"]), ("DELIVER", 6, "RECEIPT"))
        equal(a.sender.base, end)
        receipts += 1

    if case == "cut":
        equal((delivered, receipts, refusal), (1, 1, "WAIT_SYNC/REJECT"))
        check(not b.receiver.complete and not a.sender.complete, "unexpected completion")
    else:
        received = b.receiver.result()
        check(a.sender.complete and received == page, "incomplete page")
        with Path("received.html").open("xb") as output:
            equal(output.write(received), len(received))
    return dict(case=case, sha256=sha256(page).hexdigest(), bytes=len(page), request=request.hex(),
                delivered=delivered, receipts=receipts, published=case == "page", refusal=refusal)


def run(worker, case, descriptors):
    drop_privileges()
    check(Path.cwd() == Path("/tmp") and worker in ("python", "go") and case in ("page", "cut"),
          "unexpected test context")
    request, resource = navigation(case)
    program = ([sys.executable, "-I", "-B", HERE.parent/"bootstrap-006"/"recovery_worker.py"]
               if worker == "python" else ["/usr/local/bin/portlab", "-test.run=^TestRecoveryWorker$"])
    rows = load(PORT/"cases.json")["cases"][30:40]
    equal([rows[k]["id"] for k in (1, 5)], [32, 36])
    with ExitStack() as stack:
        circuit = Circuit(Path(case+".pcap"), descriptors, stack)

        def restrict(event, args):
            if event.startswith("socket.") or event in ("os.exec", "os.fork", "os.system"):
                raise RuntimeError("only prebound Ethernet descriptors")
            if event == "subprocess.Popen":
                check([str(arg) for arg in args[1]] == list(map(str, program)), "unexpected child")

        sys.addaudithook(restrict)
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        trial = Trial(root/"trial", program, rows)
        source = trial.reopen()
        send = stack.enter_context(trial.open())
        trial.prepare(source, send, "conflict")
        equal(source.probe(send, T+1), trial.active)
        f = stack.enter_context(Linked(trial.home/"relay", trial.row, circuit))
        f.b.receive(S, f._setup(A, f.a.announce(S)))
        decisions = fetch(f, trial, source, send, case, request, resource)
        return dict(profile=f.relay.core.profile.hex(), frames=circuit.frames, decisions=decisions)


if __name__ == "__main__":
    print(json.dumps(run(sys.argv[1], sys.argv[2], sys.argv[3:])))
