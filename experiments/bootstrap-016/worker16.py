"""Disposable single-process lab node. Only the authenticated store survives SIGKILL."""
import json
from pathlib import Path
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from store16 import EPOCH, Store, require
from query15 import request
from worker13 import Worker
from bootstrap import digest
from data16 import exercise


def pair(raw):
    keys = (Ed25519PrivateKey, X25519PrivateKey)
    value = tuple(k.from_private_bytes(bytes.fromhex(r)) for k, r in zip(keys, raw, strict=True))
    binding = digest(b"".join(k.public_key().public_bytes_raw() for k in value))
    return value, binding


class Recovery(Worker):
    def __init__(self, path, config):
        local = bytes.fromhex(config["local"])
        self.keys = bytes.fromhex(config["clocks"])
        self.relay = config["relay"]
        self.successor, pin = pair(config["successor"])
        require(pin == bytes.fromhex(config["pin"]), "successor credentials")
        initial = [bytes.fromhex(f) for f in config["initial"]] if "initial" in config else None
        self.ledger = Store(path, local, self.relay, self.keys, pin, initial)
        try:
            self.actors = {}
            for n, raw in enumerate(config["actors"], 1):
                self.actors[n], binding = pair(raw)
                require(binding == self.ledger.pins.devices[n-1], "prior credentials")
            require(len(self.actors) == 4, "roster")
            self.prefix = b"IQT3"+self.ledger.pins.profile+bytes([self.relay])
            self.pending = self.anchor = self.ticket = None
            self.tick = 0
        except BaseException:
            self.ledger.close()
            raise

    def send(self, ticket):
        if ticket is None:
            return "NO_RESERVATION"
        tick, h, identity, number, target = ticket
        check = self.check()
        state = check["ledger"]
        if (self.tick != tick or not check["interval"] or state["target"] != target
                or state["installed"]+1 != h or state["attested"] != target):
            return "CANCELLED"
        key = self.successor if target == 4 else self.actors[self.relay]
        return request(self.relay, identity, number, key[0]).hex()

    def data(self):
        before = self.check()
        if before["guard"] != "ACTIVE" or before["ledger"]["installed"] < 3:
            return "CLOSED"
        view = self.ledger.view()
        # The packet fixture operates in seconds. Use it only when the
        # complete fresh interval is inside the checkpoint's issue second.
        low, high = before["interval"]
        require(EPOCH+low//1000 == EPOCH+high//1000 == view.checkpoint.timestamp, "packet second")
        actors = self.actors.copy()
        if view.checkpoint.number == 4:
            actors[self.relay] = self.successor
        result = exercise(view, self.relay, self.relay-2, actors)
        require(self.check() == before, "state changed during atomic exercise")
        return result

    def call(self, cmd):
        ticket, self.ticket = self.ticket, None
        self.step(cmd["tick"])
        op = cmd["op"]
        if op == "notice":
            return self.ledger.notice(bytes.fromhex(cmd["frame"]))
        if op == "reserve":
            value = self.ledger.reserve(self.check()["interval"])
            if isinstance(value, tuple):
                self.ticket = (self.tick, *value)
                return "RESERVED"
            return value
        if op == "send":
            return self.send(ticket)
        if op == "install":
            return self.ledger.install(bytes.fromhex(cmd["frame"]))
        if op == "data":
            return self.data()
        if op in ("check", "begin", "finish"):
            return super().call(cmd)
        raise ValueError("command")


def commands():
    while line := sys.stdin.buffer.readline(16385):
        require(len(line) <= 16384 and line.endswith(b"\n"), "pipe record")
        yield json.loads(line)


if __name__ == "__main__":
    stream = commands()
    worker = Recovery(Path(sys.argv[1]), next(stream))
    try:
        for command in stream:
            value = worker.call(command)
            # Observing state for the transcript must not consume a ticket.
            print(json.dumps(dict(value=value, check=worker.check()), separators=(",", ":")),
                  flush=True)
    finally:
        worker.ledger.close()
