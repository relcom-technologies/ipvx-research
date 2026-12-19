"""Two decisions in separate invocations for a disposable test witness."""
from hashlib import sha256
from pathlib import Path
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from store8 import create, locked
from bodies8 import messages, verify_initial

BASE = 312 + 1176
LIMIT = BASE + 4*65


def require(condition):
    if not condition:
        raise ValueError("invalid input or decision")


def digest(raw):
    return sha256(raw).digest()


def command(args, raw):
    require(len(args) in (3, 4))
    op, home, choice, *extra = args
    if op == "init":
        require(not raw and not extra and choice in ("1", "2", "3", "4"))
        key = Ed25519PrivateKey.generate()
        create(home, bytes([int(choice)]) + key.private_bytes_raw())
        return key.public_key().public_bytes_raw()

    first = op == "initial"
    if first:
        require(not extra and len(raw) == BASE and digest(raw[:312]).hex() == choice)
        source = None
    else:
        require(op == "withdraw" and len(extra) == 1 and choice in ("1", "2")
                and len(raw) in (BASE+3*65, LIMIT))
        source = int(choice)
    local = raw[:312]
    initial, final = messages(local, raw[312:BASE], source)
    binding = digest(local) + digest(initial)
    if not first:
        verify_initial(local, initial, raw[BASE:])
        require(digest(final).hex() == extra[0])
        decision = bytes([source]) + digest(final)

    with locked(home) as store:
        slot = store.seed[0]
        key = Ed25519PrivateKey.from_private_bytes(store.seed[1:])
        require(key.public_key().public_bytes_raw() == local[24+32*slot:56+32*slot])
        if first:
            if store.initial is None:
                store.approve_initial(binding)
            require(store.initial == binding)
            message = initial
        else:
            require(store.initial == binding)
            if store.decision is None:
                store.approve_decision(decision)
            require(store.decision == decision)
            message = final
        # The durable decision precedes the signature, including on retry.
        return bytes([slot]) + key.sign(message)


def main(argv):
    try:
        raw = sys.stdin.buffer.read(LIMIT+1)
        require(len(raw) <= LIMIT)
        answer = command(argv, raw)
    except (OSError, ValueError, InvalidSignature):
        print("REJECT", file=sys.stderr)
        return 1
    sys.stdout.buffer.write(answer)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
