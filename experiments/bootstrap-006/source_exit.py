"""One disposable source child at a specified boundary of a BOOTSTRAP-006 trial."""
import json
import os
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from outbox import Source, advance, canonical, receipt


def main(root, stage):
    row = json.loads((root/"device"/"seed.json").read_bytes())
    source = Source(root/"source", row)
    if stage == "queued":
        source.enqueue(**json.loads(sys.stdin.buffer.readline(4096)))
        os._exit(75)
    if stage != "receipt":
        raise ValueError("unexpected interruption")

    def exchange(request):
        sys.stdout.buffer.write(canonical(request)+b"\n")
        sys.stdout.buffer.flush()
        result = json.loads(sys.stdin.buffer.readline(1025))
        # Validate the reply before exiting, without updating the queue.
        tail = advance(request["tail"], request["seq"], request["now"],
                       request["proof"], request["successor"])
        receipt(result, request["seq"], tail, {"CONFLICT"})
        os._exit(76)

    source.deliver(exchange, 2000000011)


if __name__ == "__main__":
    main(Path(sys.argv[1]), sys.argv[2])
