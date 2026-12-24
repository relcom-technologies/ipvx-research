"""Local two-path forwarding through twelve INTEROP-007 C99 relay instances."""
from contextlib import ExitStack, contextmanager
from pathlib import Path
import subprocess
import sys


SOURCE = Path(__file__).resolve().parents[2] / "interop-007"
sys.path.insert(0, str(SOURCE))
from binding import Relay


def build_library(directory: Path) -> Path:
    """Build the repository relay in a private scratch directory."""
    library = directory.resolve() / "relay.so"
    flags = ["-std=c99", "-O2", "-Wall", "-Wextra", "-Werror", "-pedantic", "-fPIC"]
    if sys.platform == "darwin":
        flags.append("-dynamiclib")
        for root in ("/opt/homebrew", "/usr/local"):
            prefix = Path(root) / "opt/openssl@3"
            if prefix.is_dir():
                flags.extend([f"-I{prefix}/include", f"-L{prefix}/lib"])
                break
    else:
        flags.append("-shared")
    subprocess.run(["cc", *flags, SOURCE/"relay.c", "-lcrypto", "-o", library],
                   cwd=directory, check=True, timeout=60)
    return library


class Transit:
    """One experiment. Only directed link keys are provisioned to the relays."""

    def __init__(self, library_path, total, paths, hop=None, outage=None, clock=None):
        self._setup = library_path, total, paths
        self._clock = clock
        self._hop = hop
        self._outage = outage
        self._resources = ExitStack()
        self._lanes = {}

    def __enter__(self):
        if self._setup is None:
            raise ValueError("transit already used")
        library, total, paths = self._setup
        self._setup = None
        if len(paths) != 2:
            raise ValueError("expected two paths")
        seen = set()
        with ExitStack() as resources:
            lanes = {}
            for lane, path in enumerate(paths):
                forward, reverse = path["forward"], path["reverse"]
                if len(forward) != 7 or len(reverse) != 7:
                    raise ValueError("expected seven directed link pairs")
                for key in (*forward, *reverse):
                    if type(key) is not bytes or len(key) != 32 or key in seen:
                        raise ValueError("invalid or reused link key")
                    seen.add(key)
                handles = resources.enter_context(ExitStack())
                relays = []
                for i in range(1, 7):
                    # Ordered from the DATA source. ACK travels toward index 0.
                    keys = forward[i-1] + forward[i] + reverse[i] + reverse[i-1]
                    factory = (self._outage if self._outage is not None and
                               lane == 0 and path["nodes"][i] == 7 else Relay)
                    relay = handles.enter_context(factory(library, lane, i, total, path["nodes"],
                                                          path["context"], keys))
                    relay.grant(0, path["until"])
                    relays.append(relay)
                lanes[lane] = handles, relays, tuple(path["nodes"])
            self._resources = resources.pop_all()
            self._lanes = lanes
        return self

    def __exit__(self, *_):
        self._lanes.clear()
        self._resources.close()

    @contextmanager
    def _active(self, lane):
        if type(lane) is not int or lane not in self._lanes:
            raise ValueError("unknown or closed lane")
        handles, relays, nodes = self._lanes[lane]
        try:
            yield relays, nodes
        except Exception as error:
            # A failed hop can leave only some relay counters advanced.
            del self._lanes[lane]
            handles.close()
            raise ValueError("transit stopped") from error

    def renew(self, lane: int, now: int, until: int) -> None:
        """Extend the existing relay grants without replacing any sequence state."""
        with self._active(lane) as (relays, _):
            for relay in relays:
                relay.grant(now, until)

    def _cross(self, a, b, raw):
        if type(raw) is not bytes:
            raise ValueError("invalid outgoing frame")
        if self._hop is None:
            return raw
        received = self._hop(a, b, raw)
        if type(received) is not bytes or received != raw:
            raise ValueError("invalid received frame")
        return received

    def route(self, lane: int, side: int, now: int, frame: bytes) -> list[bytes]:
        """Use one logical instant or sample the observer clock at each relay."""
        with self._active(lane) as (relays, nodes):
            if type(side) is not int or side not in (0, 1):
                raise ValueError("unknown direction")
            if side == 1:
                nodes, relays = nodes[::-1], reversed(relays)
            frames = [self._cross(nodes[0], nodes[1], frame)]
            for i, relay in enumerate(relays, 1):
                outgoing = relay.frame(side, self._clock() if self._clock else now, frames[-1])
                if not relay.current(self._clock() if self._clock else now):
                    raise ValueError("grant not current")
                frames.append(self._cross(nodes[i], nodes[i+1], outgoing))
        return frames
