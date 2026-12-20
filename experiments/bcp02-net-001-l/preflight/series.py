"""One read-only NET-001-L diagnostic inside a separately approved BCP service.

No deployment, source selection, account, fallback, retry or registry write.
Only the observer's cadence stream goes to stdout. Fixed stage records use stderr.
"""
import argparse
from contextlib import contextmanager
from hashlib import file_digest, sha256
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(HERE.parents[1]), str(HERE)]

from bcp.wire import Reject
import cadence
import observe
from preflight import beacon, bundle_contract, fetch, launch


class Stop(Exception):
    """Fixed local reason, never text returned by either operator or Helios."""


def free_port(*, after=False):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        if after:
            # A recently closed client connection may still be in TIME_WAIT.
            # This does not allow sharing an active Linux listening socket.
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            probe.bind(("127.0.0.1", 8545))
        except OSError:
            raise Stop("loopback_unavailable") from None


def start(binary, digest, config, root, home):
    # launch.check already checked the executable and ran --version under
    # these service limits. Do not select another binary between the steps.
    with binary.open("rb") as f:
        if file_digest(f, "sha256").hexdigest() != digest:
            raise Stop("binary_changed")
    if config["endpoint"] != "http://127.0.0.1:8545":
        raise Stop("unexpected_endpoint")
    args = [str(binary), "ethereum", "--network", "sepolia", "--checkpoint", root,
            "--strict-checkpoint-age", "--rpc-bind-ip", "127.0.0.1", "--rpc-port", "8545",
            "--execution-rpc", config["execution_rpc"], "--consensus-rpc", config["consensus_rpc"],
            "--data-dir", str(home/"data")]
    return subprocess.Popen(args, cwd=home, env={"HOME": str(home)}, stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def shutdown(child):
    if child.poll() is not None:
        raise Stop("helios_exited")
    child.terminate()
    try:
        child.wait(timeout=5)
    except subprocess.TimeoutExpired:
        child.kill()
        child.wait(timeout=5)
        raise Stop("forced_shutdown") from None


@contextmanager
def session(binary, digest, config, root, stage):
    # A fresh HOME prevents persistent state from an earlier series.
    # Both success and observer rejection take this same cleanup path.
    with tempfile.TemporaryDirectory(prefix="series-") as directory:
        free_port()
        child = start(binary, digest, config, root, Path(directory))
        try:
            stage("helios_started")
            yield child
        finally:
            shutdown(child)
            free_port(after=True)
    stage("cleanup_checked")


def encode(event):
    return json.dumps(event, sort_keys=True, separators=(",", ":"), allow_nan=False)


def run(binary, *, clock_trusted, emit, diagnostic, wall=time.time, monotonic=time.monotonic,
        sleep=time.sleep, checkpoint_contract=None):
    """Refuse the first failed gate. Only a complete, validated record returns 0."""
    def stage(name, **details):
        diagnostic(dict(stage=name, utc=int(wall()), **details))

    if clock_trusted is not True:
        stage("series_stopped", reason="clock_untrusted")
        return 2
    tick, utc = monotonic(), wall()
    try:
        protocol, record = launch.references()
        # Pick one response contract before any lookup. Never retry under a
        # different interpretation, even for an otherwise identical root.
        assess = beacon.assess
        if checkpoint_contract is None:
            stage("checkpoint_contract", contract_id="strict-two-flags", protocol_sha256=launch.REG_DIGEST)
        else:
            contract_id = bundle_contract.verify(checkpoint_contract, protocol)
            assess = beacon.assess_bundle
            stage("checkpoint_contract", contract_id=contract_id, protocol_sha256=launch.REG_DIGEST,
                  contract_sha256=checkpoint_contract)
        checked = launch.check(binary)
        digest = record["helios_binary_sha256"]
        if checked["binary_sha256"] != digest:
            raise Stop("binary_changed")
        diagnostic(dict(checked, utc=int(wall())))
        free_port()
        values = []
        for index in (0, 1):
            stage("checkpoint_lookup", source=index)
            try:
                values.append(fetch.get(index))
            except fetch.SourceError as error:
                stage("checkpoint_lookup_failed", source=index, reason=error.reason)
                return 2
        now = wall()
        if abs(now-utc-(monotonic()-tick)) > 5:
            raise Stop("clock_untrusted")
        candidate = assess(*values, record["checkpoint"], int(now))
        diagnostic(dict(candidate, utc=int(now)))
        if candidate["stage"] != "checkpoint_agreement":
            return 2
        root = candidate["root"]
        rows = []

        def sample(row):
            if child.poll() is not None:
                raise Stop("helios_exited")
            rows.append(row)
            emit(row)

        def trace(row):
            if child.poll() is not None:
                raise Stop("helios_exited")
            stage("observer", **row)

        with session(binary, digest, protocol["helios"], root, stage) as child:
            sample(dict(event="start", checkpoint=root, binary=digest,
                        mode="read-only-preflight", transactions=0, utc=int(wall())))
            try:
                closed = observe.observe(bytes.fromhex(root[2:]), bytes.fromhex(digest),
                                         emit=sample, diagnostic=trace, clock_trusted=True,
                                         wall=wall, monotonic=monotonic, sleep=sleep)
            except Reject as err:
                if err.code != "STATE_UNAVAILABLE":
                    raise
                terminal = dict(event="stopped", reason=err.code, utc=int(wall()))
            else:
                if type(closed) is not int or not 0 <= closed <= 4:
                    raise Stop("observer_count")
                terminal = (dict(event="end", verified_windows=4, utc=int(wall())) if closed == 4
                            else dict(event="cutoff", closed_windows=closed, utc=int(wall())))
            try:
                summary = cadence.summarize([*rows, terminal])
            except ValueError:
                raise Stop("invalid_trace") from None
        # Never publish an end event before both process and directory
        # cleanup. The terminal timestamp is the observer's completion time.
        emit(terminal)
        payload = "".join(encode(r)+"\n" for r in [*rows, terminal]).encode()
        stage("series_result", outcome=summary["outcome"], closed_windows=len(summary["windows"]),
              trace_sha256=sha256(payload).hexdigest())
        return 0 if summary["outcome"] == "COMPLETED" else 2
    except (Stop, launch.Refused) as err:
        stage("series_stopped", reason=str(err))
    except Reject as err:
        stage("series_stopped", reason=err.code)
    except (OSError, ValueError, subprocess.SubprocessError, KeyError, TypeError):
        stage("series_stopped", reason="local_error")
    return 2


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--approved-read-only", required=True, action="store_true",
                        help="operator attests to a separate, unused BCP diagnostic permit")
    parser.add_argument("--clock-synchronized", required=True, action="store_true")
    parser.add_argument("--helios-binary", type=Path, required=True)
    parser.add_argument("--checkpoint-contract-sha256",
                        help="only for a permit explicitly naming the proposed bundle contract")
    args = parser.parse_args()
    if sys.platform != "linux" or not sys.flags.isolated:
        print(encode(dict(stage="series_stopped", reason="service_environment")), file=sys.stderr)
        return 2
    return run(args.helios_binary, clock_trusted=args.clock_synchronized,
               checkpoint_contract=args.checkpoint_contract_sha256,
               emit=lambda row: print(encode(row), flush=True),
               diagnostic=lambda row: print(encode(row), file=sys.stderr, flush=True))


if __name__ == "__main__":
    sys.exit(main())
