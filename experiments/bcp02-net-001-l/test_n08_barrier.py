"""Check the N08 barrier against a small stand-in for nft. barrier_trial.py uses the real kernel."""
import json
import subprocess
import unittest

from n08_barrier import TABLE, Barrier, canonical

UPSTREAMS = (("execution.invalid", 443), ("consensus.invalid", 443))
UID = 60010


class FakeNft:
    """One foreign table, and ours while it is installed."""

    def __init__(self):
        self.commands, self.text, self.packets, self.foreign, self.fail, self.expired = [], None, 0, 7, None, False

    def __call__(self, command, data=None):
        self.commands.append(command)
        if command == ["nft", "-f", "-"]:
            if self.text is not None:
                raise subprocess.CalledProcessError(1, command)
            self.text = data
            if self.fail == "after commit":
                raise subprocess.TimeoutExpired(command, 10)
        elif command == ["nft", "delete", "table", "inet", TABLE]:
            if self.fail == "delete":
                raise subprocess.CalledProcessError(1, command)
            self.text = None
        else:
            assert command == ["nft", "-j", "list", "ruleset"]
            return json.dumps(dict(nftables=[dict(metainfo=dict(version="1")), *self.rows()]))
        return ""

    def rows(self):
        self.foreign += 1
        drop = [dict(counter=dict(packets=self.foreign, bytes=90)), dict(drop=None)]
        rows = [dict(table=dict(family="inet", name="host", handle=1)),
                dict(rule=dict(family="inet", table="host", chain="input", handle=3, expr=drop))]
        if self.text is not None:
            blocked = dict(family="inet", table=TABLE, name="blocked", type="uid")
            if not self.expired:
                blocked["elem"] = [dict(elem=dict(val=UID, timeout=2100, expires=2000))]
            rows += [dict(table=dict(family="inet", name=TABLE)), dict(set=blocked),
                     dict(chain=dict(family="inet", table=TABLE, name="output")),
                     dict(rule=dict(family="inet", table=TABLE, chain="output",
                                    expr=[dict(counter=dict(packets=self.packets, bytes=1)), dict(drop=None)]))]
        return rows


def fake(nft=None, *, users=(UID,), reached=lambda host: True):
    nft = FakeNft() if nft is None else nft
    return Barrier(UID, UPSTREAMS, execute=nft, listeners=lambda port: set(users),
                   connect=lambda uid, host, port: uid == UID and port == 443 and reached(host)), nft


class BarrierRules(unittest.TestCase):
    def test_one_round(self):
        barrier, nft = fake()
        barrier.check()
        before = barrier.rules()
        barrier.up()
        self.assertIn(f"blocked {{ {UID} }}", nft.text)
        self.assertIn('oifname != "lo" meta skuid @blocked counter drop', nft.text)
        self.assertNotEqual(barrier.rules(), before)
        nft.packets = 5
        self.assertEqual(barrier.dropped(), 5)
        barrier.down()
        barrier.down()
        self.assertEqual((barrier.rules(), barrier.reachable()), (before, (True, True)))
        with self.assertRaisesRegex(ValueError, "used barrier"):
            barrier.up()

    def test_only_what_changes_by_itself_is_left_out(self):
        row = dict(counter=dict(name="x", packets=1, bytes=2), elem=[dict(val=1, timeout=9, expires=3)], packets=4)
        self.assertEqual(canonical(row), dict(counter=dict(name="x"), elem=[dict(val=1, timeout=9)], packets=4))

    def test_refusals_before_the_run(self):
        for options, message in ((dict(users=(0,)), "approved user"), (dict(users=()), "approved user"),
                                 (dict(users=(UID, 0)), "approved user"),
                                 (dict(reached=lambda host: host != "consensus.invalid"), "unreachable")):
            with self.subTest(message=message, **{k: str(v) for k, v in options.items()}):
                barrier, nft = fake(**options)
                with self.assertRaisesRegex(ValueError, message):
                    barrier.check()
                self.assertIsNone(nft.text)
        nft = FakeNft()
        nft.text = "from an earlier run"
        barrier, _ = fake(nft)
        with self.assertRaisesRegex(ValueError, "leftover"):
            barrier.check()
        with self.assertRaisesRegex(ValueError, "foreign"):
            barrier.down()
        self.assertEqual(nft.text, "from an earlier run")

    def test_unknown_outcome_is_still_taken_down(self):
        barrier, nft = fake()
        nft.fail = "after commit"
        with self.assertRaises(subprocess.TimeoutExpired):
            barrier.up()
        self.assertIsNotNone(nft.text)
        barrier.down()
        self.assertIsNone(nft.text)

    def test_expired_barrier_is_not_a_zero(self):
        barrier, nft = fake()
        with self.assertRaisesRegex(ValueError, "down"):
            barrier.dropped()
        barrier.up()
        nft.expired = True
        with self.assertRaisesRegex(ValueError, "down"):
            barrier.dropped()


if __name__ == "__main__":
    unittest.main()
