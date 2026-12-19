"""Public interface controls using generated lab traffic only."""
import copy
from hashlib import sha256
import json
from io import BytesIO
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

import router_port as port
from mixed_mesh import fixture, queue
from profile8 import OMIT


class PublicPort(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mode, cls.layout = "cross", "pair"
        nodes = port.LAYOUTS[cls.layout]
        roster, controls = [], []
        fresh = queue.identities

        def remember():
            keys, registrations = fresh()
            roster.extend(registrations)
            return keys, registrations

        sender, _, kind, count = OMIT[cls.mode]
        with patch.object(queue, "identities", remember):
            _, rows, wires = queue.simulate(cls.mode, router=fixture(
                f"{sender},{kind},{count}", port.observed(nodes, controls)))
        cls.data = dict(schema=port.SCHEMA, mode=cls.mode, nodes=nodes, roster=roster,
                        controls=controls, frames=[frame.hex() for frame in wires.values()],
                        events=[rows[n]["events"] for n in port.PEERS])

    def test_confirmation_delivery(self):
        from author_trial import link_observations
        # Both CONFIRMs arrive at the tap in cross. Only the second reaches node 13.
        self.assertEqual(link_observations(self.data), (2, 1, 1, 0))
        kinds = {sha256(raw).hexdigest(): raw[20] for raw in map(bytes.fromhex, self.data["frames"])}
        first, final = [e for e in self.data["events"][12] if e[0] >= 20_100_500
                        and e[1:3] == ["rx", 7] and kinds[e[3]] == 3]
        self.assertIn([first[0], "loss", 7, first[3]], self.data["events"][12])
        changed = copy.deepcopy(self.data)
        changed["controls"] = [c for c in changed["controls"] if c[:4] != [13, final[0], "rx", 7]]
        with self.assertRaisesRegex(ValueError, "missing participant input"):
            link_observations(changed)
        for outcome in ("loss", "drop"):
            hidden = copy.deepcopy(changed)
            hidden["events"][12].append([final[0], outcome, 7, final[3]])
            with self.subTest(outcome=outcome), self.assertRaisesRegex(ValueError, "missing handshake"):
                link_observations(hidden)
        refused = copy.deepcopy(self.data)
        refused["events"][12].append([final[0], "superseded", 7, final[3]])
        with self.assertRaisesRegex(ValueError, "unaccepted link frame"):
            link_observations(refused)

    def test_decisions(self):
        event = dict(node=7, op="boot", peer=0, us=0)
        valid = dict(Ready=False, Probes=[13], Code="", Disposition="", Frames=[])
        self.assertEqual(port.validate(event, valid), [7, 0, "boot", 0, False, [13]])
        for bad in (dict(Ready=1), dict(Probes=[4, 4]), dict(Probes=[19]), dict(Probes=[4.0]),
                    dict(Disposition="hold"), dict(Code="AUTH_FAILED"), dict(Extra=1),
                    dict(Frames=[dict(Peer=4, Frame="AA"*14)]),
                    dict(Frames=[dict(Peer=19, Frame="00"*14)])):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                port.validate(event, valid | bad)
        with self.assertRaises(ValueError):
            port.document(b'{"7":[],"7":[]}')

    def test_data_only(self):
        result = port.review(self.mode, self.layout, self.data)
        self.assertEqual(result["restored"], [7, 13])
        self.assertEqual(result["samples"], len(self.data["controls"]))
        with self.assertRaisesRegex(ValueError, "wrong trial"):
            port.review("single", self.layout, self.data)
        with self.assertRaisesRegex(ValueError, "wrong trial"):
            port.review(self.mode, "node7", self.data)
        for key in ("frames", "events", "controls"):
            with self.subTest(key=key), self.assertRaises(ValueError):
                port.review(self.mode, self.layout, self.data | {key: self.data[key][:-1]})
        changed = copy.deepcopy(self.data)
        changed["controls"][0][4] = not changed["controls"][0][4]
        with self.assertRaisesRegex(ValueError, "different readiness"):
            port.review(self.mode, self.layout, changed)
        duplicated = list(self.data["frames"])
        duplicated[0] = duplicated[1]
        with self.assertRaisesRegex(ValueError, "repeated frame"):
            port.review(self.mode, self.layout, self.data | {"frames": duplicated})

    def test_freshness_and_coverage(self):
        seen = set()
        port.register_once(seen, self.data["roster"])
        self.assertEqual(len(seen), 84)
        fresh = queue.identities()[1]
        fresh[0][1] = self.data["roster"][-1][0]
        with self.assertRaisesRegex(ValueError, "repeated public key"):
            port.register_once(seen, fresh)
        self.assertEqual(len(seen), 84)
        with tempfile.TemporaryDirectory() as folder:
            with self.assertRaisesRegex(ValueError, "missing trial"):
                port.series(Path(folder))
            (Path(folder)/"extra.json").touch()
            with self.assertRaisesRegex(ValueError, "unexpected file"):
                port.series(Path(folder))

    def test_files(self):
        with tempfile.TemporaryDirectory() as folder:
            f = Path(folder) / "trial.json"
            f.write_bytes(b"{}\n")
            with self.assertRaisesRegex(ValueError, "new output required"):
                port.trial("run", self.mode, self.layout, f)
            self.assertEqual(f.read_bytes(), b"{}\n")
            for raw in (b"", b"{}{}\n", b'{"a":1,"a":2}\n', b" "*(port.LIMIT+1)):
                f.write_bytes(raw)
                with self.assertRaises(ValueError):
                    port.trial("review", self.mode, self.layout, f)

class PortPackages(unittest.TestCase):
    def test_implementation_notes_only(self):
        from author_trial import REVIEW, TASK
        from port_kit import build, shared
        task, review = build()
        self.assertEqual((sha256(task).hexdigest(), sha256(review).hexdigest()), (TASK, REVIEW))
        extended, same_review = build(clarified=True)
        self.assertEqual(same_review, review)
        with ZipFile(BytesIO(task)) as z:
            contents = {name: z.read(name) for name in z.namelist() if name != "SHA256SUMS.txt"}
        contents["NOTES.md"] = (Path(__file__).parent / "port-notes.md").read_bytes()
        self.assertEqual(extended, shared.archive(contents))

    def test_inventory_and_checkpoint(self):
        from port_kit import build, shared
        material = build()
        self.assertEqual(material, build())
        task, reviewer = (ZipFile(BytesIO(data)) for data in material)
        with task, reviewer:
            for z in (task, reviewer):
                contents = {p: z.read(p) for p in z.namelist()}
                self.assertEqual(len(contents), len(z.namelist()))
                self.assertEqual(contents.pop("SHA256SUMS.txt"), shared.manifest(contents))
            self.assertEqual(set(task.namelist()), {"START.md", "registry.json", "parameters.json",
                            "checkpoint-example.json", "wire-format.json", "SHA256SUMS.txt"})
            self.assertIn("experiments/route-009/router_port.py", reviewer.namelist())
            self.assertFalse(any(name.endswith(".go") for name in reviewer.namelist()))
            registry = json.loads(task.read("registry.json"))
            example = json.loads(task.read("checkpoint-example.json"))

        # Derive the sample entirely from the distributed inputs.
        columns = (
            ("nodes", "nft owner epoch signing_key encryption_key status roles"),
            ("edges", "rule source destination version source_epoch destination_epoch cost "
                      "max_ciphertext traffic_mask status"),
            ("connections", "rule source destination version source_epoch destination_epoch "
                            "traffic_mask max_hops max_ciphertext status allowed_edges"),
        )
        for node in registry["nodes"]:
            node["signing_key"], node["encryption_key"] = example["roster"][node["nft"]-1]
        for policy in registry["connections"]:
            policy["allowed_edges"].sort()
        tables = [sorted([[row[k] for k in order.split()] for row in registry[group]])
                  for group, order in columns]
        self.assertEqual(list(map(len, tables)), [42, 104, 2])
        root = sha256(json.dumps(tables, separators=(",", ":")).encode("ascii")).digest()
        self.assertEqual(root.hex(), example["root"])
        block = sha256(bytes.fromhex(registry["profile"])+root).digest()
        point = (1).to_bytes(8, "big")+block+root+registry["utc"].to_bytes(8, "big")
        self.assertEqual(point.hex(), example["checkpoint"])
