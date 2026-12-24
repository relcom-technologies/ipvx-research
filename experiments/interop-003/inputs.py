"""Derive the public INTEROP-003 cases from signed COMPACT-002 link samples."""
from hashlib import sha256
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent/x) for x in ("interop-001","compact-002")]
from kit import encode, load
from verify_link import verify
from verify_duplex import records, PROFILE
from bcp.wire import decode_ethernet


def materials():
    cases = []
    for src in (1,2):
        for go,fault in (("r","carrier"),("s","silent")):
            directory = HERE.parent/"compact-002"/"evidence"/f"{'ab'[src-1]}-{go}-{fault}-compact-8193"
            result = verify(directory)
            report = load(directory/"report.json")
            keys = report["test_trust"]["initial"]["registry"]["registrations"]
            frames,_ = records((directory/"transfer.pcap").read_bytes(), result["verified_data_frames"])
            via = 3 if go=="r" else 4
            phase = frames[:196] if via==3 else frames[196:]
            dst = 3-src
            for source,a,b in ((src,src,via),(src,via,dst),(dst,dst,via),(dst,via,src)):
                packets = [f for f in phase if (f[11],f[5]) == (a,b) and
                           (f[14:18]==b"IXC1" or f[20] in (5,6))]
                seed, wire = packets[:2]
                f = decode_ethernet(seed,PROFILE)[2]
                assert wire[14:18]==b"IXC1" and f.fields["source"]==source
                row = dict(seed=seed.hex(), wire=wire.hex(), source_key=keys[source-1][0],
                           hop_key=keys[a-1][0], age_ms=1000, cached=True, floor=f.fields["sequence"])
                # Different corruptions rotate across lanes without changing
                # the signing inputs of any original public frame.
                i = len(cases)//6
                def flipped(blob, index):
                    buf = bytearray(blob)
                    buf[index] ^= 1
                    return buf.hex()
                variants = [row,dict(row,cached=False),dict(row,age_ms=300000),
                            dict(row,floor=int.from_bytes(wire[50:58],"big")),
                            dict(row,wire=flipped(wire,(11,18,5,49)[i%4])),
                            dict(row,wire=flipped(wire,(58,170,202,-65,-1)[i%5]))]
                for sample in variants:
                    cases.append(dict(sample,id=len(cases)+1))
    return dict(profile=PROFILE.hex(),cases=cases)


if __name__ == "__main__":
    data = encode(materials())
    with Path(sys.argv[1]).open("xb") as f:
        f.write(data)
    print(sha256(data).hexdigest())
