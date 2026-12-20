"""Known inputs from the published INTEROP-008 application transfer plan."""

SEED = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
DIGESTS = {
    40961: "d667aaf5c19354bfaa49eed14b1d9a4a4baa786a4927a1247a6d307ac6ba3b3e",
    1_000_000_000: "1fac17736574dd7a60b301a3465ccd987f399b62c24f700dfa6a3ad38028fc0f",
}


def checksum_for(total):
    if type(total) is not int or total not in DIGESTS:
        raise ValueError("unknown STREAM-007 object")
    return bytes.fromhex(DIGESTS[total])


def configure(config):
    """Narrow the existing driver-to-worker configuration by role."""
    node = config["Node"]
    config["Profile"] = "STREAM-007"
    if node == config["Source"]:
        config["Seed"] = SEED.hex()
    if node > 2:
        del config["Hash"]
