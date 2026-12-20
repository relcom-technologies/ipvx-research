"""Account for one cold frame per link, followed by warm records."""
import json


def sizes(nodes, payload, count):
    if (type(nodes) is not int or not 2 <= nodes <= 8 or type(count) is not int or count < 1
            or type(payload) is not int or not 0 <= payload <= 1500-716-72*nodes):
        raise ValueError("outside BCP 0.2 limits")
    full, warm = 716+72*nodes+payload, 332+payload
    return dict(hops=nodes-1, full=full, warm=warm, max_plaintext=1500-716-72*nodes,
                full_path_bytes=(nodes-1)*count*full,
                compact_path_bytes=(nodes-1)*(full+(count-1)*warm))


if __name__ == "__main__":
    print(json.dumps([sizes(n, 128, 256) for n in range(2, 9)], indent=2))
