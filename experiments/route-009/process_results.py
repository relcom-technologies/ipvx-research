"""Check a complete, sequential -v run and export public process counts only."""
import json
from pathlib import Path
import re
import sys


def summarize(lines):
    placements = {"go7": [3, 7, 8, 19], "go13": [3, 4, 8, 13], "pair": [3, 7, 8, 13]}
    stops = {"single": [7], "passive": [13], "cross": [7, 13], "answer": [13], "both": [7]}
    expected = {f"{layout}/{mode}" for layout in placements for mode in stops}
    observed, passed = {}, []
    current = None
    for line in lines:
        test = re.search(r"(=== RUN|--- PASS:)\s+TestRouteNineProcesses/(\w+/\w+)(?:\s|$)", line)
        if test:
            action, name = test.groups()
            if action == "--- PASS:":
                passed.append(name)
            else:
                if name in observed or name not in expected:
                    raise ValueError("unexpected or repeated trial")
                current = observed[name] = {"clean": [], "restored": []}
        exit_event = re.search(r"router (\d+) (clean exit|confirmed SIGKILL, fresh boot, DATA=2 RECEIPT=2)$", line)
        if exit_event:
            if current is None:
                raise ValueError("exit outside trial")
            node, description = exit_event.groups()
            current["clean" if description == "clean exit" else "restored"].append(int(node))
    if sorted(passed) != sorted(expected) or set(observed) != expected:
        raise ValueError("incomplete trial set")
    for name, row in observed.items():
        layout, mode = name.split("/")
        row["clean"].sort()
        row["restored"].sort()
        if (row["clean"] != placements[layout] or
                row["restored"] != sorted(set(stops[mode]).intersection(placements[layout]))):
            raise ValueError(f"wrong child exits or recoveries in {name}")
    return observed


if __name__ == "__main__":
    rows = summarize(Path(sys.argv[1]).read_text().splitlines())
    print("{")
    for i, name in enumerate(sorted(rows)):
        comma = "," if i + 1 < len(rows) else ""
        print(f'  "{name}": {json.dumps(rows[name])}{comma}')
    print("}")
