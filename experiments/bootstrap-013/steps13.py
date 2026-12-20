"""Fixed model ms. Each row orders restart, arrival, time, refresh and DATA."""
ISSUES = (0, 3000, 5000, 6000, 9000, 13000, 18000, 20000)
REFRESH = (3000, 8100, 13007, 18000, 22000)
# ms, clock action, reported height, local round trip
STEPS = (
    (0,     "exact",    1, 0),
    (3000,  "exact",    2, 0),
    (3500,  "restart",  0, 0),
    (3501,  "old",      2, 0),
    (3502,  "short",    2, 0),
    (3503,  "apart",    2, 0),
    (3504,  "behind",   2, 0),
    (3505,  "outlier",  2, 0),
    (3600,  "elapsed",  0, 0),
    (5000,  "exact",    3, 0),
    (6000,  "exact",    4, 0),
    (6400,  "slow",     4, 301),
    (6500,  "mixed",    4, 0),
    (6600,  "three",    4, 0),
    (8100,  "elapsed",  0, 0),
    (9000,  "exact",    5, 0),
    (9001,  "restart",  0, 0),
    (9002,  "earlier",  4, 0),
    (9003,  "exact",    5, 0),
    (10500, "elapsed",  0, 0),
    (13000, "exact",    6, 0),
    (13001, "restart",  0, 0),
    (13002, "three",    6, 0),
    (13003, "elapsed",  0, 0),
    (13004, "elapsed",  0, 0),
    (13007, "elapsed",  0, 0),
    (17489, "bound",    6, 10),
    (17490, "elapsed",  0, 0),
    (17500, "elapsed",  0, 0),
    (18000, "exact",    7, 0),
    (20000, "exact",    8, 0),
    (22000, "elapsed",  0, 0),
    (24499, "elapsed",  0, 0),
    (24500, "elapsed",  0, 0),
)


def observations(step, heads):
    """What the driver asks the signers to report. 'old' reuses earlier bytes."""
    ms, action, h, _ = step
    reports = []
    count = {"short": 2, "three": 3, "apart": 3}.get(action, 4)
    for slot in range(1, count+1):
        height = h-1 if action == "mixed" and slot == 4 else h
        low = high = ms
        if action == "apart":
            low = high = ms+slot-2
        if action == "behind":
            low = high = 2999
        if action == "outlier":
            low, high = (ms-2, ms+2) if slot < 4 else (ms+800, ms+800)
        reports.append((slot, height, heads[height].checkpoint.block_hash, low, high))
    return reports
