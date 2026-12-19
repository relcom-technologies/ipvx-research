"""One integer model clock. Every entry is an observable worker command."""
PREFIX = ((4000, "notice3"), (4000, "clock3"), (4010, "reserve"))
BEFORE_SWITCH = ((4020, "restart"), (4030, "clock3"),
                 (5000, "notice4"), (5001, "retired"), (5010, "clock4"))
TRIALS = {
    "control": PREFIX + (
        (4010, "send"), (4011, "install3"), (4020, "data"),
        (4040, "restart"), (4041, "data"), (4060, "clock3"), (4070, "data")),
    "reserved": PREFIX + (
        (4020, "restart"), (4020, "send"), (4021, "reserve"), (4030, "clock2"),
        (4040, "clock3"), (4269, "reserve"), (4270, "reserve"), (4270, "send"),
        (4271, "restart"), (4280, "clock3"), (4290, "install3"), (4291, "data")),
    "spent": PREFIX + (
        (4010, "drop"), (4020, "restart"), (4100, "clock3"),
        (4270, "reserve"), (4270, "drop"), (4530, "reserve"), (4530, "drop"),
        (4540, "restart"), (4600, "clock3"), (4790, "reserve"), (4791, "data")),
    "late": PREFIX + ((4010, "send"),) + BEFORE_SWITCH + (
        (5030, "install3"), (5031, "data"), (5040, "reserve"), (5040, "send"),
        (5050, "restart"), (5060, "clock3"), (5110, "clock4"), (5120, "install4"),
        (5130, "data"), (5140, "restart"), (5150, "data"), (5180, "clock4"), (5190, "data")),
    "refetch": PREFIX + ((4010, "drop"),) + BEFORE_SWITCH + (
        (5020, "reserve"), (5020, "send"), (5030, "install3"), (5031, "data"),
        (5040, "reserve"), (5040, "send"), (5050, "install4"), (5060, "data")),
}
