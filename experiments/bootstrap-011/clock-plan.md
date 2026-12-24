# BOOTSTRAP-011 · Five-second route boundary

Outside the primary trial a short development check reported that a
route received at 4310 ms expired at 9310 ms with the Python adapter.
The 9309 ms check succeeded. Existing Python Core and Go actor comparisons
use a strict greater-than test for expiry. Treat equality as usable for
this specific comparison. Do not change the pinned Core, network encoding,
4500 ms permission deadline or the primary trial.

Freeze this check with the original eight-height results. Replay the first
signed route renewal sent toward endpoint 1 on relay 3 of the continuous
source 1 path. Vary only the simulated reception time. Rebuild the H1
endpoint context for each of the 1000 possible starting ticks from 4000
through 4999 ms. This separate endpoint experiment supplies no later
updates. It tests cached route choice before forwarding, with all other
conditions held usable. Verify the signed route remains within its 30 s
lifetime. Check availability at start plus 4999, 5000 and 5001 ms.

Compare the previous division by 1000 with a local adapter that encodes
milliseconds in binary seconds using 20 fractional bits rounded down.
Store the original integer milliseconds separately. Require all 3000
choices with the new adapter to match integer comparisons, no tolerance
after the boundary. Retain the old adapter's actual differences. Use
Go's existing route cache and selection methods as an additional local
unit check on the same offsets, with explicitly supplied test state.
No measurement of physical clocks, packet delay or a cross-network
exchange is implied. Preserve any initial failure before changes.
