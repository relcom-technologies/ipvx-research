package main

// All three times are microseconds from the start of this lab session.
// Zero marks a lane with no previous grant. An expired context cannot
// be revived by a control message delayed in a worker's input queue.
func grantAllowed(previous, now, next uint64) bool {
	return (previous == 0 || now < previous) && next > previous &&
		next > now && next <= 190000000 && next-now <= 4500000
}

// Both ACK deadlines run from the first attempt, even if the worker wakes
// late or a grant is renewed while it waits.
func ackDeadlines(start uint64, final bool) (initial, recovery uint64) {
	if final {
		return start + 5_000_000, start + 7_000_000
	}
	return start + 1_000_000, start + 2_000_000
}

func senderAllowed(now, due, until uint64) bool {
	return now < due && now < until
}
