package main

// All three times are microseconds from the start of this lab session.
// Zero marks a lane with no previous grant. An expired context cannot
// be revived by a control message delayed in a worker's input queue.
func grantAllowed(previous, now, next uint64) bool {
	return (previous == 0 || now < previous) && next > previous &&
		next > now && next <= 190000000 && next-now <= 4500000
}
