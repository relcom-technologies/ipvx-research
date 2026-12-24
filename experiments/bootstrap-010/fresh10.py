"""An experimental local release condition for an exact, synthetic clock."""
from pathlib import Path
import sqlite3
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent/"stack-001"))
from network import EPOCH

LIMIT_MS = 4500


class Guard:
    """One per relay loop. Tick zero is exactly EPOCH UTC in this lab.

    The guard has no refresh method. Only advancing the verified signed
    time changes the deadline. The caller serializes updates with use.
    """
    def __init__(self):
        self.last = 0

    def observe(self, port, now, ms, *, trusted, installed):
        if type(ms) is not int or ms < self.last:
            return dict(code="UNAVAILABLE"), None
        self.last = ms
        if trusted is not True or type(now) is not int or now != EPOCH + ms//1000:
            return dict(code="UNAVAILABLE"), None
        try:
            head = port.current(now=now, trusted=True)
        except (ValueError, sqlite3.Error):
            return dict(code="UNAVAILABLE"), None
        age = ms - (head.timestamp - EPOCH)*1000
        if type(installed) is not bytes or head.identity != installed or age < 0:
            return dict(code="UNAVAILABLE"), None
        if age >= LIMIT_MS:
            return dict(code="EXPIRED"), None
        return dict(code="ACTIVE", head=head.identity.hex()), head.identity
