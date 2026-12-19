"""NAME-001 state transitions for tests. No signing, wallet or network layer."""
from names import RECORD, canonical


class Zone:
    """Consents represent approvals already authenticated for the exact operation."""

    def __init__(self):
        self.leaves = {}
        self.serials = {}
        self.time = 0

    def change(self, name, *, expected, now, approved, target=None, expires=None, nodes=None):
        if not canonical(name) or type(now) is not int or not 0 < now < 2**64 or now < self.time:
            raise ValueError("name or time")
        if type(expected) is not int or expected != self.serials.get(name, 0) or expected >= 2**64-1:
            raise ValueError("serial conflict")
        previous = self.leaves.get(name)
        if previous is not None:
            _, _, until, _, owner, _ = RECORD.unpack(previous)
            if (target is None or now < until) and owner not in approved:
                raise ValueError("current owner required")
        if target is None:
            if previous is None:
                raise ValueError("missing record")
            del self.leaves[name]
        else:
            if (type(target) is not bytes or len(target) != 32 or not any(target)
                    or type(expires) is not int or not now < expires < 2**64 or not nodes or target not in nodes):
                raise ValueError("invalid binding")
            owner, epoch, active = nodes[target]
            if (active is not True or type(owner) is not bytes or len(owner) != 20 or not any(owner)
                    or type(epoch) is not int or not 0 < epoch < 2**64 or owner not in approved):
                raise ValueError("active target owner required")
            self.leaves[name] = RECORD.pack(expected+1, now, expires, target, owner, epoch)
        self.serials[name] = expected+1
        self.time = now


class Heads:
    """Model the local finality boundary. Never update this object from a proof."""

    def __init__(self, profile, registry):
        self.scope = (profile, registry)
        self.last = None
        self.conflict = False

    def accept(self, height, block, anchor, *, extends_previous):
        if self.conflict:
            raise ValueError("conflict latched")
        if ((anchor.profile, anchor.registry) != self.scope or type(height) is not int or height <= 0
                or type(block) is not bytes or len(block) != 32 or not any(block)):
            raise ValueError("invalid checkpoint")
        if self.last is not None:
            previous, old_block, old_anchor = self.last
            if height < previous:
                raise ValueError("rollback")
            if height == previous and (block, anchor) == (old_block, old_anchor):
                return
            if height > previous and extends_previous is None:
                raise ValueError("missing ancestry")
            if (height == previous or old_block == block or extends_previous is not True
                    or anchor.header_time < old_anchor.header_time):
                self.conflict = True
                raise ValueError("conflict latched")
        self.last = (height, block, anchor)
