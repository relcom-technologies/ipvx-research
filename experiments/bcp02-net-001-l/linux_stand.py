"""Give case_processes.py real namespaces, veth links and dedicated users. Linux and root only.

The objects are those of NET-001-F: its Stand creates, audits and removes them, and
its audit_process checks every child from outside. Importing this file does nothing.
"""
import os
from pathlib import Path
import sys

from case_processes import LINKS, CaseProcesses, popen
from review import need
from runners.bcp02.stand import NS, Stand, audit_process, execute, inode, reachable

# F ran a capture under the user of its node. Here captures have their own.
UIDS = dict(A=60001, R=60002, B=60003, L1=60004, L2=60004)
PROGRAM = (sys.executable, "-I", "-B", str(Path(__file__).with_name("stand_node.py")))


class LinuxCases(CaseProcesses):
    """directory must be new, owned by root and searchable by the child users."""

    def __init__(self, directory, *, program=PROGRAM, execute=execute, **options):
        reachable(directory)
        self.program, self.stand = program, Stand(execute, inode)
        self.policies, self.inventory = [], None
        super().__init__(directory, launch=self._launch, audit=self._audit, **options)

    def open(self):
        """Links go up only after both captures listen."""
        self.stand.create()
        self.open_captures()
        self.inventory = self.stand.up(set(LINKS))

    def _node(self, name):
        return LINKS[name][0] if name in LINKS else name

    def _launch(self, name, path, config, folder, fds, stderr):
        namespace = NS[self._node(name)]
        os.chown(folder, UIDS[name], UIDS[name])
        config.update(uid=UIDS[name], namespace_inode=self.stand.created[namespace])
        return popen(["ip", "netns", "exec", namespace, *self.program], path, config, folder, fds, stderr)

    def _audit(self, child):
        """Before the first command reaches the child: no capabilities, seccomp, only its packet sockets."""
        name = child["name"]
        self.policies.append(audit_process(self.stand, dict(
            process=child["process"], node=self._node(name), key=name, uid=UIDS[name],
            role="capture" if name in LINKS else "node")))

    def close(self):
        """Remove only the namespaces created here, and only when no process is left in them."""
        super().close()
        need(not self.children, "children left")
        self.stand.cleanup(archived=True)
