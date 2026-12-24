"""Local-only launch rehearsal. The real Helios binary is never used."""
from contextlib import redirect_stdout
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from preflight import launch


class Launch(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(TemporaryDirectory()))
        self.file = self.home / "stand-in"
        self.file.write_bytes(b'#!/bin/sh\n[ "$#" = 1 ] && [ "$1" = --version ] || exit 9\n'
                              b'printf "helios 0.12.0\\n"\n')
        self.file.chmod(0o500)
        self.digest = sha256(self.file.read_bytes()).hexdigest()
        self.enterContext(patch.object(launch.os, "getuid", return_value=12345))
        self.enterContext(patch.object(launch.os, "geteuid", return_value=12345))
        self.enterContext(patch.object(launch.os, "ST_NOEXEC", 8, create=True))
        self.mount = self.enterContext(patch.object(launch.os, "fstatvfs",
                                                   return_value=SimpleNamespace(f_flag=0)))

    def invoke(self, path=None):
        output = StringIO()
        with redirect_stdout(output):
            status = launch.main(["launch.py", str(path or self.file)])
        return status, json.loads(output.getvalue())

    def denied(self, reason, path=None):
        self.assertEqual(self.invoke(path),
                         (2, dict(stage="executable_check_failed", reason=reason)))

    def test_pinned_release_refuses_standin_before_execution(self):
        record = launch.REG.parent / "bcp02-net-001-l/preflight/diagnostic-start-20261219.json"
        self.assertEqual(launch.binary_pin(), json.loads(record.read_bytes())["helios_binary_sha256"])
        with patch.object(launch.subprocess, "run") as run:
            self.denied("binary_changed")
            run.assert_not_called()

    def test_either_modified_reference_stops_before_execution(self):
        plan = (launch.REG / "protocol.json").read_bytes()
        with patch.object(launch, "REG", self.home):
            (self.home / "protocol.json").write_bytes(b"changed")
            self.denied("protocol_changed")
            (self.home / "protocol.json").write_bytes(plan)
            (self.home / "result.json").write_bytes(b"changed")
            self.denied("result_changed")

    def test_missing_mount_flag_stops_before_execution(self):
        with patch.object(launch.os, "ST_NOEXEC", 0), patch.object(launch.subprocess, "run") as run:
            self.denied("mount_unknown")
            run.assert_not_called()

    def test_noexec_or_missing_permissions_prevent_probe(self):
        with patch.object(launch.subprocess, "run") as run:
            self.mount.return_value.f_flag = 8
            self.denied("mount_noexec")
            self.mount.return_value.f_flag = 0
            self.file.chmod(0o400)
            self.denied("not_executable")
            self.file.chmod(0o777)
            self.denied("unsafe_mode")
            run.assert_not_called()

    def test_identity_paths_and_file_errors(self):
        alias = self.home / "alias"
        alias.symlink_to(self.file)
        with patch.object(launch.subprocess, "run") as run:
            with patch.object(launch.os, "geteuid", return_value=0):
                self.denied("service_identity")
            for path in (alias, self.home, Path("relative")):
                self.denied("invalid_path", path)
            self.denied("file_error", self.home / "missing")
            run.assert_not_called()

    def test_version_argument_and_real_execution_of_test_file(self):
        with patch.object(launch, "binary_pin", return_value=self.digest):
            self.assertEqual(self.invoke(), (0, dict(stage="executable_checked",
                                                    version="helios 0.12.0", binary_sha256=self.digest)))

    def test_errors_and_timeout_have_no_retry_or_diagnostic_leak(self):
        with patch.object(launch, "binary_pin", return_value=self.digest):
            for error, reason in [(PermissionError("private path"), "exec_failed"),
                                  (subprocess.TimeoutExpired("private path", 5), "version_timeout")]:
                with patch.object(launch.subprocess, "run", side_effect=error) as run:
                    self.denied(reason)
                    run.assert_called_once_with([str(self.file), "--version"], stdin=subprocess.DEVNULL,
                                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=5)

    def test_cli_version_is_exact_and_exit_must_succeed(self):
        with patch.object(launch, "binary_pin", return_value=self.digest), \
                patch.object(launch.subprocess, "run") as run:
            run.return_value.returncode = 0
            run.return_value.stdout = b"helios-cli 0.12.0"
            self.assertEqual(self.invoke()[0], 0)
            for raw in (b"", b"helios 0.12.1", b"helios 0.12.00", b"helios-0.12.0",
                        b"helios 0.12.0\n\n", b"helios 0.12.0-rc1", b"\xff", b"unrelated 0.12.0"):
                run.return_value.stdout = raw
                self.denied("unexpected_version")
            run.return_value.stdout = b"helios 0.12.0\n"
            run.return_value.returncode = 1
            self.denied("version_failed")

    def test_replacement_during_version_probe(self):
        def replace(*args, **kwargs):
            self.file.unlink()
            self.file.write_bytes(b"replacement")
            return SimpleNamespace(returncode=0, stdout=b"helios 0.12.0\n")

        with patch.object(launch, "binary_pin", return_value=self.digest), \
                patch.object(launch.subprocess, "run", side_effect=replace):
            self.denied("file_replaced")
