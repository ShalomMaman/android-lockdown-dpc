"""dg.py enrol-remote / remote-status: the ticket stays off every command line and out of output."""
from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path

import dg
from test_dg import bundle, capture, device, namespace

TICKET = "t" * 43
EXTRAS = {"dg.remote.v": "1", "dg.remote.server": "https://dg.example.test",
          "dg.remote.root": "r" * 43, "dg.remote.ticket": TICKET}


class RemoteAdb:
    def __init__(self, answer: str):
        self.calls: list[tuple[list[str], str | None]] = []
        self.answer = answer

    def __call__(self, args, input=None, **kwargs):
        self.calls.append((list(args), input))
        command = input if input is not None else args[-1]
        if command.startswith("pm list packages"):
            out = "package:il.co.shalommaman.deviceguard.remotetest\n" if "remotetest" in command else ""
        elif command.startswith("getprop"):
            out = "Tab 7 WiFi\n"
        else:
            out = self.answer
        return subprocess.CompletedProcess(args, 0, out, "")


class EnrolRemoteTest(unittest.TestCase):
    def extras_file(self, data) -> str:
        folder = tempfile.mkdtemp()
        path = Path(folder) / "extras.json"
        path.write_text(json.dumps(data), encoding="utf-8")
        return str(path)

    def test_the_ticket_travels_on_stdin_only_and_is_never_printed(self):
        fake = RemoteAdb(bundle(status="ok", code="enrolment-started"))
        out = capture(lambda: self.assertEqual(0, dg.cmd_enrol_remote(
            device(fake), namespace(extras=self.extras_file(EXTRAS)))))
        self.assertNotIn(TICKET, out)
        self.assertIn("enrolment-started", out)
        enrol = [(args, stdin) for args, stdin in fake.calls if stdin and "enrol-remote" in stdin]
        self.assertEqual(1, len(enrol))
        self.assertIn("content://il.co.shalommaman.deviceguard.remotetest.shellremote", enrol[0][1])
        self.assertIn(f"dg.remote.ticket:s:{TICKET}", enrol[0][1])
        self.assertTrue(all(TICKET not in " ".join(args) for args, _ in fake.calls))

    def test_a_refusal_is_reported_and_fails(self):
        fake = RemoteAdb(bundle(status="error", code="local-mode"))
        out = capture(lambda: self.assertEqual(1, dg.cmd_enrol_remote(
            device(fake), namespace(extras=self.extras_file(EXTRAS)))))
        self.assertIn("local-mode", out)

    def test_only_dg_remote_strings_without_whitespace_are_sent(self):
        for bad in ({}, [], {"other": "x"}, {"dg.remote.v": 1}, {"dg.remote.ticket": "a b"},
                    {"dg.remote.ticket": "a\nexit"}):
            fake = RemoteAdb(bundle(status="ok", code="enrolment-started"))
            with self.assertRaises(dg.DgError):
                dg.cmd_enrol_remote(device(fake), namespace(extras=self.extras_file(bad)))
            self.assertFalse(any(stdin for _, stdin in fake.calls))

    def test_remote_status_shows_mode_and_last_sync(self):
        fake = RemoteAdb(bundle(status="ok", code="remote-status", mode="remote", **{
            "last-success": "0", "last-attempt": "1765700000000", "last-code": "policy-thread-timeout"}))
        out = capture(lambda: dg.cmd_remote_status(device(fake), namespace()))
        self.assertIn("mode: remote", out)
        self.assertIn("last-success: never", out)
        self.assertIn("last-code: policy-thread-timeout", out)


if __name__ == "__main__":
    unittest.main()
