#!/usr/bin/env python3
"""tools/dg.py against a fake adb: commands, PIN handling and document edits."""

import argparse
import base64
import contextlib
import io
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import dg

PIN = "246810"
POLICY = {
    "schemaVersion": 1,
    "kiosk": {"mode": "MULTI_SITE", "locked": True, "sites": [
        {"label": "מעקב למידה", "url": "https://maakav-lemida.com/"},
        {"label": {"he": "קידום קריאה", "en": "Reading"}, "url": "https://kidumlemida.com/", "color": "#0B6E4F"},
    ]},
    "apps": {"mode": "BLOCK_SELECTED", "allowed": []},
    "systemUpdateWindow": "02:00-04:00",
}


def bundle(**values: str) -> str:
    return "Result: Bundle[{" + ", ".join(f"{key}={value}" for key, value in values.items()) + "}]\n"


def b64(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


class FakeAdb:
    """Records every adb invocation and answers like the shell bridge."""

    def __init__(self, policy: dict | None = None, *, serials: dict[str, str] | None = None):
        self.calls: list[tuple[list[str], str | None]] = []
        self.policy = policy or POLICY
        self.applied: list[dict] = []
        self.serials = serials or {}

    def __call__(self, args, input=None, **kwargs):
        self.calls.append((list(args), input))
        command = input if input is not None else args[-1]
        if command == "get-serialno":
            out = self.serials[args[2]] + "\n"
        elif command.startswith("pm list packages"):
            out = "package:il.co.shalommaman.deviceguard\n"
        elif command.startswith("getprop"):
            out = "SM-X230\n"
        elif "get-policy" in command:
            raw = json.dumps(self.policy, ensure_ascii=False, separators=(",", ":"))
            out = bundle(status="ok", code="policy", policy=raw, **{"policy-b64": b64(raw)})
        elif "validate-policy" in command:
            out = bundle(status="ok", code="valid")
        elif "apply-policy" in command:
            encoded = command.split("policy-b64:s:")[1].split()[0]
            self.applied.append(json.loads(base64.b64decode(encoded)))
            out = bundle(status="ok", code="applied", steps="kiosk:reconfigured", verified="true")
        elif "--method status" in command:
            out = bundle(status="ok", code="status", mode="MULTI_SITE", state="ACTIVE", locked="true",
                         navigation="open", protection="enabled", readback="ok", **{
                             "site1-label": "x", "site1-label-b64": b64("מעקב"),
                             "site1-url": "https://maakav-lemida.com/", "extra-origins": "a,b"})
        elif "frp-status" in command:
            out = bundle(status="ok", code="frp-status", **{"frp-outcome": "APPLIED", "frp-confirmed": "true"})
        elif "--method lock" in command:
            out = bundle(status="ok", code="locked", mode="MULTI_SITE", state="ACTIVE", locked="true")
        elif "set-initial" in command:
            out = bundle(status="ok", **({"recovery": "ABCD-EFGH"} if "reveal-recovery:b:true" in command else {}))
        else:
            out = bundle(status="error", code="unknown-method")
        return subprocess.CompletedProcess(args, 0, out, "")


def pin_reader(name: str) -> str:
    if name != "DeviceGuard/SM-X230/admin-pin":
        raise dg.DgError("missing")
    return PIN


def device(fake: FakeAdb) -> dg.Device:
    return dg.Device(dg.Adb("serial1", "adb", run=fake), pin_reader=pin_reader)


def capture(call) -> str:
    buffer = io.StringIO()
    with contextlib.redirect_stdout(buffer):
        call()
    return buffer.getvalue()


def namespace(**values) -> argparse.Namespace:
    return argparse.Namespace(**values)


class CommandLineTest(unittest.TestCase):
    def run_cli(self, fake, *argv):
        adb_type = dg.Adb
        device_type = dg.Device
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(dg, "Adb", side_effect=lambda *args, **kwargs: adb_type(*args, run=fake, **kwargs)), \
                mock.patch.object(dg, "Device", side_effect=lambda *args: device_type(*args, pin_reader=pin_reader)), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = dg.main(["--adb", "mock-adb", *argv])
        return code, out.getvalue(), err.getvalue()

    def test_add_site_creates_an_unlocked_kiosk_with_the_flag(self):
        fake = FakeAdb({"kiosk": {"mode": "OFF"}})
        code, _, _ = self.run_cli(fake, "add-site", "Library", "https://x.org", "--unlocked")
        self.assertEqual(0, code)
        self.assertEqual([{
            "schemaVersion": 1,
            "kiosk": {"mode": "MULTI_SITE", "locked": False, "sites": [{"label": "Library", "url": "https://x.org"}]},
        }], fake.applied)

    def test_add_site_preserves_an_existing_kiosks_lock_with_the_flag(self):
        fake = FakeAdb()
        code, _, _ = self.run_cli(fake, "add-site", "Library", "https://x.org", "--unlocked")
        self.assertEqual(0, code)
        self.assertIs(True, fake.applied[0]["kiosk"]["locked"])

    def list_devices(self, args, *rows):
        return subprocess.CompletedProcess(args, 0, "List of devices attached\n" + "\n".join(rows), "")

    def assert_hidden(self, value, out, err):
        self.assertFalse(value in out or value in err, "untrusted text reached the terminal")

    def checked_shell_calls(self, transport, count):
        return [["mock-adb", "-t", transport, "get-serialno"],
                ["mock-adb", "-t", transport, "shell"]] * count

    def test_all_runs_sequentially_on_authorized_online_devices_only(self):
        fake = FakeAdb(serials={"8": "tablet-b", "2": "tablet-a"})
        calls = []

        def run(args, input=None, **kwargs):
            calls.append(args[:4])
            if args == ["mock-adb", "devices", "-l"]:
                return self.list_devices(args, "tablet-b\tdevice product:tab transport_id:8\r",
                                         "offline\toffline transport_id:4",
                                         "unapproved\tunauthorized transport_id:5",
                                         "connecting\tconnecting transport_id:6",
                                         "tablet-a device transport_id:2", "")
            return fake(args, input, **kwargs)

        code, _, err = self.run_cli(run, "--all", "lock")
        self.assertEqual(0, code)
        self.assertEqual([["mock-adb", "devices", "-l"],
                          *self.checked_shell_calls("8", 3), *self.checked_shell_calls("2", 3)], calls)
        self.assertEqual(["dg: device #1: ok", "dg: device #2: ok"], err.splitlines())

    def test_all_continues_after_command_and_adb_failures_without_exposing_the_pin(self):
        fake = FakeAdb(serials={"3": "refused", "4": "disconnected", "5": "unreadable", "6": "working"})
        other_pin_like = PIN[::-1] + "0"

        def run(args, input=None, **kwargs):
            if args == ["mock-adb", "devices", "-l"]:
                return self.list_devices(args, "refused\tdevice transport_id:3",
                                         "disconnected\tdevice transport_id:4",
                                         "unreadable\tdevice transport_id:5",
                                         "working\tdevice transport_id:6")
            if input is not None and args[2] == "3":
                return subprocess.CompletedProcess(args, 0, bundle(status="error", code=other_pin_like,
                                                                   errors="raw refusal " + PIN), "")
            if input is not None and args[2] == "4":
                return subprocess.CompletedProcess(args, 1, "", f"device disconnected: {PIN} {other_pin_like}")
            if input is not None and args[2] == "5":
                raise ValueError(f"could not decode response containing {PIN}")
            return fake(args, input, **kwargs)

        code, out, err = self.run_cli(run, "--all", "lock")
        self.assertNotEqual(0, code)
        for value in (PIN, other_pin_like, "raw refusal", "device disconnected", "could not decode response"):
            self.assert_hidden(value, out, err)
        self.assertEqual([
            "dg: device #1: command-failed",
            "dg: device #2: adb-command-failed",
            "dg: device #3: command-failed",
            "dg: device #4: ok",
        ], err.splitlines())
        self.assertEqual(1, out.count("code: locked"))

    def test_vanished_transport_fails_one_device_without_retargeting_its_serial(self):
        fake = FakeAdb(serials={"7": "same-serial", "9": "other-tablet"})
        calls = []

        def run(args, input=None, **kwargs):
            calls.append(args[:4])
            if args == ["mock-adb", "devices", "-l"]:
                return self.list_devices(args, "same-serial device transport_id:7",
                                         "other-tablet device transport_id:9")
            if args[1:3] == ["-t", "7"] and input is not None:
                # The original transport disappeared. A replacement now answers to the same serial.
                return subprocess.CompletedProcess(args, 1, "", "adb: transport id not found")
            return fake(args, input, **kwargs)

        code, out, err = self.run_cli(run, "--all", "lock")
        self.assertEqual(1, code)
        self.assertEqual([
            ["mock-adb", "devices", "-l"],
            *self.checked_shell_calls("7", 3),
            *self.checked_shell_calls("9", 3),
        ], calls)
        self.assertEqual(["dg: device #1: adb-command-failed", "dg: device #2: ok"], err.splitlines())
        self.assertEqual(1, out.count("code: locked"))

    def test_transport_mismatch_before_pin_call_sends_no_pin(self):
        fake = FakeAdb(serials={"7": "original-tablet"})

        def run(args, input=None, **kwargs):
            if args == ["mock-adb", "devices", "-l"]:
                return self.list_devices(args, "original-tablet device transport_id:7")
            if args[-1] == "get-serialno" and len(fake.calls) == 4:
                fake.serials["7"] = "replacement-tablet"
            return fake(args, input, **kwargs)

        code, out, err = self.run_cli(run, "--all", "lock")
        self.assertEqual(1, code)
        self.assertEqual([*self.checked_shell_calls("7", 2), ["mock-adb", "-t", "7", "get-serialno"]],
                         [args[:4] for args, _ in fake.calls])
        self.assertTrue(all(stdin is None for _, stdin in fake.calls), "unexpected ADB stdin")
        self.assertEqual("", out)
        self.assertEqual("dg: device #1: transport-changed\n", err)

    def test_transport_mismatch_fails_only_the_affected_device(self):
        fake = FakeAdb(serials={"7": "other-tablet", "9": "other-tablet"})

        def run(args, input=None, **kwargs):
            if args == ["mock-adb", "devices", "-l"]:
                return self.list_devices(args, "original-tablet device transport_id:7",
                                         "other-tablet device transport_id:9")
            return fake(args, input, **kwargs)

        code, out, err = self.run_cli(run, "--all", "lock")
        self.assertEqual(1, code)
        self.assertEqual([["mock-adb", "-t", "7", "get-serialno"], *self.checked_shell_calls("9", 3)],
                         [args[:4] for args, _ in fake.calls])
        self.assertEqual(["9"], [args[2] for args, stdin in fake.calls if stdin is not None])
        self.assertEqual(["dg: device #1: transport-changed", "dg: device #2: ok"], err.splitlines())
        self.assertEqual(1, out.count("code: locked"))

    def test_serial_check_failure_sends_no_shell_command(self):
        discovery = ["mock-adb", "devices", "-l"]
        probe = ["mock-adb", "-t", "7", "get-serialno"]
        for failure in (subprocess.CompletedProcess(probe, 1, "original-tablet\n", "raw adb error"),
                        subprocess.TimeoutExpired(probe, 120)):
            with self.subTest(failure=type(failure).__name__):
                run = mock.Mock(side_effect=[self.list_devices(discovery, "original-tablet device transport_id:7"),
                                             failure])
                code, out, err = self.run_cli(run, "--all", "lock")
                self.assertEqual(1, code)
                self.assertEqual("", out)
                self.assertEqual("dg: device #1: transport-changed\n", err)
                self.assertEqual([discovery, probe], [call.args[0] for call in run.call_args_list])
                self.assertTrue(all(call.kwargs["input"] is None for call in run.call_args_list),
                                "unexpected ADB stdin")

    def test_missing_invalid_and_duplicate_transports_are_never_targeted(self):
        fake = FakeAdb(serials={"9": "good"})

        def run(args, input=None, **kwargs):
            if args == ["mock-adb", "devices", "-l"]:
                return self.list_devices(args, f"{PIN} device", "bad device transport_id:bogus",
                                         "first device transport_id:7", "duplicate device transport_id:7",
                                         f"overflow device transport_id:{2**64 + 9}",
                                         "good device transport_id:9")
            return fake(args, input, **kwargs)

        code, out, err = self.run_cli(run, "--all", "lock")
        self.assertEqual(1, code)
        self.assert_hidden(PIN, out, err)
        self.assertEqual(self.checked_shell_calls("9", 3), [args[:4] for args, _ in fake.calls])
        self.assertEqual([f"dg: device #{i}: transport-id-unavailable" for i in range(1, 6)] +
                         ["dg: device #6: ok"], err.splitlines())

    def test_all_discovery_failure_hides_adb_diagnostics(self):
        for stderr in ("", f"raw adb stderr: {PIN}"):
            with self.subTest(has_stderr=bool(stderr)):
                fake = mock.Mock(return_value=subprocess.CompletedProcess(
                    ["mock-adb", "devices", "-l"], 1, f"raw adb stdout: {PIN}", stderr
                ))
                code, out, err = self.run_cli(fake, "--all", "status")
                self.assertEqual(2, code)
                self.assertEqual("dg: discovery-failed: could not list online adb transports\n", err)
                self.assert_hidden(PIN, out, err)
                self.assertEqual(1, fake.call_count)

    def test_all_preflight_and_bad_device_responses_hide_untrusted_text(self):
        fake = FakeAdb(serials={"1": PIN, "2": "malformed", "3": "partial", "4": "working"})

        def run(args, input=None, **kwargs):
            if args == ["mock-adb", "devices", "-l"]:
                return self.list_devices(args, f"{PIN} device transport_id:1",
                                         "malformed device transport_id:2",
                                         "partial device transport_id:3",
                                         "working device transport_id:4")
            if args[2:4] == ["1", "shell"]:
                return subprocess.CompletedProcess(args, 1, "", "raw preflight error " + PIN)
            if args[2] == "2" and "--method status" in args[-1]:
                return subprocess.CompletedProcess(args, 0, "unexpected device output " + PIN, "")
            if args[2] == "3" and args[-1].startswith("getprop"):
                return subprocess.CompletedProcess(args, 0, "partial model " + PIN, "")
            if args[2] == "3" and "--method frp-status" in args[-1]:
                return subprocess.CompletedProcess(args, 1, "", "raw late adb error " + PIN)
            if args[2] == "4" and "--method status" in args[-1]:
                diagnostic = "raw policy error " + PIN
                return subprocess.CompletedProcess(args, 0, bundle(
                    status="ok", mode="MULTI_SITE", readback=diagnostic, fault=diagnostic,
                    **{"policy-error": diagnostic}
                ), "")
            return fake(args, input, **kwargs)

        code, out, err = self.run_cli(run, "--all", "status")
        self.assertEqual(1, code)
        self.assertEqual([
            "dg: device #1: adb-preflight-failed",
            "dg: device #2: command-failed",
            "dg: device #3: adb-command-failed",
            "dg: device #4: ok",
        ], err.splitlines())
        self.assert_hidden(PIN, out, err)
        self.assertEqual(1, out.count("device: SM-X230"))
        self.assertIn("readback: failed", out)
        self.assertIn("fault: reported", out)
        self.assertIn("policy-error: reported", out)

    def test_all_fails_if_no_device_can_be_used(self):
        fake = mock.Mock(return_value=subprocess.CompletedProcess(
            ["mock-adb", "devices", "-l"], 0, "List of devices attached\noffline\toffline\n", ""
        ))
        code, _, err = self.run_cli(fake, "--all", "status")
        self.assertNotEqual(0, code)
        self.assertIn("no authorized, online adb devices", err)
        self.assertEqual(1, fake.call_count)
        self.assertEqual(["mock-adb", "devices", "-l"], fake.call_args.args[0])

    def test_all_refuses_conflicting_options_before_touching_adb(self):
        for argv, message in (
            (("-s", "tablet", "status"), "not allowed with argument --all"),
            (("--serial", "tablet", "status"), "not allowed with argument --all"),
            (("set-pin",), "set-pin requires explicit -s SERIAL"),
            (("fleet", "status"), "only works with local adb commands"),
            (("fleet", "set-token"), "only works with local adb commands"),
            (("get", "--out", "class.json"), "--out would overwrite"),
        ):
            with self.subTest(argv=argv), contextlib.redirect_stderr(io.StringIO()) as err, \
                    mock.patch.object(dg, "Adb") as adb, self.assertRaises(SystemExit) as raised:
                dg.main(["--all", *argv])
            self.assertEqual(2, raised.exception.code)
            self.assertIn(message, err.getvalue())
            adb.assert_not_called()

    def test_set_pin_requires_a_serial_even_without_all(self):
        with contextlib.redirect_stderr(io.StringIO()) as err, \
                mock.patch.object(dg, "Adb") as adb, self.assertRaises(SystemExit) as raised:
            dg.main(["set-pin"])
        self.assertEqual(2, raised.exception.code)
        self.assertIn("set-pin requires explicit -s SERIAL", err.getvalue())
        adb.assert_not_called()
        self.assertEqual("tablet", dg.parse_args(["-s", "tablet", "set-pin"]).serial)

    def test_all_apply_refuses_wifi_policy_before_touching_adb_or_reading_credentials(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "policy.json"
            for networks in ([], [{"ssid": "test", "security": "WPA", "passwordPrompt": True}]):
                with self.subTest(has_networks=bool(networks)):
                    path.write_text(json.dumps({"wifi": {"networks": networks}}), encoding="utf-8")
                    fake = mock.Mock()
                    with mock.patch.object(dg, "with_wifi_passwords") as resolve:
                        code, _, err = self.run_cli(fake, "--all", "apply", str(path))
                    self.assertEqual(2, code)
                    self.assertIn("Wi-Fi policy changes require explicit -s SERIAL", err)
                    fake.assert_not_called()
                    resolve.assert_not_called()

    def test_all_applies_policy_without_wifi_on_each_transport(self):
        fake = FakeAdb(serials={"8": "tablet-a", "2": "tablet-b"})

        def run(args, input=None, **kwargs):
            if args == ["mock-adb", "devices", "-l"]:
                return self.list_devices(args, "tablet-a device transport_id:8", "tablet-b device transport_id:2")
            return fake(args, input, **kwargs)

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "policy.json"
            path.write_text(json.dumps(POLICY), encoding="utf-8")
            code, _, err = self.run_cli(run, "--all", "apply", str(path))
        self.assertEqual(0, code)
        self.assertEqual([POLICY, POLICY], fake.applied)
        self.assertEqual([*self.checked_shell_calls("8", 4), *self.checked_shell_calls("2", 4)],
                         [args[:4] for args, _ in fake.calls])
        self.assertEqual(["dg: device #1: ok", "dg: device #2: ok"], err.splitlines())


class BundleTest(unittest.TestCase):
    def test_values_with_commas_survive(self):
        parsed = dg.parse_bundle(bundle(status="ok", errors="kiosk:a,kiosk:b", **{"extra-origins": "x, y"}))
        self.assertEqual("kiosk:a,kiosk:b", parsed["errors"])
        self.assertEqual("x, y", parsed["extra-origins"])

    def test_garbage_is_an_error(self):
        with self.assertRaises(dg.DgError):
            dg.parse_bundle("Error: no such provider")


class PinTest(unittest.TestCase):
    def test_the_pin_travels_on_stdin_only_and_is_never_printed(self):
        fake = FakeAdb()
        out = capture(lambda: dg.cmd_lock(device(fake), None))
        pin_calls = [stdin for _, stdin in fake.calls if stdin and PIN in stdin]
        self.assertEqual(1, len(pin_calls))
        for args, _ in fake.calls:
            self.assertNotIn(PIN, " ".join(args))
        self.assertNotIn(PIN, out)
        self.assertIn("code: locked", out)

    def test_set_pin_stores_the_recovery_code_and_never_prints_it(self):
        saved = {}
        out = capture(lambda: dg.cmd_set_pin(device(FakeAdb()), None,
                                             save=lambda name, value: saved.setdefault(name, value) == value))
        self.assertEqual({"DeviceGuard/SM-X230/serial1/recovery-code": "ABCD-EFGH"}, saved)
        self.assertNotIn("ABCD", out)
        self.assertNotIn(PIN, out)
        self.assertIn("status: ok", out)

    def test_a_malformed_or_missing_stored_pin_is_refused(self):
        os.environ["DG_ADMIN_PIN"] = "12ab"
        try:
            with self.assertRaisesRegex(dg.DgError, "6 to 12 digit"):
                dg.read_pin("DeviceGuard/SM-X230/admin-pin", platform="linux")
        finally:
            del os.environ["DG_ADMIN_PIN"]
        with self.assertRaisesRegex(dg.DgError, "no administrator PIN"):
            dg.read_pin("DeviceGuard/SM-X230/admin-pin", platform="linux")

    def test_a_pin_echoed_back_by_the_device_is_redacted(self):
        echoed = "Error: unknown " + PIN
        self.assertNotIn(PIN, dg.redact(echoed, f"content call --extra pin:s:{PIN}"))
        fake = FakeAdb()
        capture(lambda: dg.cmd_lock(device(fake), None))
        self.assertIn("-T", fake.calls[-1][0])

    def test_a_file_with_a_repeated_key_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "class.json"
            path.write_text('{"locale": "he", "locale": "en"}', encoding="utf-8")
            with self.assertRaisesRegex(dg.DgError, "repeats"):
                dg.read_document(path)

    @unittest.skipUnless(os.name == "nt", "Windows Credential Manager")
    def test_an_absent_windows_credential_reads_as_none(self):
        self.assertIsNone(dg._windows_credential("DeviceGuard/no-such-model-for-tests/admin-pin"))


class DocumentTest(unittest.TestCase):
    def test_add_site_keeps_tiles_and_lock_and_sends_only_the_kiosk(self):
        fake = FakeAdb()
        capture(lambda: dg.cmd_add_site(device(fake), namespace(label="ספרייה", url="https://lib.example.org")))
        sent = fake.applied[-1]
        self.assertEqual({"schemaVersion", "kiosk"}, set(sent))
        self.assertEqual(3, len(sent["kiosk"]["sites"]))
        self.assertEqual("#0B6E4F", sent["kiosk"]["sites"][1]["color"])
        self.assertTrue(sent["kiosk"]["locked"])
        self.assertEqual("ספרייה", sent["kiosk"]["sites"][2]["label"])

    def test_add_site_refuses_a_duplicate_and_a_fifth_tile(self):
        with self.assertRaisesRegex(dg.DgError, "already"):
            dg.add_site(POLICY, "x", "https://maakav-lemida.com")
        full = {"kiosk": dict(POLICY["kiosk"], sites=[{"label": str(n), "url": f"https://s{n}.org/"}
                                                      for n in range(4)])}
        with self.assertRaisesRegex(dg.DgError, "at most 4"):
            dg.add_site(full, "x", "https://x.org")
        with self.assertRaisesRegex(dg.DgError, "multi-site"):
            dg.add_site({"kiosk": {"mode": "SINGLE_APP", "targetPackage": "a.b"}}, "x", "https://x.org")

    def test_add_and_remove_site_keep_the_app_tiles(self):
        apps = [{"label": "Calculator", "package": "com.example.calc"}]
        with_apps = {"kiosk": dict(POLICY["kiosk"], apps=apps)}
        self.assertEqual(apps, dg.add_site(with_apps, "x", "https://x.org")["kiosk"]["apps"])
        self.assertEqual(apps, dg.remove_site(with_apps, "Reading")["kiosk"]["apps"])
        crowded = {"kiosk": dict(POLICY["kiosk"], apps=[{"package": f"a.b{n}"} for n in range(4)])}
        with self.assertRaisesRegex(dg.DgError, "at most 6"):
            dg.add_site(crowded, "x", "https://x.org")

    def test_add_site_on_an_empty_kiosk_makes_a_locked_multi_site_kiosk(self):
        kiosk = dg.add_site({"kiosk": {"mode": "OFF"}}, "x", "https://x.org")["kiosk"]
        self.assertEqual({"mode": "MULTI_SITE", "locked": True, "sites": [{"label": "x", "url": "https://x.org"}]},
                         kiosk)

    def test_remove_site_by_label_translation_or_url(self):
        self.assertEqual(1, len(dg.remove_site(POLICY, "Reading")["kiosk"]["sites"]))
        self.assertEqual(1, len(dg.remove_site(POLICY, "https://maakav-lemida.com")["kiosk"]["sites"]))
        with self.assertRaisesRegex(dg.DgError, "no tile"):
            dg.remove_site(POLICY, "nope")
        one = {"kiosk": dict(POLICY["kiosk"], sites=POLICY["kiosk"]["sites"][:1])}
        with self.assertRaisesRegex(dg.DgError, "last tile"):
            dg.remove_site(one, "מעקב למידה")

    def test_apply_validates_then_applies_the_file_with_a_schema_version(self):
        fake = FakeAdb()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "class.json"
            path.write_text(json.dumps({"locale": "he"}), encoding="utf-8")
            capture(lambda: dg.cmd_apply(device(fake), namespace(file=str(path))))
        commands = [stdin or args[-1] for args, stdin in fake.calls]
        validate = next(i for i, c in enumerate(commands) if "validate-policy" in c)
        apply = next(i for i, c in enumerate(commands) if "apply-policy" in c)
        self.assertLess(validate, apply)
        self.assertNotIn(PIN, commands[validate])
        self.assertEqual({"schemaVersion": 1, "locale": "he"}, fake.applied[-1])

    def test_apply_reports_validation_code_and_guidance_without_writing(self):
        code = "filter:familyDns:needs-home-filter-off-first"
        guidance = "כַּבּוּ תחילה את הסינון הביתי והמתינו לאישור מהמכשיר."
        fake = FakeAdb()

        def run(args, input=None, **kwargs):
            if "validate-policy" in (input if input is not None else args[-1]):
                out = bundle(status="error", code="invalid-policy", errors=code, detail=guidance)
                return subprocess.CompletedProcess(args, 0, out, "")
            return fake(args, input, **kwargs)

        with self.assertRaises(dg.DgError) as refused:
            device(run).apply({"schemaVersion": 1, "homeFilter": {"enabled": False},
                               "filter": {"familyDns": {"enabled": True}}})
        self.assertEqual(f"invalid-policy: {code}: {guidance}", str(refused.exception))
        self.assertEqual([], fake.applied)

    def test_status_prints_hebrew_labels_from_base64(self):
        out = capture(lambda: dg.cmd_status(device(FakeAdb()), None))
        self.assertIn("site1: מעקב https://maakav-lemida.com/", out)
        self.assertIn("frp-confirmed: true", out)
        self.assertIn("device: SM-X230 (il.co.shalommaman.deviceguard)", out)

    def test_fleet_body_keeps_fleet_sections_only(self):
        with contextlib.redirect_stderr(io.StringIO()) as err:
            body = dg.fleet_body(POLICY)
        self.assertEqual({"managementMode", "protection", "apps", "kiosk"}, set(body))
        self.assertEqual(POLICY["kiosk"], body["kiosk"])
        armed = dict(POLICY, kiosk=dict(POLICY["kiosk"], locked=False))
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertIs(False, dg.fleet_body(armed)["kiosk"]["locked"])
        self.assertIn("systemUpdateWindow", err.getvalue())
        with self.assertRaisesRegex(dg.DgError, "apps"):
            dg.fleet_body({"locale": "he"})

    def test_fleet_body_carries_wifi_access_and_drops_local_only_kiosk_fields(self):
        local = dict(POLICY, kiosk=dict(POLICY["kiosk"], wifiAccess="open", adminControls=False,
                                        brightness="auto", volume=40))
        with contextlib.redirect_stderr(io.StringIO()) as err:
            body = dg.fleet_body(local)
        self.assertEqual(dict(POLICY["kiosk"], wifiAccess="open"), body["kiosk"])
        self.assertIn("kiosk.adminControls", err.getvalue())
        self.assertIn("kiosk.volume", err.getvalue())
        self.assertNotIn("wifiAccess", err.getvalue())
        # The document itself is left as it was.
        self.assertIs(False, local["kiosk"]["adminControls"])
        # The body validates against the closed v1 fleet policy schema.
        import remote_contract
        self.assertIsNone(remote_contract.schema_error(remote_contract.SCHEMA["$defs"]["fleetKiosk"],
                                                       body["kiosk"]))

    def test_fleet_body_carries_the_light_filter_and_refuses_light(self):
        family = {"familyDns": {"enabled": True, "host": "family-dns.example.org", "onMacDown": "closed"}}
        document = dict(POLICY, filter=family, profile="standard")
        with contextlib.redirect_stderr(io.StringIO()):
            body = dg.fleet_body(document)
        self.assertEqual(family, body["filter"])
        self.assertEqual("standard", body["profile"])
        with self.assertRaisesRegex(dg.DgError, "remote-light-unsupported"), \
                contextlib.redirect_stderr(io.StringIO()):
            dg.fleet_body(dict(document, profile="light"))

    # kiosk.navigation ("sites" or "open") travels with the kiosk section untouched.

    def test_status_shows_the_kiosk_navigation(self):
        out = capture(lambda: dg.cmd_status(device(FakeAdb()), None))
        self.assertIn("navigation: open", out.splitlines())

    def test_get_writes_the_navigation_the_device_exports(self):
        fake = FakeAdb(dict(POLICY, kiosk=dict(POLICY["kiosk"], navigation="open")))
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "class.json"
            capture(lambda: dg.cmd_get(device(fake), namespace(out=str(path))))
            self.assertEqual("open", json.loads(path.read_text(encoding="utf-8"))["kiosk"]["navigation"])

    def test_apply_sends_the_navigation_as_written(self):
        fake = FakeAdb()
        kiosk = dict(POLICY["kiosk"], navigation="open")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "class.json"
            path.write_text(json.dumps({"kiosk": kiosk}, ensure_ascii=False), encoding="utf-8")
            capture(lambda: dg.cmd_apply(device(fake), namespace(file=str(path))))
        self.assertEqual({"schemaVersion": 1, "kiosk": kiosk}, fake.applied[-1])

    def test_site_edits_keep_the_navigation(self):
        policy = dict(POLICY, kiosk=dict(POLICY["kiosk"], navigation="open"))
        self.assertEqual("open", dg.add_site(policy, "x", "https://x.org")["kiosk"]["navigation"])
        self.assertEqual("open", dg.remove_site(policy, "Reading")["kiosk"]["navigation"])
        fake = FakeAdb(policy)
        capture(lambda: dg.cmd_add_site(device(fake), namespace(label="ספרייה", url="https://lib.example.org")))
        self.assertEqual("open", fake.applied[-1]["kiosk"]["navigation"])

    def test_fleet_body_carries_the_navigation_and_the_schema_accepts_it(self):
        from remote_contract import SCHEMA, schema_error

        document = dict(POLICY, kiosk=dict(POLICY["kiosk"], navigation="open"))
        with contextlib.redirect_stderr(io.StringIO()):
            body = dg.fleet_body(document)
        self.assertEqual("open", body["kiosk"]["navigation"])
        self.assertIsNone(schema_error(SCHEMA["$defs"]["policy"], body))
        self.assertIsNone(schema_error(SCHEMA["$defs"]["localPolicy"], document))
        bad = dict(document, kiosk=dict(document["kiosk"], navigation="anywhere"))
        self.assertIsNotNone(schema_error(SCHEMA["$defs"]["localPolicy"], bad))
        app = {"schemaVersion": 1, "kiosk": {"mode": "SINGLE_APP", "targetPackage": "org.example.reader",
                                             "navigation": "open"}}
        self.assertIsNotNone(schema_error(SCHEMA["$defs"]["localPolicy"], app))


if __name__ == "__main__":
    unittest.main()
