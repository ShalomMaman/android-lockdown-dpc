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

    def __init__(self, policy: dict | None = None):
        self.calls: list[tuple[list[str], str | None]] = []
        self.policy = policy or POLICY
        self.applied: list[dict] = []

    def __call__(self, args, input=None, **kwargs):
        self.calls.append((list(args), input))
        command = input if input is not None else args[-1]
        if command.startswith("pm list packages"):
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
                         protection="enabled", readback="ok", **{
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


if __name__ == "__main__":
    unittest.main()
