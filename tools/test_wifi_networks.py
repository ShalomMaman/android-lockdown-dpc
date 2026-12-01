#!/usr/bin/env python3
"""Wi-Fi networks in policy files: passwords from env vars or a prompt, never from a file or argv."""

import argparse
import base64
import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import dg
import provisioning_payload
import wifi_networks
from test_dg import FakeAdb, device
from test_provisioning_qr_enroll import ADMIN_EXTRAS, _namespace

SAMPLE_VALUE = "staff-sample-123"


class ResolveTest(unittest.TestCase):
    def test_env_and_prompt_fill_password_and_drop_the_references(self):
        document = {"wifi": {"networks": [
            {"ssid": "Staff", "security": "WPA", "passwordEnv": "DG_T"},
            {"ssid": "Lab", "security": "SAE", "hidden": True, "passwordPrompt": True},
            {"ssid": "Guest", "security": "NONE"},
            ]}}
        resolved, carried = wifi_networks.resolve(
            document, environ={"DG_T": SAMPLE_VALUE}, read_secret=lambda prompt: "lab-pass-456")
        self.assertEqual([
            {"ssid": "Staff", "security": "WPA", "password": SAMPLE_VALUE},
            {"ssid": "Lab", "security": "SAE", "hidden": True, "password": "lab-pass-456"},
            {"ssid": "Guest", "security": "NONE"},
        ], resolved["wifi"]["networks"])
        self.assertEqual(["Staff", "Lab"], carried)
        self.assertIn("passwordEnv", document["wifi"]["networks"][0])  # the input is untouched

    def test_without_a_source_the_network_is_sent_to_be_kept(self):
        resolved, carried = wifi_networks.resolve({"wifi": {"networks": [{"ssid": "Staff", "security": "WPA"}]}})
        self.assertEqual([{"ssid": "Staff", "security": "WPA"}], resolved["wifi"]["networks"])
        self.assertEqual([], carried)
        with self.assertRaisesRegex(wifi_networks.WifiSecretError, "QR code"):
            wifi_networks.resolve({"wifi": {"networks": [{"ssid": "Staff", "security": "WPA"}]}},
                                  require_passwords=True)

    def test_refusals_never_echo_a_password(self):
        cases = [
            ({"ssid": "S", "security": "WPA", "password": SAMPLE_VALUE}, "never does"),
            ({"ssid": "S", "security": "WEP", "passwordEnv": "DG_T"}, "WEP and EAP"),
            ({"ssid": "S", "security": "NONE", "passwordEnv": "DG_T"}, "takes no password"),
            ({"ssid": "S", "security": "WPA", "passwordEnv": "DG_T", "passwordPrompt": True}, "both"),
            ({"ssid": "S", "security": "WPA", "passwordEnv": "MISSING"}, "not set"),
            ({"ssid": "S", "security": "WPA", "pass": "x"}, "unknown fields"),
        ]
        for network, message in cases:
            with self.assertRaisesRegex(wifi_networks.WifiSecretError, message) as caught:
                wifi_networks.resolve({"wifi": {"networks": [network]}}, environ={"DG_T": SAMPLE_VALUE})
            self.assertNotIn(SAMPLE_VALUE, str(caught.exception))
        with self.assertRaisesRegex(wifi_networks.WifiSecretError, "printable ASCII") as caught:
            wifi_networks.resolve({"wifi": {"networks": [{"ssid": "S", "security": "WPA", "passwordEnv": "DG_T"}]}},
                                  environ={"DG_T": "סיסמה ארוכה מאוד"})
        self.assertNotIn("סיסמה", str(caught.exception))
        with self.assertRaisesRegex(wifi_networks.WifiSecretError, "at most 3"):
            wifi_networks.resolve({"wifi": {"networks": [{"ssid": str(i), "security": "NONE"} for i in range(4)]}})
        with self.assertRaisesRegex(wifi_networks.WifiSecretError, "repeats"):
            wifi_networks.resolve({"wifi": {"networks": [{"ssid": "A", "security": "NONE"}] * 2}})

    def test_the_command_line_form_never_takes_a_password(self):
        self.assertEqual({"ssid": "School", "security": "WPA", "passwordEnv": "X", "hidden": True},
                         wifi_networks.cli_network("ssid=School,security=wpa,password-env=X,hidden"))
        self.assertEqual({"ssid": "Lab", "security": "SAE", "passwordPrompt": True},
                         wifi_networks.cli_network("ssid=Lab,security=SAE,password-prompt"))
        for value in ("ssid=S,security=WPA,password=hunter22", "ssid=S,security=WPA,psk=x", "ssid=S"):
            with self.assertRaises(wifi_networks.WifiSecretError) as caught:
                wifi_networks.cli_network(value)
            self.assertNotIn("hunter22", str(caught.exception))


class QrTest(unittest.TestCase):
    def build(self, directory: Path, **overrides) -> tuple[dict, dict]:
        output = directory / "payload.json"
        summary = provisioning_payload.create(_namespace(output, **overrides))
        return summary, json.loads(output.read_text(encoding="ascii"))

    @staticmethod
    def policy(payload: dict) -> dict:
        encoded = payload[ADMIN_EXTRAS]["dg.policy"]
        return json.loads(base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4)))

    def test_wifi_network_options_become_the_policy_wifi_section(self):
        with tempfile.TemporaryDirectory() as directory, mock.patch.dict(os.environ, {"DG_T": SAMPLE_VALUE}):
            summary, payload = self.build(Path(directory), policy=None, wifi_network=[
                "ssid=Staff,security=WPA,password-env=DG_T", "ssid=Guest,security=NONE"])
            self.assertEqual({"schemaVersion": 1, "wifi": {"networks": [
                {"ssid": "Staff", "security": "WPA", "password": SAMPLE_VALUE},
                {"ssid": "Guest", "security": "NONE"}]}}, self.policy(payload))
            self.assertTrue(summary["wifiPasswordEmbedded"])
            self.assertEqual(["Staff", "Guest"], summary["wifiNetworks"])
            self.assertNotIn(SAMPLE_VALUE, json.dumps(summary))

    def test_a_policy_file_names_its_sources_and_one_source_wins(self):
        with tempfile.TemporaryDirectory() as directory, mock.patch.dict(os.environ, {"DG_T": SAMPLE_VALUE}):
            root = Path(directory)
            policy = root / "policy.json"
            policy.write_text(json.dumps({"wifi": {"networks": [
                {"ssid": "Staff", "security": "WPA", "passwordEnv": "DG_T"}]}}), encoding="utf-8")
            _, payload = self.build(root, policy=policy)
            self.assertEqual(SAMPLE_VALUE, self.policy(payload)["wifi"]["networks"][0]["password"])
            with self.assertRaisesRegex(provisioning_payload.ProvisioningError, "either"):
                self.build(root, policy=policy, force=True, wifi_network=["ssid=X,security=NONE"])
            policy.write_text(json.dumps({"wifi": {"networks": [
                {"ssid": "Staff", "security": "WPA", "password": SAMPLE_VALUE}]}}), encoding="utf-8")
            with self.assertRaises(provisioning_payload.ProvisioningError) as caught:
                self.build(root, policy=policy, force=True)
            self.assertNotIn(SAMPLE_VALUE, str(caught.exception))


class DgApplyTest(unittest.TestCase):
    def test_a_document_with_wifi_passwords_goes_over_stdin_only(self):
        fake = FakeAdb()
        with tempfile.TemporaryDirectory() as directory, mock.patch.dict(os.environ, {"DG_T": SAMPLE_VALUE}):
            path = Path(directory) / "wifi.json"
            path.write_text(json.dumps({"wifi": {"networks": [
                {"ssid": "Staff", "security": "WPA", "passwordEnv": "DG_T"}]}}), encoding="utf-8")
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                dg.cmd_apply(device(fake), argparse.Namespace(file=str(path)))
        encoded = base64.b64encode(json.dumps(fake.applied[-1], ensure_ascii=False,
                                              separators=(",", ":")).encode()).decode()
        self.assertEqual(SAMPLE_VALUE, fake.applied[-1]["wifi"]["networks"][0]["password"])
        for args, stdin in fake.calls:
            self.assertNotIn(encoded, " ".join(args))
        self.assertTrue(any(stdin and "validate-policy" in stdin for _, stdin in fake.calls))
        self.assertNotIn(SAMPLE_VALUE, out.getvalue())
        self.assertEqual("x ****** y", dg.redact(f"x {encoded} y", f"--extra policy-b64:s:{encoded}"))

    def test_a_document_without_passwords_still_uses_the_command_line(self):
        fake = FakeAdb()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "wifi.json"
            path.write_text(json.dumps({"wifi": {"networks": [{"ssid": "Staff", "security": "WPA"}]}}),
                            encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()):
                dg.cmd_apply(device(fake), argparse.Namespace(file=str(path)))
        self.assertEqual([{"ssid": "Staff", "security": "WPA"}], fake.applied[-1]["wifi"]["networks"])

    def test_fleet_body_leaves_wifi_out(self):
        with contextlib.redirect_stderr(io.StringIO()) as err:
            body = dg.fleet_body({"apps": {"mode": "BLOCK_SELECTED", "allowed": []},
                                  "wifi": {"networks": [{"ssid": "S", "security": "NONE"}]}})
        self.assertNotIn("wifi", body)
        self.assertIn("wifi", err.getvalue())


class ReviewFollowUpTest(unittest.TestCase):
    def test_the_qr_network_and_listed_networks_travel_together(self):
        with tempfile.TemporaryDirectory() as directory, mock.patch.dict(os.environ, {"DG_T": SAMPLE_VALUE}):
            output = Path(directory) / "payload.json"
            summary = provisioning_payload.create(_namespace(
                output, wifi_ssid="Enrol", wifi_security_type="WPA", wifi_password_env="DG_T",
                wifi_network=["ssid=Staff,security=WPA,password-env=DG_T"]))
            payload = json.loads(output.read_text(encoding="ascii"))
            self.assertEqual("Enrol", payload[ADMIN_EXTRAS]["dg.wifi.ssid"])
            self.assertEqual(["Staff"], summary["wifiNetworks"])
            self.assertLessEqual(summary["payloadBytes"], provisioning_payload.MAX_PAYLOAD_BYTES)

    def test_three_networks_fit_the_qr_budget_or_are_refused_plainly(self):
        networks = [f"ssid=School-{n},security=WPA,password-env=DG_T,hidden" for n in range(3)]
        with tempfile.TemporaryDirectory() as directory, mock.patch.dict(os.environ, {"DG_T": "x" * 63}):
            try:
                summary = provisioning_payload.create(_namespace(Path(directory) / "p.json", wifi_network=networks))
            except provisioning_payload.ProvisioningError as error:
                self.assertRegex(str(error), "too long|exceeds")
                self.assertNotIn("x" * 63, str(error))
            else:
                self.assertLessEqual(summary["payloadBytes"], provisioning_payload.MAX_PAYLOAD_BYTES)

    def test_an_adb_error_is_redacted_before_it_is_cut(self):
        encoded = base64.b64encode(b'{"wifi":{"networks":[{"password":"' + SAMPLE_VALUE.encode() + b'"}]}}').decode()

        def failing(args, input=None, **kwargs):
            return dg.subprocess.CompletedProcess(args, 1, "", "x" * 290 + " policy-b64:s:" + encoded)

        adb = dg.Adb("serial1", "adb", run=failing)
        with self.assertRaises(dg.DgError) as caught:
            adb.shell("", stdin=f"content call --extra policy-b64:s:{encoded}\nexit\n")
        self.assertNotIn(encoded[:8], str(caught.exception))

    def test_hidden_takes_true_or_false(self):
        self.assertTrue(wifi_networks.cli_network("ssid=A,security=NONE,hidden=true")["hidden"])
        self.assertFalse(wifi_networks.cli_network("ssid=A,security=NONE,hidden=false")["hidden"])
        with self.assertRaises(wifi_networks.WifiSecretError):
            wifi_networks.resolve({"wifi": {"networks": [{"ssid": "a\x85b", "security": "NONE"}]}})

if __name__ == "__main__":
    unittest.main()
