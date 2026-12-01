#!/usr/bin/env python3
"""Whole-policy QR enrolment: --policy carries one local policy document as dg.policy."""

import base64
import json
import tempfile
import unittest
from pathlib import Path

import provisioning_payload
from test_provisioning_qr_enroll import ADMIN_EXTRAS, TWO_SITES, _namespace

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "docs" / "examples" / "school-class-policy.json"


def decoded(extras: dict) -> dict:
    encoded = extras[provisioning_payload.POLICY_EXTRA]
    return json.loads(base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4)))


class PolicyExtrasTest(unittest.TestCase):
    def test_short_file_gets_schema_version_and_a_locked_kiosk(self):
        document = decoded(provisioning_payload.policy_extras({"kiosk": TWO_SITES}))
        self.assertEqual(1, document["schemaVersion"])
        self.assertIs(True, document["kiosk"]["locked"])
        # An explicit choice is kept.
        unlocked = decoded(provisioning_payload.policy_extras({"kiosk": dict(TWO_SITES, locked=False)}))
        self.assertIs(False, unlocked["kiosk"]["locked"])

    def test_the_example_school_policy_fits_one_qr_value(self):
        extras = provisioning_payload.read_policy(EXAMPLE)
        self.assertLessEqual(len(extras["dg.policy"]), provisioning_payload.MAX_POLICY_EXTRA_CHARACTERS)
        document = decoded(extras)
        self.assertEqual("MULTI_SITE", document["kiosk"]["mode"])
        self.assertEqual("מעקב למידה", document["kiosk"]["sites"][0]["label"])

    def test_schema_errors_are_refused_before_a_qr_exists(self):
        for bad, where in (
            ({"kiosk": {"mode": "MULTI_SITE", "sites": [{"label": "x"}]}}, "/kiosk"),
            ({"systemControls": {"wifi": True}}, "/systemControls/wifi"),
            ({"systemUpdateWindow": "2-4"}, "/systemUpdateWindow"),
            ({"frp": {"accounts": ["owner@example.com"]}}, "/frp/accounts/0"),
            ({"schemaVersion": 2}, "/schemaVersion"),
        ):
            with self.subTest(bad=bad):
                with self.assertRaisesRegex(provisioning_payload.ProvisioningError, where):
                    provisioning_payload.policy_extras(bad)
        with self.assertRaisesRegex(provisioning_payload.ProvisioningError, "JSON object"):
            provisioning_payload.policy_extras([])

    def test_sections_that_need_a_live_device_are_refused_in_a_qr(self):
        for section in ({"schedule": {"enabled": True}}, {"builtInExemptions": {"chrome": False}},
                        {"homeFilter": {"enabled": False}}, {"protection": "paused"},
                        {"apps": {"mode": "BLOCK_SELECTED", "allowed": [], "systemSelection": []}}):
            with self.subTest(section=section):
                with self.assertRaisesRegex(provisioning_payload.ProvisioningError, "cannot travel"):
                    provisioning_payload.policy_extras(section)

    def test_repeated_keys_and_oversized_documents_are_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "p.json"
            path.write_text('{"locale": "he", "locale": "en"}', encoding="utf-8")
            with self.assertRaisesRegex(provisioning_payload.ProvisioningError, "repeats"):
                provisioning_payload.read_policy(path)
        big = {"kiosk": dict(TWO_SITES, sites=[
            {"label": "x" * 40, "url": f"https://site{n}.example.org/" + "p" * 300} for n in range(4)])}
        with self.assertRaisesRegex(provisioning_payload.ProvisioningError, "too long"):
            provisioning_payload.policy_extras(big)


class PolicyPayloadTest(unittest.TestCase):
    def test_the_setup_switch_rides_in_the_policy_extra(self):
        document = decoded(provisioning_payload.policy_extras({"setup": {"deferHides": False}}))
        self.assertEqual({"deferHides": False}, document["setup"])
        with self.assertRaisesRegex(provisioning_payload.ProvisioningError, "not a valid local policy"):
            provisioning_payload.policy_extras({"setup": {"deferHides": "yes"}})
        with self.assertRaisesRegex(provisioning_payload.ProvisioningError, "not a valid local policy"):
            provisioning_payload.policy_extras({"setup": {"hideLater": True}})

    def test_payload_carries_one_policy_extra_and_reports_its_sections(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "payload.json"
            summary = provisioning_payload.create(_namespace(output, policy=EXAMPLE))
            payload = json.loads(output.read_text(encoding="utf-8"))
            extras = payload[ADMIN_EXTRAS]
            self.assertEqual(["dg.policy"], [key for key in extras if key.startswith("dg.")])
            self.assertEqual(["kiosk", "locale", "systemUpdateWindow"], summary["policySections"])
            self.assertEqual("MULTI_SITE", summary["kioskMode"])
            self.assertTrue(summary["kioskEntersImmediately"])

    def test_policy_is_the_only_source_for_what_it_carries(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            kiosk = root / "kiosk.json"
            kiosk.write_text(json.dumps(TWO_SITES), encoding="utf-8")
            for overrides in ({"kiosk_policy": kiosk}, {"frp_account": ["123"]},
                              {"update_window": "01:00-03:00"}):
                with self.subTest(overrides=list(overrides)):
                    with self.assertRaisesRegex(provisioning_payload.ProvisioningError, "--policy carries"):
                        provisioning_payload.create(
                            _namespace(root / "payload.json", policy=EXAMPLE, **overrides))
            with self.assertRaisesRegex(provisioning_payload.ProvisioningError, "reserves dg.policy"):
                provisioning_payload.parse_admin_extras(["dg.policy=x"])


if __name__ == "__main__":
    unittest.main()
