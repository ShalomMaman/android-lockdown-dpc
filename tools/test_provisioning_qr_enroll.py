#!/usr/bin/env python3
"""Class enrolment by QR: kiosk-policy extras, pilot-channel identity, Wi-Fi prompt, QR PNG."""

import argparse
import importlib.util
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import provisioning_payload

ROOT = Path(__file__).resolve().parents[1]
ADMIN_EXTRAS = "android.app.extra.PROVISIONING_ADMIN_EXTRAS_BUNDLE"
WIFI_PASSWORD = "android.app.extra.PROVISIONING_WIFI_PASSWORD"
HAS_SEGNO = importlib.util.find_spec("segno") is not None

TWO_SITES = {
    "mode": "MULTI_SITE",
    "sites": [
        {"label": "מתמטיקה", "url": "https://math.example.org/class"},
        {"label": "Reading", "url": "https://read.example.org/"},
    ],
}


def _namespace(output: Path, **overrides: object) -> argparse.Namespace:
    values = {
        "admin_component": None,
        "download_location": None,
        "signer_sha256": None,
        "pilot_channel": True,
        "github_release": "pilot-v0.6.1",
        "kiosk_policy": None,
        "qr_png": None,
        "apk": None,
        "skip_apk_verification": True,
        "wifi_ssid": None,
        "wifi_security_type": None,
        "wifi_password_env": None,
        "wifi_password_prompt": False,
        "wifi_hidden": False,
        "locale": "iw_IL",
        "time_zone": "Asia/Jerusalem",
        "admin_extra": [],
        "leave_system_apps_enabled": "true",
        "skip_encryption": False,
        "output": output,
        "aapt2": None,
        "apksigner": None,
        "force": False,
        "remote_server": None,
        "remote_root": None,
        "remote_tls_pin": None,
        "remote_fleet": None,
        "enrolment_ticket_env": None,
        "enrolment_tickets_file_env": None,
    }
    values.update(overrides)
    return argparse.Namespace(**values)


class KioskPolicyExtrasTest(unittest.TestCase):
    def test_multi_site_becomes_numbered_string_extras_that_enter_by_default(self):
        extras = provisioning_payload.kiosk_policy_extras(
            dict(TWO_SITES, extraOrigins=["https://cdn.example.org", "https://login.example.org"])
        )
        self.assertEqual(
            {
                "dg.kiosk.v": "1",
                "dg.kiosk.mode": "MULTI_SITE",
                "dg.kiosk.site.1.label": "מתמטיקה",
                "dg.kiosk.site.1.url": "https://math.example.org/class",
                "dg.kiosk.site.2.label": "Reading",
                "dg.kiosk.site.2.url": "https://read.example.org/",
                "dg.kiosk.origins": "https://cdn.example.org,https://login.example.org",
                "dg.kiosk.enter": "true",
            },
            extras,
        )
        self.assertTrue(all(isinstance(value, str) for value in extras.values()))

    def test_single_site_and_single_app(self):
        self.assertEqual(
            "https://school.example.org/",
            provisioning_payload.kiosk_policy_extras(
                {"mode": "SINGLE_SITE", "url": "https://school.example.org/"}
            )["dg.kiosk.url"],
        )
        app = provisioning_payload.kiosk_policy_extras(
            {"mode": "SINGLE_APP", "app": "com.example.reader", "enter": False}
        )
        self.assertEqual("com.example.reader", app["dg.kiosk.app"])
        self.assertEqual("false", app["dg.kiosk.enter"])

    def test_refusals(self):
        cases = [
            ([], "JSON object"),
            ({"mode": "OFF"}, "mode must be"),
            ({"mode": "SINGLE_SITE", "url": "http://school.example.org/"}, "HTTPS"),
            ({"mode": "SINGLE_SITE", "url": "https://a.example.org/", "sites": []}, "do not apply"),
            ({"mode": "MULTI_SITE", "sites": []}, "1-4 sites"),
            ({"mode": "MULTI_SITE", "sites": [{"label": "x"}]}, "exactly label and url"),
            ({"mode": "MULTI_SITE", "sites": [{"label": "x" * 41, "url": "https://a.example.org"}]},
             "label must be"),
            (dict(TWO_SITES, extraOrigins=["https://a.example.org,https://b.example.org"]), "comma"),
            (dict(TWO_SITES, enter="yes"), "enter must be"),
            ({"mode": "SINGLE_APP", "app": "notapackage"}, "application ID"),
        ]
        for policy, message in cases:
            with self.subTest(policy=policy):
                with self.assertRaisesRegex(provisioning_payload.ProvisioningError, message):
                    provisioning_payload.kiosk_policy_extras(policy)

    def test_app_tiles_become_numbered_extras(self):
        extras = provisioning_payload.kiosk_policy_extras(dict(TWO_SITES, apps=[
            {"package": "org.example.reader", "label": "ספרייה"},
            {"package": "org.example.math"},
        ]))
        self.assertEqual("org.example.reader", extras["dg.kiosk.app.1.package"])
        self.assertEqual("ספרייה", extras["dg.kiosk.app.1.label"])
        self.assertEqual("org.example.math", extras["dg.kiosk.app.2.package"])
        self.assertNotIn("dg.kiosk.app.2.label", extras)

    def test_app_tile_shape_errors_are_refused(self):
        many = [{"package": f"org.example.app{c}"} for c in "abcde"]
        cases = [
            (dict(TWO_SITES, apps=many), "at most 4 app tiles"),
            (dict(TWO_SITES, apps=many[:4] + []) | {"sites": TWO_SITES["sites"] * 2}, "at most 6 tiles"),
            (dict(TWO_SITES, apps=[{"label": "x"}]), "needs package"),
            (dict(TWO_SITES, apps=[{"package": "nope"}]), "application ID"),
            (dict(TWO_SITES, apps=[{"package": "org.example.a"}, {"package": "org.example.a"}]), "repeats"),
            (dict(TWO_SITES, apps=[{"package": "org.example.a", "label": "x" * 41}]), "label must be"),
            ({"mode": "SINGLE_SITE", "url": "https://a.example.org/", "apps": []}, "do not apply"),
        ]
        for policy, message in cases:
            with self.subTest(message=message):
                with self.assertRaisesRegex(provisioning_payload.ProvisioningError, message):
                    provisioning_payload.kiosk_policy_extras(policy)

    def test_a_pin_has_no_place_in_the_kiosk_policy(self):
        with self.assertRaisesRegex(provisioning_payload.ProvisioningError, "unknown fields: adminPin"):
            provisioning_payload.kiosk_policy_extras(dict(TWO_SITES, adminPin="123456"))

    def test_free_form_admin_extras_cannot_forge_kiosk_keys(self):
        with self.assertRaisesRegex(provisioning_payload.ProvisioningError, "reserves dg.kiosk"):
            provisioning_payload.parse_admin_extras(["dg.kiosk.mode=SINGLE_APP"])


class PilotChannelIdentityTest(unittest.TestCase):
    def test_identity_comes_from_the_committed_channel_record(self):
        channel = json.loads((ROOT / "updates/pilot/channel.json").read_text(encoding="utf-8"))
        component, signer = provisioning_payload.pilot_channel_identity()
        self.assertEqual(
            f"{channel['packageName']}/com.example.lockdowndpc.admin.LockdownAdminReceiver", component
        )
        self.assertEqual(channel["apkSignerSha256"], signer)
        self.assertEqual("il.co.shalommaman.deviceguard", channel["packageName"])
        # The full receiver class, never the abbreviated form.
        provisioning_payload.validate_admin_component(component)

    def test_release_tag_maps_to_the_published_asset(self):
        self.assertEqual(
            "https://github.com/ShalomMaman/android-lockdown-dpc/releases/download/"
            "pilot-v0.6.1/device-guard-pilot-v0.6.1.apk",
            provisioning_payload.release_download_location("pilot-v0.6.1"),
        )
        for bad in ("v0.6.1", "pilot-v../x", "pilot-v0.6.1/../../x"):
            with self.subTest(tag=bad), self.assertRaises(provisioning_payload.ProvisioningError):
                provisioning_payload.release_download_location(bad)

    def test_explicit_values_must_agree_with_the_channel(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "payload.json"
            with self.assertRaisesRegex(provisioning_payload.ProvisioningError, "disagrees"):
                provisioning_payload.create(_namespace(output, signer_sha256="00" * 32))
            with self.assertRaisesRegex(provisioning_payload.ProvisioningError, "either"):
                provisioning_payload.create(
                    _namespace(output, download_location="https://example.org/a.apk")
                )
            with self.assertRaisesRegex(provisioning_payload.ProvisioningError, "missing"):
                provisioning_payload.create(
                    _namespace(output, pilot_channel=False, github_release=None)
                )


class ClassEnrolmentPayloadTest(unittest.TestCase):
    def build(self, directory: Path, policy: object = TWO_SITES, **overrides: object) -> dict:
        policy_file = directory / "kiosk.json"
        policy_file.write_text(json.dumps(policy, ensure_ascii=False), encoding="utf-8")
        output = directory / "payload.json"
        summary = provisioning_payload.create(
            _namespace(output, kiosk_policy=policy_file, **overrides)
        )
        return summary

    def test_payload_carries_identity_download_and_kiosk_policy(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            summary = self.build(root)
            payload = json.loads((root / "payload.json").read_bytes())
            self.assertEqual(
                "il.co.shalommaman.deviceguard/com.example.lockdowndpc.admin.LockdownAdminReceiver",
                payload["android.app.extra.PROVISIONING_DEVICE_ADMIN_COMPONENT_NAME"],
            )
            self.assertTrue(
                payload["android.app.extra.PROVISIONING_DEVICE_ADMIN_PACKAGE_DOWNLOAD_LOCATION"]
                .endswith("/pilot-v0.6.1/device-guard-pilot-v0.6.1.apk")
            )
            # SHA-256 of the signing certificate, unpadded base64url.
            checksum = payload["android.app.extra.PROVISIONING_DEVICE_ADMIN_SIGNATURE_CHECKSUM"]
            self.assertRegex(checksum, r"^[A-Za-z0-9_-]{43}$")
            self.assertEqual("MULTI_SITE", payload[ADMIN_EXTRAS]["dg.kiosk.mode"])
            self.assertEqual("MULTI_SITE", summary["kioskMode"])
            self.assertTrue(summary["kioskEntersImmediately"])
            text = json.dumps(payload).lower()
            for forbidden in ("pin", "password", "recovery"):
                self.assertNotIn(forbidden, text)

    def test_wifi_passphrase_is_prompted_and_only_written_into_the_payload(self):
        if True:
            prompts = []
            settings = provisioning_payload.build_wifi_settings(
                "School-WiFi", "WPA", None, False, prompt=True,
                read_secret=lambda prompt: prompts.append(prompt) or "school-pass-1",
            )
            self.assertEqual(["Wi-Fi passphrase for School-WiFi: "], prompts)
            self.assertEqual("school-pass-1", settings[WIFI_PASSWORD])

            with self.assertRaisesRegex(provisioning_payload.ProvisioningError, "8-63"):
                provisioning_payload.build_wifi_settings(
                    "School-WiFi", "WPA", None, False, prompt=True, read_secret=lambda _: "short"
                )
            with self.assertRaisesRegex(provisioning_payload.ProvisioningError, "open Wi-Fi"):
                provisioning_payload.build_wifi_settings(
                    "School-WiFi", "NONE", None, False, prompt=True, read_secret=lambda _: "x" * 9
                )
            with self.assertRaisesRegex(provisioning_payload.ProvisioningError, "no Wi-Fi passphrase"):
                provisioning_payload.build_wifi_settings(
                    "School-WiFi", "WPA", None, False, prompt=True, read_secret=lambda _: ""
                )

    def test_kiosk_policy_and_remote_enrolment_are_exclusive(self):
        ticket = provisioning_payload.publish_update.base64url(bytes(range(24)))
        with tempfile.TemporaryDirectory() as directory,                 mock.patch.dict(os.environ, {"DG_TEST_TICKET": ticket}):
            with self.assertRaisesRegex(provisioning_payload.ProvisioningError, "locally managed"):
                self.build(
                    Path(directory),
                    remote_server="https://127.0.0.1/fleet",
                    remote_root=provisioning_payload.publish_update.base64url(bytes(range(32))),
                    remote_fleet="Synthetic fleet",
                    enrolment_ticket_env="DG_TEST_TICKET",
                )

    def test_qr_png_is_refused_inside_the_repository(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(provisioning_payload.ProvisioningError, "inside the Maakeh"):
                self.build(Path(directory), qr_png=ROOT / "tools" / "never.png")

    @unittest.skipUnless(HAS_SEGNO, "segno is an optional operator dependency")
    def test_qr_png_encodes_the_exact_payload_bytes(self):
        import segno

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            image = root / "class-qr.png"
            summary = self.build(root, qr_png=image)
            self.assertTrue(image.read_bytes().startswith(b"\x89PNG\r\n\x1a\n"))
            self.assertIn(summary["qrReadback"], ("verified", "not-verified"))
            # Deterministic: the same payload bytes always give the same symbol.
            content = (root / "payload.json").read_bytes()
            again = root / "again.png"
            segno.make_qr(content, error="m", mode="byte", boost_error=False).save(
                str(again), kind="png", scale=8, border=4)
            self.assertEqual(again.read_bytes(), image.read_bytes())
            self.assertEqual(str(image.resolve()), summary["qrPng"])


class ProvisioningWifiPersistTest(unittest.TestCase):
    """The QR network also reaches the device owner (dg.wifi.*), so it outlives setup."""

    def build(self, directory: Path, **overrides: object) -> tuple[dict, dict]:
        output = directory / "payload.json"
        summary = provisioning_payload.create(_namespace(output, **overrides))
        return summary, json.loads(output.read_text(encoding="ascii"))

    def test_the_network_is_repeated_for_the_device_owner(self):
        with tempfile.TemporaryDirectory() as directory,                 mock.patch.dict(os.environ, {"DG_TEST_WIFI": "school-pass-1"}):
            summary, payload = self.build(
                Path(directory), wifi_ssid="School", wifi_security_type="WPA",
                wifi_password_env="DG_TEST_WIFI", wifi_hidden=True)
            self.assertEqual(
                {"dg.wifi.ssid": "School", "dg.wifi.type": "WPA", "dg.wifi.hidden": "true",
                 "dg.wifi.key": "school-pass-1"},
                {k: v for k, v in payload[ADMIN_EXTRAS].items() if k.startswith("dg.wifi.")})
            self.assertEqual("school-pass-1", payload[WIFI_PASSWORD])
            self.assertTrue(summary["wifiPasswordEmbedded"])
            self.assertTrue(summary["wifiPersisted"])
            # The summary that is printed never holds the passphrase.
            self.assertNotIn("school-pass-1", json.dumps(summary))

    def test_an_open_network_carries_no_key(self):
        with tempfile.TemporaryDirectory() as directory:
            summary, payload = self.build(Path(directory), wifi_ssid="Guest", wifi_security_type="NONE")
            self.assertEqual({"dg.wifi.ssid": "Guest", "dg.wifi.type": "NONE"}, payload[ADMIN_EXTRAS])
            self.assertFalse(summary["wifiPasswordEmbedded"])

    def test_setup_only_keeps_the_network_out_of_the_admin_extras(self):
        with tempfile.TemporaryDirectory() as directory,                 mock.patch.dict(os.environ, {"DG_TEST_WIFI": "school-pass-1"}):
            summary, payload = self.build(
                Path(directory), wifi_ssid="School", wifi_security_type="WPA",
                wifi_password_env="DG_TEST_WIFI", wifi_setup_only=True)
            self.assertNotIn(ADMIN_EXTRAS, payload)
            self.assertFalse(summary["wifiPersisted"])
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(provisioning_payload.ProvisioningError, "needs --wifi-ssid"):
                self.build(Path(directory), wifi_setup_only=True)

    def test_generic_admin_extras_cannot_set_the_network(self):
        for key in ("dg.wifi.ssid", "DG.WIFI.key", "dg.wifi.anything"):
            with self.assertRaisesRegex(provisioning_payload.ProvisioningError, "dg.wifi"):
                provisioning_payload.parse_admin_extras([f"{key}=x"])

    def test_a_passphrase_android_would_refuse_is_refused_here(self):
        for bad in ("סיסמה-ארוכה-מאוד", "tab	in-pass", "x" * 64):
            with self.assertRaisesRegex(provisioning_payload.ProvisioningError, "printable ASCII"):
                provisioning_payload.build_wifi_settings(
                    "School", "WPA", None, False, prompt=True, read_secret=lambda _, value=bad: value)
        settings = provisioning_payload.build_wifi_settings(
            "School", "WPA", None, False, prompt=True, read_secret=lambda _: "a" * 64)
        self.assertEqual("a" * 64, settings[WIFI_PASSWORD])


if __name__ == "__main__":
    unittest.main()
