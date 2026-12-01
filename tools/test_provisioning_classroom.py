#!/usr/bin/env python3
"""The classroom switches in the provisioning QR: dg.class.* admin extras."""

import json
import tempfile
import unittest
from pathlib import Path

import provisioning_payload
from test_provisioning_payload import _namespace

BUNDLE = provisioning_payload.EXTRA_ADMIN_EXTRAS_BUNDLE
NAME = "כיתה ג' – טאבלט 5"


class DeviceNameTest(unittest.TestCase):
    def test_a_single_payload_carries_the_stripped_name(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "payload.json"
            summary = provisioning_payload.create(_namespace(output=output, device_name=f"  {NAME} "))
            payload = json.loads(output.read_bytes())
            self.assertEqual(NAME, payload[BUNDLE]["dg.class.name"])
            self.assertEqual(NAME, summary["deviceName"])
            # The QR bytes stay ASCII: Hebrew travels as JSON escapes.
            output.read_bytes().decode("ascii")

    def test_names_longer_than_forty_or_with_direction_controls_are_refused(self) -> None:
        self.assertEqual("x" * 40, provisioning_payload.device_name("x" * 40))
        for bad in ("x" * 41, "   ", "a‮b", "a\nb", "a⁦b"):
            with self.subTest(bad=bad), self.assertRaises(provisioning_payload.ProvisioningError):
                provisioning_payload.device_name(bad)

    def test_admin_extras_cannot_smuggle_classroom_keys(self) -> None:
        with self.assertRaisesRegex(provisioning_payload.ProvisioningError, "dg.class"):
            provisioning_payload.parse_admin_extras(["dg.class.name=x"])

    def test_a_local_batch_writes_one_named_payload_per_tablet(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "class-3"
            summary = provisioning_payload.create(
                _namespace(output=output, name_prefix="Class 3 tablet ", count=3))
            names = [json.loads((output / f"payload-{n}.json").read_bytes())[BUNDLE]["dg.class.name"]
                     for n in (1, 2, 3)]
            self.assertEqual(["Class 3 tablet 1", "Class 3 tablet 2", "Class 3 tablet 3"], names)
            self.assertEqual(names, [entry["deviceName"] for entry in summary["payloads"]])
            self.assertEqual(["payload-1.json", "payload-2.json", "payload-3.json"],
                             sorted(path.name for path in output.iterdir()))

    def test_batch_options_are_consistent(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "batch"
            cases = (
                ({"count": 3}, "--count needs --name-prefix"),
                ({"name_prefix": "T"}, "--name-prefix needs --count"),
                ({"name_prefix": "T", "count": 1}, "between 2 and"),
                ({"name_prefix": "x" * 39, "count": 10}, "at most 40"),
                ({"name_prefix": "T", "count": 3, "force": True}, "new --output directory"),
            )
            for options, message in cases:
                with self.subTest(options=options), \
                        self.assertRaisesRegex(provisioning_payload.ProvisioningError, message):
                    provisioning_payload.create(_namespace(output=output, **options))
            self.assertFalse(output.exists())

    def test_an_existing_batch_directory_is_never_reused(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "batch"
            output.mkdir()
            with self.assertRaisesRegex(provisioning_payload.ProvisioningError, "already exists"):
                provisioning_payload.create(_namespace(output=output, name_prefix="T", count=2))


if __name__ == "__main__":
    unittest.main()
