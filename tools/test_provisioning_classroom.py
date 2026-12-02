#!/usr/bin/env python3
"""The classroom switches in the provisioning QR: dg.class.* admin extras."""

import json
import tempfile
import unittest
import unittest.mock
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

    def test_names_must_have_one_to_forty_code_points(self) -> None:
        self.assertEqual("📚" * 40, provisioning_payload.device_name("📚" * 40))
        for bad in ("x" * 41, "   "):
            with self.subTest(bad=bad), self.assertRaises(provisioning_payload.ProvisioningError):
                provisioning_payload.device_name(bad)

    def test_controls_and_direction_characters_are_refused(self) -> None:
        for bad in ("a\nb", "a\u202eb", "a\u2066b", "a\u200fb", "a\x00b",
                    "\t", "a\t", "\u0085a", "\u2028a", "a\u2029"):
            with self.subTest(bad=bad), self.assertRaisesRegex(
                    provisioning_payload.ProvisioningError, "forbidden character"):
                provisioning_payload.device_name(bad)

    def test_forbidden_code_points_are_refused_alone_and_inside_names(self) -> None:
        for point in (
            0x200B, *range(0x2060, 0x2065), *range(0x206A, 0x2070),
            0x00AD, 0x180E, 0xE0001, 0xE007F, 0x115F, 0x1160, 0x3164, 0xFFA0,
            0xD800, 0xDC00, 0x0378, 0xE000, 0xF0000,
        ):
            for bad in (chr(point), f"Tablet {chr(point)} 5"):
                with self.subTest(bad=bad), self.assertRaisesRegex(
                        provisioning_payload.ProvisioningError, "forbidden character"):
                    provisioning_payload.device_name(bad)
        # A Python string may contain two surrogate code points instead of one emoji scalar.
        with self.assertRaisesRegex(provisioning_payload.ProvisioningError, "forbidden character"):
            provisioning_payload.device_name("\ud83d\udc69")

    def test_visible_names_and_joiners_are_accepted(self) -> None:
        for name in (NAME, "Class 3 tablet 5", "👩\u200d💻", "می\u200cروم", "🫨"):
            with self.subTest(name=name):
                self.assertEqual(name, provisioning_payload.device_name(f"\u00a0 {name}\u3000"))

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


def _remote_namespace(**overrides: object):
    from test_provisioning_payload import _remote_options
    return _namespace(**_remote_options(), enrolment_ticket_env="DG_TEST_TICKET", **overrides)


class SessionResetTest(unittest.TestCase):
    def test_mode_and_time_travel_as_admin_extras(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "payload.json"
            provisioning_payload.create(_namespace(
                output=output, session_reset="nightly", session_reset_time="03:15"))
            bundle = json.loads(output.read_bytes())[BUNDLE]
            self.assertEqual("nightly", bundle["dg.class.reset"])
            self.assertEqual("03:15", bundle["dg.class.reset.time"])

    def test_without_options_the_device_default_applies(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "payload.json"
            provisioning_payload.create(_namespace(output=output))
            self.assertNotIn(BUNDLE, json.loads(output.read_bytes()))

    def test_malformed_values_are_refused(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "payload.json"
            for options in ({"session_reset": "weekly"}, {"session_reset_time": "2:30"},
                            {"session_reset_time": "24:00"}):
                with self.subTest(options=options), self.assertRaises(provisioning_payload.ProvisioningError):
                    provisioning_payload.create(_namespace(output=output, **options))

    def test_local_only_switches_are_refused_with_remote_enrolment(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "payload.json"
            with unittest.mock.patch.dict("os.environ", {"DG_TEST_TICKET": "A" * 32}), \
                    self.assertRaisesRegex(provisioning_payload.ProvisioningError, "local provisioning only"):
                provisioning_payload.create(_remote_namespace(output=output, session_reset="off"))


class SchoolHoursTest(unittest.TestCase):
    def test_day_ranges_and_lists_normalize_to_the_device_form(self) -> None:
        self.assertEqual("sun,mon,tue,wed,thu,fri 07:30-16:00",
                         provisioning_payload.school_hours("sun-fri 07:30-16:00"))
        self.assertEqual("sun,tue,wed,fri 08:00-13:00",
                         provisioning_payload.school_hours(" FRI,sun,tue-wed  08:00-13:00 "))
        self.assertEqual("off", provisioning_payload.school_hours("off"))

    def test_malformed_hours_are_refused(self) -> None:
        for bad in ("sun-fri", "sun-fri 16:00-07:30", "sun-fri 07:30-07:30", "fri-sun 07:30-16:00",
                    "sun,sun 07:30-16:00", "sunday 07:30-16:00", "sun-fri 7:30-16:00"):
            with self.subTest(bad=bad), self.assertRaises(provisioning_payload.ProvisioningError):
                provisioning_payload.school_hours(bad)

    def test_hours_and_zone_travel_as_admin_extras(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "payload.json"
            provisioning_payload.create(_namespace(
                output=output, school_hours="sun-thu 08:00-14:30", school_hours_zone="Asia/Jerusalem"))
            bundle = json.loads(output.read_bytes())[BUNDLE]
            self.assertEqual("sun,mon,tue,wed,thu 08:00-14:30", bundle["dg.class.hours"])
            self.assertEqual("Asia/Jerusalem", bundle["dg.class.hours.zone"])
            with self.assertRaises(provisioning_payload.ProvisioningError):
                provisioning_payload.create(_namespace(output=output, force=True, school_hours_zone="Jerusalem"))


class UpdateRingTest(unittest.TestCase):
    def test_ring_and_delay_travel_as_admin_extras(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "payload.json"
            provisioning_payload.create(_namespace(output=output, update_ring="general", update_delay_hours=48))
            bundle = json.loads(output.read_bytes())[BUNDLE]
            self.assertEqual("general", bundle["dg.class.update.ring"])
            self.assertEqual("48", bundle["dg.class.update.delay"])

    def test_out_of_range_values_are_refused(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "payload.json"
            for options in ({"update_ring": "beta"}, {"update_delay_hours": -1},
                            {"update_delay_hours": 337}):
                with self.subTest(options=options), self.assertRaises(provisioning_payload.ProvisioningError):
                    provisioning_payload.create(_namespace(output=output, **options))


if __name__ == "__main__":
    unittest.main()
