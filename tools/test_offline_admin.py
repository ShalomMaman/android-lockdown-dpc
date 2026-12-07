"""Offline administrator code: the contract vector and `fleet_admin.py admin-code` round trips.

The ECDH here is an independent pure-Python P-256 implementation, so the tool's
OpenSSL derivation and the device's (Kotlin) derivation are both checked against
something they do not share.
"""

import contextlib
import hashlib
import io
import json
import os
import re
import secrets
import subprocess
import tempfile
import unittest
from pathlib import Path

import fleet_admin
from remote_contract import CONTRACT, PROTOCOL, b64url, decode

VECTOR = json.loads((CONTRACT / "vectors" / "offline-admin.json").read_text(encoding="utf-8"))

P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
G = (0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
     0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5)
SPKI_PREFIX = decode("MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE")


def add(p, q):
    if p is None:
        return q
    if q is None:
        return p
    if p[0] == q[0] and (p[1] + q[1]) % P == 0:
        return None
    if p == q:
        slope = (3 * p[0] * p[0] - 3) * pow(2 * p[1], -1, P) % P
    else:
        slope = (q[1] - p[1]) * pow(q[0] - p[0], -1, P) % P
    x = (slope * slope - p[0] - q[0]) % P
    return x, (slope * (p[0] - x) - p[1]) % P


def multiply(scalar, point):
    result = None
    while scalar:
        if scalar & 1:
            result = add(result, point)
        point = add(point, point)
        scalar >>= 1
    return result


def point_of(spki: str):
    raw = decode(spki)
    assert raw[:len(SPKI_PREFIX)] == SPKI_PREFIX
    body = raw[len(SPKI_PREFIX):]
    return int.from_bytes(body[:32], "big"), int.from_bytes(body[32:], "big")


def challenge_for(x: bytes, fleet: str, device: str) -> str:
    body = x + fleet_admin.admin_device_tag(fleet, device)
    return fleet_admin.crockford_encode(body + hashlib.sha256(body).digest()[:1])


class VectorTest(unittest.TestCase):
    def test_protocol_constants(self):
        spec = PROTOCOL["offlineAdmin"]
        self.assertEqual("dg-offline-admin/1", spec["domain"])
        self.assertEqual("active-keyset-offlineAdminKey", spec["deviceKey"])
        self.assertTrue(spec["keyRequired"])
        self.assertEqual("kiosk", spec["defaultScope"])
        self.assertEqual(56, spec["challenge"]["characters"])
        self.assertEqual(20, spec["code"]["characters"])
        self.assertEqual({"kiosk": 1, "wifi": 2, "settings": 4}, spec["scopes"])
        self.assertEqual(32, len(set(spec["alphabet"])))
        self.assertTrue(spec["window"]["exactAlarmRequiredBeforeOpen"])

    def test_protocol_lists_exactly_the_device_refusals(self):
        engine = (CONTRACT.parent.parent / "app" / "src" / "main" / "java" / "com" / "example" / "lockdowndpc" /
                  "remote" / "RemoteEngine.kt").read_text(encoding="utf-8")
        codes = set(re.findall(r'RemoteFailure\("(offline-admin-[a-z-]+)"\)', engine))
        self.assertIn("offline-admin-exact-alarm-unavailable", codes)
        self.assertEqual(codes, set(PROTOCOL["offlineAdmin"]["refusals"]))

    def test_challenge_and_codes(self):
        binding = VECTOR["binding"]
        fleet, device = binding["fleetId"], binding["deviceId"]
        scalar = int(VECTOR["ephemeral"]["scalarHex"], 16)
        x = decode(VECTOR["ephemeral"]["x"])
        self.assertEqual(multiply(scalar, G)[0].to_bytes(32, "big"), x)
        self.assertEqual(VECTOR["challenge"], challenge_for(x, fleet, device))
        self.assertEqual(x, fleet_admin.admin_challenge_x(VECTOR["challenge"], fleet, device))
        shared = multiply(scalar, point_of(VECTOR["adminKeySpki"]))[0].to_bytes(32, "big")
        self.assertEqual(VECTOR["sharedSha256"], hashlib.sha256(shared).hexdigest())
        for case in VECTOR["codes"]:
            bits = fleet_admin.admin_scopes(case["scopes"])
            self.assertEqual(case["code"], fleet_admin.admin_code(
                shared, fleet, device, VECTOR["adminKeySpki"], x, bits, case["minutes"]))
            self.assertEqual(20, len(case["code"]))

    def test_challenge_checks(self):
        binding = VECTOR["binding"]
        fleet, device = binding["fleetId"], binding["deviceId"]
        grouped = " ".join(VECTOR["challenge"][at:at + 4] for at in range(0, 56, 4)).lower()
        self.assertEqual(decode(VECTOR["ephemeral"]["x"]), fleet_admin.admin_challenge_x(grouped, fleet, device))
        typo = VECTOR["challenge"][:10] + ("1" if VECTOR["challenge"][10] != "1" else "2") + VECTOR["challenge"][11:]
        with self.assertRaisesRegex(fleet_admin.FleetError, "typing error|another device"):
            fleet_admin.admin_challenge_x(typo, fleet, device)
        other = b64url(hashlib.sha256(b"another device").digest())
        with self.assertRaisesRegex(fleet_admin.FleetError, "another device or fleet"):
            fleet_admin.admin_challenge_x(VECTOR["challenge"], fleet, other)
        with self.assertRaisesRegex(fleet_admin.FleetError, "56 characters"):
            fleet_admin.admin_challenge_x(VECTOR["challenge"][:-1], fleet, device)

    def test_off_curve_challenge_is_refused(self):
        fleet, device = "fleet", b64url(hashlib.sha256(b"device").digest())
        value = 5
        while True:
            rhs = (pow(value, 3, P) - 3 * value + fleet_admin.P256_B) % P
            if pow(rhs, (P - 1) // 2, P) != 1:
                break
            value += 1
        with self.assertRaisesRegex(fleet_admin.FleetError, "not a valid device challenge"):
            fleet_admin.admin_challenge_x(challenge_for(value.to_bytes(32, "big"), fleet, device), fleet, device)

    def test_crockford_reads_look_alikes(self):
        self.assertEqual("0110", fleet_admin.crockford_normalize("o-I l0"))
        self.assertEqual(b"\x01\x02", fleet_admin.crockford_decode(fleet_admin.crockford_encode(b"\x01\x02"), 2))

    def test_scopes(self):
        self.assertEqual(1, fleet_admin.admin_scopes(None))
        self.assertEqual(2, fleet_admin.admin_scopes(["wifi", "wifi"]))
        with self.assertRaises(fleet_admin.FleetError):
            fleet_admin.admin_scopes(["adb"])


@unittest.skipUnless(subprocess.run(["openssl", "version"], capture_output=True).returncode == 0, "needs OpenSSL")
class CommandTest(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.root = Path(self.directory.name)
        self.key = self.root / "admin.pem"
        subprocess.run(["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256",
                        "-out", str(self.key)], check=True, capture_output=True)
        if os.name != "nt":
            self.key.chmod(0o600)
        der = subprocess.run(["openssl", "pkey", "-in", str(self.key), "-pubout", "-outform", "DER"],
                             check=True, capture_output=True).stdout
        self.spki = b64url(der)
        self.fleet = "fleet-test"
        self.device = b64url(hashlib.sha256(b"test device").digest())
        self.scalar = secrets.randbelow(N - 1) + 1
        self.x = multiply(self.scalar, G)[0].to_bytes(32, "big")
        self.challenge = challenge_for(self.x, self.fleet, self.device)

    def tearDown(self):
        self.directory.cleanup()

    def run_tool(self, *extra, challenge=None):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = fleet_admin.main(["admin-code", "--offline-admin-private-key", str(self.key), "--fleet-id", self.fleet,
                                       "--device-id", self.device, "--challenge", challenge or self.challenge,
                                       *extra])
        return status, out.getvalue(), err.getvalue()

    def expected(self, bits, minutes):
        shared = multiply(self.scalar, point_of(self.spki))[0].to_bytes(32, "big")
        return fleet_admin.admin_code(shared, self.fleet, self.device, self.spki, self.x, bits, minutes)

    def test_default_code_matches_independent_ecdh(self):
        status, out, err = self.run_tool()
        self.assertEqual(0, status, err)
        printed = out.strip()
        self.assertRegex(printed, r"^([0-9A-Z]{4} ){4}[0-9A-Z]{4}$")
        self.assertEqual(self.expected(1, 30), printed.replace(" ", ""))
        self.assertIn("30 minute(s): kiosk.", err)
        # Only the code reaches stdout; nothing derived from the shared secret is printed.
        self.assertEqual(1, len(out.splitlines()))

    def test_chosen_scope_and_minutes(self):
        status, out, err = self.run_tool("--scope", "wifi", "--minutes", "10")
        self.assertEqual(0, status, err)
        self.assertEqual(self.expected(2, 10), out.strip().replace(" ", ""))

    def test_refusals(self):
        for extra, message in ((("--minutes", "61"), "--minutes must be 1 to 60"),
                               (("--minutes", "0"), "--minutes must be 1 to 60")):
            status, _, err = self.run_tool(*extra)
            self.assertEqual(2, status)
            self.assertIn(message, err)
        status, out, err = self.run_tool(challenge=self.challenge[:-1])
        self.assertEqual((2, ""), (status, out))
        self.assertIn("56 characters", err)

    def test_wrong_passphrase_is_refused_without_echo(self):
        protected = self.root / "protected.pem"
        os.environ["DG_TEST_ADMIN_PASS"] = "correct horse"
        try:
            subprocess.run(["openssl", "pkey", "-in", str(self.key), "-aes-256-cbc", "-passout",
                            "env:DG_TEST_ADMIN_PASS", "-out", str(protected)], check=True, capture_output=True)
            if os.name != "nt":
                protected.chmod(0o600)
            self.key = protected
            status, out, err = self.run_tool("--key-passphrase-env", "DG_TEST_ADMIN_PASS")
            self.assertEqual(0, status, err)
            self.assertEqual(self.expected(1, 30), out.strip().replace(" ", ""))
            os.environ["DG_TEST_ADMIN_PASS"] = "wrong"
            status, out, err = self.run_tool("--key-passphrase-env", "DG_TEST_ADMIN_PASS")
            self.assertEqual((2, ""), (status, out))
            self.assertNotIn("correct horse", err)
        finally:
            del os.environ["DG_TEST_ADMIN_PASS"]

    def test_key_inside_checkout_is_refused(self):
        self.key = CONTRACT / "protocol.json"
        status, _, err = self.run_tool()
        self.assertEqual(2, status)
        self.assertIn("outside the checkout", err)

    @unittest.skipIf(os.name == "nt", "POSIX file permissions")
    def test_private_key_with_group_or_other_access_is_refused(self):
        for mode in (0o640, 0o604):
            with self.subTest(mode=oct(mode)):
                self.key.chmod(mode)
                status, out, err = self.run_tool()
                self.assertEqual((2, ""), (status, out))
                self.assertIn("deny all group and other access", err)


if __name__ == "__main__":
    unittest.main()
