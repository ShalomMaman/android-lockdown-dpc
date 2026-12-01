#!/usr/bin/env python3
"""`dg.py fleet`: fleet body, review, offline signature and upload, against a fake admin API.

The key set is made here with throwaway P-256 keys (as in test_fleet_admin), so no
contract fixture key, which fleet_admin refuses, is involved.
"""

import contextlib
import hashlib
import io
import json
import os
import secrets
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

import dg
import fleet_admin
from remote_contract import b64url, decode, parse_wire
from test_fleet_admin import openssl

TOKEN = "t0ken-" + "A" * 40  # scope fleet-upload, fleet test-fleet
READ_TOKEN = "read-" + "B" * 40
BOOTSTRAP_TOKEN = "boot-" + "C" * 40  # the server's all-fleet admin token
OTHER_FLEET_TOKEN = "other-" + "D" * 40  # fleet-upload for another fleet
SCOPES = {TOKEN: ("fleet-upload", "test-fleet"), READ_TOKEN: ("read", "test-fleet"),
          BOOTSTRAP_TOKEN: ("admin", None), OTHER_FLEET_TOKEN: ("fleet-upload", "other-fleet")}
UNLOCK_VARIABLE = "TEST_DG_FLEET_UNLOCK"
DOCUMENT = {
    "apps": {"mode": "BLOCK_SELECTED", "allowed": []},
    "systemControls": {"developer_options_and_adb": False},
    "systemUpdateWindow": "02:00-04:00",
}


class FakeAdminApi(ThreadingHTTPServer):
    """The relay's admin routes dg.py uses: it stores what it gets and never signs."""

    def __init__(self, device_id):
        super().__init__(("127.0.0.1", 0), FakeHandler)
        self.device_id = device_id
        self.requests = []
        self.policies = {}  # version -> envelope bytes
        self.report = None  # the device's last sync, as the server returns it
        self.upload_down = False

    @property
    def url(self):
        return f"http://127.0.0.1:{self.server_address[1]}"


class FakeHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        return

    def answer(self, status, body):
        raw = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        self.handle_api(b"")

    def do_POST(self):
        self.handle_api(self.rfile.read(int(self.headers["Content-Length"])))

    def handle_api(self, body):
        server = self.server
        server.requests.append((self.command, self.path, dict(self.headers), body))
        header = self.headers.get("Authorization", "")
        token = header[len("Bearer "):] if header.startswith("Bearer ") else ""
        if token not in SCOPES:
            return self.answer(401, {"code": "admin-unauthorized"})
        scope, fleet = SCOPES[token]
        device = server.device_id
        if self.command == "GET" and self.path == "/v1/admin/credentials/self":
            return self.answer(200, {"credentialId": "x", "fleetId": fleet, "scope": scope})
        if self.command == "POST" and self.path == "/v1/admin/documents/fleet-policy":
            if scope not in ("fleet-upload", "admin"):
                return self.answer(403, {"code": "scope-insufficient"})
            if server.upload_down:
                return self.answer(503, {"code": "server-unavailable"})
            if self.headers.get("Content-Type") != "application/json":
                return self.answer(415, {"code": "content-type-invalid"})
            document = parse_wire(decode(parse_wire(body)["payload"]))
            if document["fleetPolicyVersion"] <= max(server.policies, default=0):
                return self.answer(409, {"code": "doc-version-rollback"})
            server.policies[document["fleetPolicyVersion"]] = body
            return self.answer(201, {"fleetId": document["fleetId"], "type": "fleet-policy",
                                     "version": document["fleetPolicyVersion"]})
        if self.command == "GET" and self.path == f"/v1/admin/devices/{device}/policy":
            latest = None
            if server.policies:
                version = max(server.policies)
                latest = {"version": version, "keySetVersion": 1, "envelopeSha256": "0" * 64,
                          "document": parse_wire(decode(parse_wire(server.policies[version])["payload"]))}
            return self.answer(200, {"deviceId": device, "fleetId": "test-fleet",
                                     "reportedFleetPolicyVersion": None, "latest": latest})
        if self.command == "GET" and self.path == f"/v1/admin/devices/{device}":
            return self.answer(200, {"deviceId": device, "fleetId": "test-fleet", "lastSeen": 1_800_000_000,
                                     "lastSync": server.report, "filterStatus": {
                                         "summary": "filter-public", "profile": "standard",
                                         "familyDns": {"outcome": "APPLIED", "route": "public"},
                                         "privateDns": {"mode": "provider-hostname"},
                                         "homeFilter": {"status": "off"}, "filterPassErrors": []},
                                     "alerts": []})
        if self.command == "GET" and self.path == "/v1/admin/devices":
            other = "o" * 43  # another fleet's device: not part of this fleet's version
            return self.answer(200, {"devices": [{"deviceId": device, "fleetId": "test-fleet"},
                                                 {"deviceId": other, "fleetId": "other-fleet"}],
                                     "truncated": False})
        if self.command == "GET" and self.path.startswith("/v1/admin/devices/"):
            return self.answer(404, {"code": "device-unknown"})
        return self.answer(404, {"code": "route-unknown"})


class FleetPushTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.passphrase = secrets.token_urlsafe(32)
        environment = patch.dict(os.environ, {UNLOCK_VARIABLE: self.passphrase})
        environment.start()
        self.addCleanup(environment.stop)
        keys = self.directory / "keys"
        keys.mkdir()
        root, root_pub = self.make_key(keys, "root")
        policy, policy_pub = self.make_key(keys, "policy")
        _, server_pub = self.make_key(keys, "server")
        keyset = self.directory / "keyset.json"
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(0, fleet_admin.main([
                "keyset", "--fleet-id", "test-fleet", f"--private-key={root}",
                f"--key-passphrase-env={UNLOCK_VARIABLE}", f"--output={keyset}", "--key-set-version", "1",
                "--server-url", "https://127.0.0.1/fleet", f"--server-public-key={server_pub}",
                f"--policy-public-key={policy_pub}"]))
        # A device ID that is not a contract fixture key (fleet_admin refuses those).
        self.device_id = b64url(hashlib.sha256(secrets.token_bytes(32)).digest())
        self.server = FakeAdminApi(self.device_id)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.config = self.directory / "config" / "fleet.json"
        self.config.parent.mkdir()
        self.config.write_text(json.dumps({
            "serverUrl": self.server.url, "fleetId": "test-fleet", "privateKey": str(policy),
            "keyPassphraseEnv": UNLOCK_VARIABLE, "keyset": str(keyset), "rootPublicKey": str(root_pub),
            "keySetVersion": 1, "deviceIds": [self.device_id]}), encoding="utf-8")
        self.state = self.config.parent / "fleet-state.json"
        self.document = self.directory / "class.json"
        self.write_document(DOCUMENT)

    def make_key(self, folder, label):
        private, public = folder / f"{label}.pem", folder / f"{label}.pub"
        env = {**os.environ}
        openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-aes-256-cbc",
                "-pass", f"env:{UNLOCK_VARIABLE}", "-out", private, env=env)
        openssl("pkey", "-in", private, "-passin", f"env:{UNLOCK_VARIABLE}", "-pubout", "-out", public, env=env)
        return private, public

    def write_document(self, document):
        self.document.write_text(json.dumps(document, ensure_ascii=False), encoding="utf-8")

    def run_dg(self, *args, token=TOKEN, answer=True, status=0, config=None, untrusted=True, typed=True):
        """No enrolment records here, so a push signs for one untrusted device unless untrusted=False."""
        out, err = io.StringIO(), io.StringIO()
        asked = []
        self.counted = []

        def confirm(question):
            asked.append(question)
            return answer

        def confirm_count(count):
            self.counted.append(count)
            return typed

        extra = ["--allow-untrusted"] if args[0] == "push" and untrusted else []
        with patch("dg.read_token", return_value=token), patch("dg.confirm", confirm), \
                patch("dg.confirm_count", confirm_count), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = dg.main(["fleet", *args, *extra, "--config", str(config or self.config),
                            "--state", str(self.state)])
        text = out.getvalue() + err.getvalue()
        for secret in (*SCOPES, self.passphrase):
            self.assertNotIn(secret, text)
        self.assertEqual(status, code, text)
        return text, asked

    def no_devices(self):
        """A fleet.json without deviceIds: status then lists the devices the token sees."""
        config = json.loads(self.config.read_text(encoding="utf-8"))
        del config["deviceIds"]
        path = self.directory / "status-fleet.json"
        path.write_text(json.dumps(config), encoding="utf-8")
        return path

    def saved_state(self):
        return json.loads(self.state.read_text(encoding="utf-8"))["fleets"]["test-fleet"]

    def uploads(self):
        return [request for request in self.server.requests if request[0] == "POST"]

    def assert_no_secret_on_disk(self):
        for path in self.config.parent.rglob("*"):
            if path.is_file():
                raw = path.read_bytes()
                self.assertNotIn(TOKEN.encode(), raw)
                self.assertNotIn(self.passphrase.encode(), raw)

    def test_push_reviews_signs_and_uploads_then_diffs_the_next_version(self):
        text, asked = self.run_dg("push", str(self.document))
        self.assertIn("left out: systemUpdateWindow", text)
        self.assertIn("Policy fields:", text)
        self.assertIn("/policy/systemControls/developer_options_and_adb: (absent) -> false", text)
        self.assertEqual(["Sign version 1 and upload it?"], asked)
        self.assertIn("Uploaded fleet policy version 1", text)
        (method, path, headers, body), = self.uploads()
        self.assertEqual(headers["Authorization"], f"Bearer {TOKEN}")
        self.assertEqual(headers["Content-Type"], "application/json")
        entry = self.saved_state()
        self.assertEqual({"version": 1, "uploaded": True}, {k: entry[k] for k in ("version", "uploaded")})
        envelope = Path(entry["envelope"])
        self.assertEqual(envelope.read_bytes(), body)
        document = dg.signed_policy(envelope)
        self.assertEqual(document["deviceIds"], [self.device_id])
        self.assertEqual(document["policy"]["managementMode"], "REMOTE")
        self.assertNotIn("systemUpdateWindow", document["policy"])

        self.write_document({**DOCUMENT, "systemControls": {"developer_options_and_adb": False,
                                                            "app_stores_and_installers": False}})
        text, asked = self.run_dg("push", str(self.document))
        self.assertIn("Field changes from version 1:", text)
        self.assertIn("/policy/systemControls/app_stores_and_installers: (absent) -> false", text)
        self.assertEqual(["Sign version 2 and upload it?"], asked)
        self.assertEqual(sorted(self.server.policies), [1, 2])
        self.assertEqual(2, self.saved_state()["version"])
        self.assert_no_secret_on_disk()

    def test_a_declined_review_signs_and_uploads_nothing(self):
        text, _ = self.run_dg("push", str(self.document), answer=False, status=1)
        self.assertIn("Nothing was signed or uploaded.", text)
        self.assertEqual([], self.uploads())
        self.assertFalse(self.state.exists())
        self.assertFalse((self.config.parent / "fleet-policies").exists())

    def test_without_a_terminal_push_needs_yes(self):
        with patch("sys.stdin", io.StringIO()), patch("dg.read_token", return_value=TOKEN), \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()) as err:
            code = dg.main(["fleet", "push", str(self.document), "--allow-untrusted", "--config", str(self.config),
                            "--state", str(self.state)])
        self.assertEqual(2, code)
        self.assertIn("--yes", err.getvalue())
        self.assertEqual([], self.uploads())
        text, asked = self.run_dg("push", str(self.document), "--yes")
        self.assertEqual([], asked)
        self.assertEqual([1], self.counted)  # --yes never answers the untrusted count
        self.assertEqual([1], sorted(self.server.policies))

    def test_a_read_token_is_refused_before_anything_is_signed(self):
        text, asked = self.run_dg("push", str(self.document), token=READ_TOKEN, status=2)
        self.assertIn("has scope read", text)
        self.assertIn("issue-credential", text)
        self.assertEqual([], asked)
        self.assertFalse(self.state.exists())

    def test_a_failed_upload_keeps_the_envelope_for_dg_fleet_upload(self):
        self.server.upload_down = True
        text, _ = self.run_dg("push", str(self.document), status=2)
        self.assertIn("HTTP 503 server-unavailable", text)
        self.server.upload_down = False
        entry = self.saved_state()
        self.assertEqual((1, False), (entry["version"], entry["uploaded"]))
        text, _ = self.run_dg("upload", entry["envelope"])
        self.assertIn("Uploaded fleet policy version 1", text)
        self.assertTrue(self.saved_state()["uploaded"])
        # A version the server already holds is refused there, and the code is shown.
        text, _ = self.run_dg("upload", entry["envelope"], status=2)
        self.assertIn("HTTP 409 doc-version-rollback", text)

    def test_a_server_ahead_of_the_state_file_moves_the_version_on(self):
        self.run_dg("push", str(self.document))
        self.state.unlink()
        text, asked = self.run_dg("push", str(self.document))
        self.assertEqual(["Sign version 2 and upload it?"], asked)
        self.run_dg("push", str(self.document), "--version", "2", status=2)

    def test_a_wrong_token_is_reported_without_signing(self):
        text, asked = self.run_dg("push", str(self.document), token="w" * 40, status=2)
        self.assertIn("HTTP 401 admin-unauthorized", text)
        self.assertNotIn("w" * 40, text)
        self.assertEqual([], asked)
        self.assertFalse(self.state.exists())

    def test_fixture_device_ids_are_refused_before_review(self):
        fixture = sorted(fleet_admin.FIXTURE_KEY_IDS)[0]
        text, asked = self.run_dg("push", str(self.document), f"--device-id={fixture}", status=2)
        self.assertIn("fixture", text)
        self.assertEqual([], asked)
        self.assertEqual([], self.uploads())

    def test_warnings_come_before_the_question(self):
        self.write_document({**DOCUMENT, "kiosk": {"mode": "SINGLE_SITE", "siteUrl": "https://kiosk.example.org/"}})
        text, asked = self.run_dg("push", str(self.document), answer=False, status=1)
        self.assertIn("KIOSK NEEDS A RECOVERY CODE", text)
        self.assertIn("1 UNTRUSTED DEVICE(S)", text)
        self.assertEqual(1, len(asked))
        self.assertEqual([], self.counted)

    def test_untrusted_targets_need_the_flag_a_typed_count_and_leave_an_audit_entry(self):
        text, asked = self.run_dg("push", str(self.document), untrusted=False, status=2)
        self.assertIn("no verified enrolment record", text)
        self.assertIn("--allow-untrusted", text)
        self.assertEqual([], asked)
        self.assertFalse(self.state.exists())
        # A wrong number signs nothing, --yes included.
        text, _ = self.run_dg("push", str(self.document), "--yes", typed=False, status=1)
        self.assertIn("did not match", text)
        self.assertEqual([1], self.counted)
        self.assertFalse(self.state.exists())
        self.assertEqual([], self.uploads())
        # Without a terminal the count cannot be typed, so --yes cannot stand in for it.
        with patch("sys.stdin", io.StringIO()), patch("dg.read_token", return_value=TOKEN), \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()) as err:
            code = dg.main(["fleet", "push", str(self.document), "--yes", "--allow-untrusted",
                            "--config", str(self.config), "--state", str(self.state)])
        self.assertEqual(2, code)
        self.assertIn("needs a terminal", err.getvalue())
        text, _ = self.run_dg("push", str(self.document))
        self.assertIn("UNTRUSTED", text)
        audit = json.loads(self.state.read_text(encoding="utf-8"))["audit"]
        self.assertEqual(1, len(audit))
        self.assertEqual({k: audit[0][k] for k in ("event", "fleetId", "fleetPolicyVersion", "untrustedDevices")},
                         {"event": "allow-untrusted", "fleetId": "test-fleet", "fleetPolicyVersion": 1,
                          "untrustedDevices": 1})
        self.assertRegex(audit[0]["at"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        self.assertIn("--allow-untrusted used for", dg.signed_policy(Path(self.saved_state()["envelope"]))["auditNote"])
        config = json.loads(self.config.read_text(encoding="utf-8"))
        self.config.write_text(json.dumps({**config, "allowUntrusted": True}), encoding="utf-8")
        text, _ = self.run_dg("push", str(self.document), status=2)
        self.assertIn("allowUntrusted is not a fleet.json setting", text)

    def test_the_bootstrap_token_needs_bootstrap_and_a_token_must_match_the_fleet(self):
        for command in (("push", str(self.document)), ("status",)):
            with self.subTest(command=command[0]):
                text, asked = self.run_dg(*command, token=BOOTSTRAP_TOKEN, status=2)
                self.assertIn("all-fleet bootstrap token", text)
                self.assertIn("--bootstrap", text)
                self.assertIn("issue-credential --db", text)
                self.assertIn("אסימון", text)
                self.assertEqual([], asked)
        self.assertEqual([], self.uploads())
        text, _ = self.run_dg("push", str(self.document), "--bootstrap", token=BOOTSTRAP_TOKEN)
        self.assertIn("Uploaded fleet policy version 1", text)
        text, _ = self.run_dg("push", str(self.document), token=OTHER_FLEET_TOKEN, status=2)
        self.assertIn("is for fleet other-fleet", text)
        text, _ = self.run_dg("upload", self.saved_state()["envelope"], token=OTHER_FLEET_TOKEN, status=2)
        self.assertIn("is for fleet other-fleet", text)

    def test_an_unknown_tablet_is_refused_with_an_enrol_first_hint(self):
        stranger = b64url(hashlib.sha256(b"not enrolled").digest())
        text, asked = self.run_dg("push", str(self.document), f"--device-id={stranger}", status=2)
        self.assertIn(f"does not know tablet {stranger}", text)
        self.assertIn("must be enrolled first", text)
        self.assertIn("dg.py fleet status", text)
        self.assertIn("צריך להירשם", text)
        self.assertEqual([], asked)
        text, _ = self.run_dg("status", stranger, status=2)
        self.assertIn("must be enrolled first", text)

    def test_status_shows_the_verified_generation_and_filter_status(self):
        self.run_dg("push", str(self.document))
        self.server.report = {"fleetPolicyVersion": 1, "keySetVersion": 1, "verifiedGeneration": {
            "fleetPolicyVersion": 1, "committedSha256": "a" * 64, "overrides": [], "verifiedSha256": "b" * 64}}
        text, _ = self.run_dg("status", config=self.no_devices(), token=READ_TOKEN)
        self.assertIn(f"device {self.device_id} (fleet test-fleet)", text)
        self.assertIn("verified generation: policy version 1, verified " + "b" * 64, text)
        self.assertIn("applied: yes, verified on the device", text)
        self.assertIn("filterStatus: filter-public", text)
        self.assertIn("last seen: 2027-01-15", text)
        self.server.report = {"fleetPolicyVersion": "baseline\x1b[2J"}
        text, _ = self.run_dg("status", self.device_id, token=READ_TOKEN)
        self.assertIn("reported policy: version baseline?[2J", text)
        self.assertIn("verified generation: none reported", text)


class FleetSettingsTest(unittest.TestCase):
    def test_config_holds_no_secret_and_urls_are_checked(self):
        with tempfile.TemporaryDirectory() as folder:
            config = Path(folder) / "fleet.json"
            config.write_text(json.dumps({"fleetId": "f", "token": "x" * 40}), encoding="utf-8")
            with self.assertRaisesRegex(dg.DgError, "unknown key token"):
                dg.load_fleet_config(config, True)
            config.write_text(json.dumps({"keySetVersion": "1"}), encoding="utf-8")
            with self.assertRaisesRegex(dg.DgError, "wrong type"):
                dg.load_fleet_config(config, True)
            self.assertEqual({}, dg.load_fleet_config(Path(folder) / "absent.json", False))
        self.assertEqual("https://admin.example.invalid:8443", dg.server_base("https://admin.example.invalid:8443/"))
        self.assertEqual("http://127.0.0.1:8766", dg.server_base("http://127.0.0.1:8766"))
        for url in ("http://admin.example.invalid", "https://admin.example.invalid/v1",
                    "https://user:pw@admin.example.invalid", "ftp://admin.example.invalid", "https://h:99999"):
            with self.subTest(url=url), self.assertRaises(dg.DgError):
                dg.server_base(url)

    def test_the_token_comes_from_the_store_or_the_linux_environment(self):
        with patch.dict(os.environ, {"DG_FLEET_ADMIN_TOKEN": TOKEN}):
            self.assertEqual(TOKEN, dg.read_token(dg.FLEET_TOKEN_NAME, platform="linux"))
        with patch.dict(os.environ, {"DG_FLEET_ADMIN_TOKEN": "short"}), \
                self.assertRaisesRegex(dg.DgError, "URL-safe token") as caught:
            dg.read_token(dg.FLEET_TOKEN_NAME, platform="linux")
        self.assertNotIn("short", str(caught.exception))
        with patch.dict(os.environ, {}, clear=True), self.assertRaisesRegex(dg.DgError, "set-token"):
            dg.read_token(dg.FLEET_TOKEN_NAME, platform="linux")

    def test_the_server_object_never_shows_its_token(self):
        server = dg.FleetServer("https://admin.example.invalid", TOKEN, dg.FLEET_TOKEN_NAME)
        self.assertNotIn(TOKEN, repr(server))
        self.assertNotIn(TOKEN, str(vars(server).get("base")))

    def test_config_folder_is_outside_the_checkout(self):
        self.assertEqual(Path("C:/Users/x/AppData/Roaming/DeviceGuard"),
                         dg.config_dir("win32", {"APPDATA": "C:/Users/x/AppData/Roaming"}))
        self.assertEqual(Path("/home/x/.config/DeviceGuard"),
                         dg.config_dir("linux", {"XDG_CONFIG_HOME": "/home/x/.config"}))


if __name__ == "__main__":
    unittest.main()
