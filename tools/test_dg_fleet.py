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
from types import SimpleNamespace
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
ACCESS_ID = "0123456789abcdef0123456789abcdef.access"
ACCESS_SECRET = "f" * 64
UNLOCK_VARIABLE = "TEST_DG_FLEET_UNLOCK"
DOCUMENT = {
    "apps": {"mode": "BLOCK_SELECTED", "allowed": []},
    "systemControls": {"developer_options_and_adb": False},
    "systemUpdateWindow": "02:00-04:00",
}


class FakeAdminState:
    def __init__(self, device_id):
        self.device_id = device_id
        self.additional_devices = []
        self.requests = []
        self.policies = {}  # version -> envelope bytes
        self.report = None  # the device's last sync, as the server returns it
        self.upload_down = False
        self.policy_metadata_only = False
        self.omit_policy_digest = False


class FakeAdminApi(FakeAdminState, ThreadingHTTPServer):
    """The relay's admin routes dg.py uses: it stores what it gets and never signs."""

    def __init__(self, device_id):
        FakeAdminState.__init__(self, device_id)
        ThreadingHTTPServer.__init__(self, ("127.0.0.1", 0), FakeHandler)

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
        for target in (device, *server.additional_devices):
            if self.command == "GET" and self.path == f"/v1/admin/devices/{target}/policy":
                latest = None
                for version in sorted(server.policies, reverse=True):
                    envelope = server.policies[version]
                    document = parse_wire(decode(parse_wire(envelope)["payload"]))
                    if target in document["deviceIds"]:
                        latest = {"version": version, "keySetVersion": document["keySetVersion"]}
                        if not server.omit_policy_digest:
                            latest["envelopeSha256"] = hashlib.sha256(envelope).hexdigest()
                        if not server.policy_metadata_only:
                            latest["document"] = document
                        break
                return self.answer(200, {"deviceId": target, "fleetId": "test-fleet",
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
            devices = [{"deviceId": target, "fleetId": "test-fleet"}
                       for target in (device, *server.additional_devices)]
            return self.answer(200, {"devices": [*devices, {"deviceId": other, "fleetId": "other-fleet"}],
                                     "truncated": False})
        if self.command == "GET" and self.path.startswith("/v1/admin/devices/"):
            return self.answer(404, {"code": "device-unknown"})
        return self.answer(404, {"code": "route-unknown"})


class FleetPushFixture(unittest.TestCase):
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
        self.start_server()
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


class FleetPushTest(FleetPushFixture):
    def start_server(self):
        self.server = FakeAdminApi(self.device_id)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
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
        _, document = dg.signed_policy(envelope)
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
        text, asked = self.run_dg("push", str(self.document), "--allow-kiosk", answer=False, status=1)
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
        _, document = dg.signed_policy(Path(self.saved_state()["envelope"]))
        self.assertIn("--allow-untrusted used for", document["auditNote"])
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


class FleetPushGuardTest(FleetPushFixture):
    def start_server(self):
        self.server = FakeAdminState(self.device_id)
        self.server.url = "http://127.0.0.1:8766"

        def request(method, path, body, headers):
            handler = FakeHandler.__new__(FakeHandler)
            handler.server = self.server
            handler.command, handler.path, handler.headers = method, path, headers
            response = connection.return_value.getresponse

            def answer(status, document):
                stream = io.BytesIO(json.dumps(document).encode())
                response.return_value = SimpleNamespace(status=status, read=stream.read)

            handler.answer = answer
            handler.handle_api(body or b"")

        transport = patch("dg.http.client.HTTPConnection")
        connection = transport.start()
        self.addCleanup(transport.stop)
        connection.return_value.request.side_effect = request

    def assert_no_envelope(self):
        self.assertEqual([], list(self.config.parent.glob("fleet-policies/**/*.json")))

    def test_each_sensitive_section_requires_its_flag_even_with_yes(self):
        for section, value, flag, wrong_flag in (
                ("kiosk", {"mode": "OFF"}, "--allow-kiosk", "--allow-network"),
                ("filter", {"familyDns": {"enabled": False}}, "--allow-network", "--allow-kiosk"),
                ("homeFilter", {"enabled": False}, "--allow-network", "--allow-kiosk")):
            with self.subTest(section=section):
                self.write_document({**DOCUMENT, section: value})
                with patch("dg.fleet_admin_argv") as signer:
                    text, asked = self.run_dg("push", str(self.document), "--yes", wrong_flag, status=2)
                    signer.assert_not_called()
                self.assertIn(f"changes to {section} require {flag}", text)
                self.assertEqual([], asked)
        self.assertEqual([], self.uploads())
        self.assertFalse(self.state.exists())
        self.assert_no_envelope()

    def test_approvals_are_independent_and_recorded_in_the_signed_note(self):
        self.write_document({**DOCUMENT, "kiosk": {"mode": "OFF"}, "filter": {"familyDns": {"enabled": False}},
                             "homeFilter": {"enabled": False}})
        for flag, missing in (("--allow-kiosk", "--allow-network"), ("--allow-network", "--allow-kiosk")):
            with self.subTest(flag=flag):
                text, _ = self.run_dg("push", str(self.document), "--yes", flag, status=2)
                self.assertIn(f"require {missing}", text)
        self.assertEqual([], self.uploads())
        text, asked = self.run_dg("push", str(self.document), "--yes", "--allow-kiosk", "--allow-network",
                                  "--audit-note", "classroom review")
        self.assertEqual([], asked)
        note = parse_wire(decode(parse_wire(self.uploads()[0][3])["payload"]))["auditNote"]
        self.assertEqual("classroom review; --allow-kiosk granted for kiosk; "
                         "--allow-network granted for filter, homeFilter; --allow-untrusted used for "
                         + self.device_id, note)
        self.assertIn("--allow-network granted for filter, homeFilter", text)
        # Carrying the same sections forward needs no new approval.
        self.run_dg("push", str(self.document), "--yes")
        # Removing previously present sections still needs their approvals.
        self.write_document(DOCUMENT)
        text, _ = self.run_dg("push", str(self.document), "--yes", status=2)
        self.assertIn("changes to kiosk require --allow-kiosk", text)
        self.assertIn("changes to filter, homeFilter require --allow-network", text)
        self.assertEqual(2, len(self.uploads()))

    def test_nested_edits_and_removals_require_the_section_approval(self):
        baseline = {
            **DOCUMENT,
            "filter": {"familyDns": {"enabled": False, "host": "family.example.org"}},
            "homeFilter": {
                "enabled": True, "vpnPackage": "org.example.vpn", "pacUrl": "https://filter.example.org/proxy.pac",
                "routing": {"tailnetId": "Ttest", "loginUrl": "https://login.example.org/",
                            "exitNodeId": "test-exit", "organizationName": "Classroom"},
                "canary": {"url": "https://filter.example.org/check", "expectedBody": "ready"},
            },
            "kiosk": {"mode": "SINGLE_SITE", "siteUrl": "https://kiosk.example.org/", "locked": True},
        }
        self.write_document(baseline)
        self.run_dg("push", str(self.document), "--allow-kiosk", "--allow-network")
        home = baseline["homeFilter"]
        for section, value, approval in (
                ("filter", {"familyDns": {"enabled": False, "host": "changed.example.org"}}, "--allow-network"),
                ("filter", {"familyDns": {"enabled": False}}, "--allow-network"),
                ("homeFilter", {**home, "canary": {**home["canary"], "expectedBody": "changed"}}, "--allow-network"),
                ("homeFilter", {key: value for key, value in home.items() if key != "canary"}, "--allow-network"),
                ("kiosk", {**baseline["kiosk"], "locked": False}, "--allow-kiosk")):
            with self.subTest(section=section, value=value):
                self.write_document({**baseline, section: value})
                with patch("dg.fleet_admin_argv") as signer:
                    text, asked = self.run_dg("push", str(self.document), "--yes", status=2)
                    signer.assert_not_called()
                self.assertIn(f"changes to {section} require {approval}", text)
                self.assertEqual([], asked)
        self.assertEqual(1, len(self.uploads()))
        self.assertEqual(1, self.saved_state()["version"])

    def test_removing_an_optional_kiosk_field_requires_kiosk_approval(self):
        kiosk = {"mode": "SINGLE_SITE", "siteUrl": "https://kiosk.example.org/"}
        self.write_document({**DOCUMENT, "kiosk": {**kiosk, "locked": True}})
        self.run_dg("push", str(self.document), "--allow-kiosk")

        self.write_document({**DOCUMENT, "kiosk": kiosk})
        with patch("dg.fleet_admin_argv") as signer:
            text, asked = self.run_dg("push", str(self.document), "--yes", status=2)
            signer.assert_not_called()
        self.assertIn("changes to kiosk require --allow-kiosk", text)
        self.assertEqual([], asked)
        self.assertEqual(1, len(self.uploads()))
        self.assertEqual(1, self.saved_state()["version"])

        text, asked = self.run_dg("push", str(self.document), "--allow-kiosk")
        self.assertIn("/policy/kiosk/locked: true -> (absent)", text)
        self.assertEqual(["Sign version 2 and upload it?"], asked)
        self.assertEqual(2, len(self.uploads()))
        _, document = dg.signed_policy(Path(self.saved_state()["envelope"]))
        self.assertEqual(kiosk, document["policy"]["kiosk"])

    def test_a_newer_server_policy_controls_the_review_and_approval(self):
        self.write_document({**DOCUMENT, "kiosk": {"mode": "OFF"}})
        self.run_dg("push", str(self.document), "--allow-kiosk")
        old_state = self.state.read_bytes()
        previous = self.saved_state()["envelope"]
        self.write_document({**DOCUMENT, "kiosk": {"mode": "SINGLE_SITE", "siteUrl": "https://kiosk.example.org/"}})
        self.run_dg("push", str(self.document), "--allow-kiosk")
        self.state.write_bytes(old_state)
        self.write_document({**DOCUMENT, "kiosk": {"mode": "OFF"}})
        text, _ = self.run_dg("push", str(self.document), "--yes", status=2)
        self.assertIn("changes to kiosk require --allow-kiosk", text)
        text, _ = self.run_dg("push", str(self.document), "--previous", previous, "--allow-kiosk", status=2)
        self.assertIn("--previous must be the latest policy version", text)
        self.assertEqual(2, len(self.uploads()))
        text, asked = self.run_dg("push", str(self.document), "--allow-kiosk")
        self.assertIn("Field changes from version 2:", text)
        self.assertIn('/policy/kiosk/mode: "SINGLE_SITE" -> "OFF"', text)
        self.assertEqual(["Sign version 3 and upload it?"], asked)

    def test_missing_server_document_needs_an_explicit_matching_envelope(self):
        self.run_dg("push", str(self.document))
        previous = self.saved_state()["envelope"]
        self.server.policy_metadata_only = True
        text, asked = self.run_dg("push", str(self.document), "--yes", status=2)
        self.assertIn("supply its latest envelope with --previous", text)
        self.assertEqual([], asked)
        self.assertEqual(1, len(self.uploads()))
        different = self.directory / "different-envelope.json"
        different.write_bytes(Path(previous).read_bytes() + b"\n")
        text, _ = self.run_dg("push", str(self.document), "--previous", str(different), status=2)
        self.assertIn("--previous does not match the latest envelope", text)
        text, _ = self.run_dg("push", str(self.document), "--previous", previous)
        self.assertIn("Field changes from version 1:", text)
        self.assertEqual(2, len(self.uploads()))

    def test_previous_must_match_the_server_document_when_no_digest_is_returned(self):
        with patch("fleet_admin.emit", wraps=fleet_admin.emit) as emit:
            self.run_dg("push", str(self.document))
        _, document, key = emit.call_args.args
        different_policy = {**document["policy"], "systemControls": {"developer_options_and_adb": True}}
        previous = self.directory / "different-envelope.json"
        previous.write_bytes(fleet_admin.signed_envelope({**document, "policy": different_policy}, key))
        self.server.omit_policy_digest = True

        with patch("dg.fleet_admin_argv") as signer:
            text, asked = self.run_dg("push", str(self.document), "--previous", str(previous), "--yes", status=2)
            signer.assert_not_called()
        self.assertIn("--previous does not match the latest policy document reported by the server", text)
        self.assertEqual([], asked)
        self.assertEqual(1, len(self.uploads()))
        self.assertEqual(1, self.saved_state()["version"])

    def test_previous_needs_a_server_document_or_digest(self):
        self.run_dg("push", str(self.document))
        previous = self.saved_state()["envelope"]
        self.server.omit_policy_digest = True
        self.server.policy_metadata_only = True
        with patch("dg.fleet_admin_argv") as signer:
            text, asked = self.run_dg("push", str(self.document), "--previous", previous, "--yes", status=2)
            signer.assert_not_called()
        self.assertIn("cannot verify --previous because the server returned neither a policy document nor an envelope digest",
                      text)
        self.assertEqual([], asked)
        self.assertEqual(1, len(self.uploads()))
        self.server.policy_metadata_only = False
        text, _ = self.run_dg("push", str(self.document), "--previous", previous)
        self.assertIn("Field changes from version 1:", text)
        self.assertEqual(2, len(self.uploads()))

    def test_push_signs_only_the_reviewed_server_versions_successor(self):
        self.run_dg("push", str(self.document))
        state = dg.load_state(self.state)
        state["fleets"]["test-fleet"]["version"] = 50
        dg.save_state(self.state, state)
        with patch("dg.fleet_admin_argv") as signer:
            text, asked = self.run_dg("push", str(self.document), "--version", "3", status=2)
            signer.assert_not_called()
        self.assertIn("--version must be 2, exactly one above the reviewed server version 1", text)
        self.assertEqual([], asked)
        self.assertEqual(1, len(self.uploads()))
        text, asked = self.run_dg("push", str(self.document))
        self.assertIn("Field changes from version 1:", text)
        self.assertEqual(["Sign version 2 and upload it?"], asked)
        self.assertEqual([1, 2], sorted(self.server.policies))

    def test_newest_fleet_policy_does_not_hide_a_change_for_an_older_target(self):
        self.write_document({**DOCUMENT, "kiosk": {"mode": "OFF"}})
        self.run_dg("push", str(self.document), "--allow-kiosk")
        other = b64url(hashlib.sha256(b"other enrolled tablet").digest())
        self.server.additional_devices.append(other)
        self.write_document(DOCUMENT)
        self.run_dg("push", str(self.document), f"--device-id={other}", "--allow-kiosk")
        text, _ = self.run_dg("push", str(self.document), "--yes", status=2)
        self.assertIn("changes to kiosk require --allow-kiosk", text)
        self.assertEqual(2, len(self.uploads()))
        text, _ = self.run_dg("push", str(self.document), "--allow-kiosk")
        self.assertIn("Field changes from version 2:", text)
        self.assertIn("Field changes from version 1:", text)

    def test_signed_policy_and_target_mismatches_are_refused_before_upload(self):
        other = b64url(hashlib.sha256(b"different signed target").digest())
        emit = fleet_admin.emit
        for field, change in (
                ("policy", lambda value: {**value, "kiosk": {"mode": "OFF"}}),
                ("deviceIds", lambda value: [other]),
                ("auditNote", lambda value: "different audit note")):
            with self.subTest(field=field):
                def emit_changed(args, document, key):
                    emit(args, {**document, field: change(document[field])}, key)

                with patch("fleet_admin.emit", side_effect=emit_changed) as signer:
                    text, _ = self.run_dg("push", str(self.document), status=2)
                    signer.assert_called_once()
                self.assertIn("signed payload does not match the reviewed", text)
                self.assertEqual([], self.uploads())
                self.assertEqual({}, json.loads(self.state.read_text(encoding="utf-8"))["fleets"])
                self.assert_no_envelope()

    def test_server_change_after_review_is_refused_before_upload(self):
        self.run_dg("push", str(self.document))
        emit = fleet_admin.emit

        def emit_after_change(args, document, key):
            emit(args, document, key)
            next_policy = {**document, "fleetPolicyVersion": 3}
            self.server.policies[3] = fleet_admin.signed_envelope(next_policy, key)

        with patch("fleet_admin.emit", side_effect=emit_after_change):
            text, _ = self.run_dg("push", str(self.document), status=2)
        self.assertIn("server's policy records changed during review", text)
        self.assertEqual(1, len(self.uploads()))
        self.assertEqual([1, 3], sorted(self.server.policies))
        self.assertEqual(1, self.saved_state()["version"])

    def test_server_advance_at_upload_refuses_the_reviewed_version_as_stale(self):
        self.run_dg("push", str(self.document))
        emit = fleet_admin.emit
        upload_policy = dg.FleetServer.upload_policy
        competing_envelope = None

        def emit_with_competing_policy(args, document, key):
            nonlocal competing_envelope
            emit(args, document, key)
            competing_envelope = fleet_admin.signed_envelope({**document, "auditNote": "another review"}, key)

        def upload_after_advance(server, envelope):
            self.server.policies[2] = competing_envelope
            return upload_policy(server, envelope)

        with patch("fleet_admin.emit", side_effect=emit_with_competing_policy), \
                patch.object(dg.FleetServer, "upload_policy", autospec=True, side_effect=upload_after_advance):
            text, asked = self.run_dg("push", str(self.document), status=2)
        self.assertEqual(["Sign version 2 and upload it?"], asked)
        self.assertIn("HTTP 409 doc-version-rollback", text)
        self.assertIn("The reviewed baseline is stale", text)
        self.assertIn("Rerun `dg.py fleet push` to review again", text)
        self.assertEqual(2, len(self.uploads()))
        attempted = self.uploads()[-1][3]
        self.assertEqual(2, parse_wire(decode(parse_wire(attempted)["payload"]))["fleetPolicyVersion"])
        self.assertNotEqual(attempted, self.server.policies[2])
        self.assertFalse(self.saved_state()["uploaded"])
        text, asked = self.run_dg("push", str(self.document))
        self.assertIn("Field changes from version 2:", text)
        self.assertEqual(["Sign version 3 and upload it?"], asked)

    def test_retry_uses_identical_bytes_without_rereview_or_signing(self):
        self.server.upload_down = True
        self.run_dg("push", str(self.document), status=2)
        previous = self.saved_state()["envelope"]
        self.document.unlink()
        self.server.upload_down = False
        with patch("dg.FleetServer.fleet_policies") as review, patch("dg.signed_policy") as validate, \
                patch("fleet_admin.main") as signer, patch("fleet_admin.read_bytes", wraps=fleet_admin.read_bytes) as read:
            self.run_dg("upload", previous)
            review.assert_not_called()
            validate.assert_not_called()
            signer.assert_not_called()
            read.assert_called_once()
        initial, retry = self.uploads()
        self.assertEqual(initial[3], retry[3])
        self.assertTrue(self.saved_state()["uploaded"])

    def test_retry_refuses_missing_changed_or_unrecorded_bytes(self):
        self.server.upload_down = True
        self.run_dg("push", str(self.document), status=2)
        path = Path(self.saved_state()["envelope"])
        original = path.read_bytes()
        self.server.upload_down = False
        text, _ = self.run_dg("upload", str(path), "--server", "http://127.0.0.1:8767", status=2)
        self.assertIn("retry must use the server that supplied the reviewed baseline", text)
        path.unlink()
        text, _ = self.run_dg("upload", str(path), status=2)
        self.assertIn("the saved validated envelope is missing or unreadable", text)
        path.write_bytes(original + b"\n")
        text, _ = self.run_dg("upload", str(path), status=2)
        self.assertIn("the saved envelope bytes changed", text)
        path.write_bytes(original)
        state = dg.load_state(self.state)
        del state["fleets"]["test-fleet"]["envelopeSha256"]
        dg.save_state(self.state, state)
        text, _ = self.run_dg("upload", str(path), status=2)
        self.assertIn("no validated envelope recorded for this file", text)
        self.assertEqual(1, len(self.uploads()))
        self.assertEqual({}, self.server.policies)

    def test_retry_reports_stale_when_another_policy_was_uploaded(self):
        self.server.upload_down = True
        self.run_dg("push", str(self.document), status=2)
        previous = self.saved_state()["envelope"]
        self.server.upload_down = False
        with patch.object(self, "state", self.directory / "other-operator" / self.state.name):
            self.run_dg("push", str(self.document), "--audit-note", "another review")
        with patch("dg.FleetServer.fleet_policies") as review, patch("fleet_admin.main") as signer:
            text, _ = self.run_dg("upload", previous, status=2)
            review.assert_not_called()
            signer.assert_not_called()
        self.assertIn("HTTP 409 doc-version-rollback", text)
        self.assertIn("The reviewed baseline is stale", text)
        self.assertIn("Rerun `dg.py fleet push` to review again", text)
        initial, competing, retry = self.uploads()
        self.assertEqual(initial[3], retry[3])
        self.assertNotEqual(competing[3], retry[3])
        self.assertEqual(competing[3], self.server.policies[1])
        self.assertFalse(self.saved_state()["uploaded"])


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

    def test_the_access_token_goes_only_to_access_host(self):
        api = FakeAdminApi("d" * 43)
        thread = threading.Thread(target=api.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(api.server_close)
        self.addCleanup(api.shutdown)
        settings = {"serverUrl": api.url, "tokenName": dg.FLEET_TOKEN_NAME}
        with patch.object(dg, "read_token", return_value=TOKEN), \
                patch.object(dg, "read_access", return_value=(ACCESS_ID, ACCESS_SECRET)) as reader:
            dg.fleet_server({**settings, "accessHost": "127.0.0.1"}).request("GET", "/v1/admin/credentials/self")
            dg.fleet_server({**settings, "accessHost": "admin.example.invalid"}).request(
                "GET", "/v1/admin/credentials/self")
            dg.fleet_server(settings).request("GET", "/v1/admin/credentials/self")
        self.assertEqual(1, reader.call_count)
        sent = [{key.lower(): value for key, value in headers.items()} for _, _, headers, _ in api.requests]
        self.assertEqual((ACCESS_ID, ACCESS_SECRET),
                         (sent[0].get("cf-access-client-id"), sent[0].get("cf-access-client-secret")))
        for headers in sent[1:]:
            self.assertNotIn("cf-access-client-id", headers)
            self.assertNotIn("cf-access-client-secret", headers)

    def test_the_access_token_comes_from_the_store_and_is_never_shown(self):
        environ = {"DG_CF_ACCESS_CLIENT_ID": ACCESS_ID, "DG_CF_ACCESS_CLIENT_SECRET": ACCESS_SECRET}
        with patch.dict(os.environ, environ):
            self.assertEqual((ACCESS_ID, ACCESS_SECRET), dg.read_access(platform="linux"))
        with patch.dict(os.environ, {**environ, "DG_CF_ACCESS_CLIENT_SECRET": "nothex"}), \
                self.assertRaisesRegex(dg.DgError, "set-access") as caught:
            dg.read_access(platform="linux")
        self.assertNotIn("nothex", str(caught.exception))
        with patch.dict(os.environ, {}, clear=True), self.assertRaisesRegex(dg.DgError, "set-access"):
            dg.read_access(platform="linux")
        # Cloudflare's current secrets are URL-safe base64, not hex.
        current = "Ab3_" * 13 + "-x"
        with patch.dict(os.environ, {**environ, "DG_CF_ACCESS_CLIENT_SECRET": current}):
            self.assertEqual((ACCESS_ID, current), dg.read_access(platform="linux"))
        server = dg.FleetServer("https://admin.example.invalid", TOKEN, dg.FLEET_TOKEN_NAME,
                                (ACCESS_ID, ACCESS_SECRET))
        self.assertNotIn(ACCESS_SECRET, repr(server))

    def test_an_access_refusal_is_named(self):
        class AccessWall(BaseHTTPRequestHandler):
            def log_message(self, *args):
                return

            def do_GET(self):
                raw = b"<html>Forbidden</html>"
                self.send_response(403)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        wall = ThreadingHTTPServer(("127.0.0.1", 0), AccessWall)
        threading.Thread(target=wall.serve_forever, daemon=True).start()
        self.addCleanup(wall.server_close)
        self.addCleanup(wall.shutdown)
        server = dg.FleetServer(f"http://127.0.0.1:{wall.server_address[1]}", TOKEN, dg.FLEET_TOKEN_NAME,
                                (ACCESS_ID, ACCESS_SECRET))
        with self.assertRaisesRegex(dg.ServerRefusal, "likely Cloudflare Access.*set-access.*admin token") as caught:
            server.request("GET", "/v1/admin/devices")
        self.assertNotIn(ACCESS_SECRET, str(caught.exception))

    def test_access_host_matching_is_exact_on_name_and_https_port(self):
        def gets_access(server_url, access_host):
            with patch.object(dg, "read_token", return_value=TOKEN), \
                    patch.object(dg, "read_access", return_value=(ACCESS_ID, ACCESS_SECRET)), \
                    patch("sys.stderr", new_callable=io.StringIO):
                return dg.fleet_server({"serverUrl": dg.server_base(server_url), "tokenName": dg.FLEET_TOKEN_NAME,
                                        "accessHost": access_host})._access is not None

        self.assertTrue(gets_access("https://Admin.Example.invalid", "admin.example.invalid"))
        self.assertTrue(gets_access("https://admin.example.invalid:443", "ADMIN.example.invalid"))
        self.assertFalse(gets_access("https://admin.example.invalid:8443", "admin.example.invalid"))
        self.assertFalse(gets_access("https://admin.example.invalid.", "admin.example.invalid"))
        self.assertFalse(gets_access("https://other.example.invalid", "admin.example.invalid"))
        self.assertFalse(gets_access("https://admin.example.invalid.evil.example", "admin.example.invalid"))

    def test_a_server_override_still_needs_the_access_host(self):
        with tempfile.TemporaryDirectory() as folder:
            config = Path(folder) / "fleet.json"
            config.write_text(json.dumps({"serverUrl": "https://admin.example.invalid",
                                          "accessHost": "admin.example.invalid"}), encoding="utf-8")
            args = SimpleNamespace(config=str(config), server="https://elsewhere.example.invalid", token_name=None)
            settings = dg.fleet_settings(args)
        with patch.object(dg, "read_token", return_value=TOKEN), \
                patch.object(dg, "read_access", return_value=(ACCESS_ID, ACCESS_SECRET)) as reader, \
                patch("sys.stderr", new_callable=io.StringIO) as err:
            self.assertIsNone(dg.fleet_server(settings)._access)
        reader.assert_not_called()
        self.assertIn("no Cloudflare Access service token is sent", err.getvalue())

    def edge_server(self, status, body, content_type, location=None, access_domain=None):
        class Edge(BaseHTTPRequestHandler):
            def log_message(self, *args):
                return

            def do_GET(self):
                raw = body
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                if location:
                    self.send_header("Location", location)
                if access_domain:
                    self.send_header("Cf-Access-Domain", access_domain)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        edge = ThreadingHTTPServer(("127.0.0.1", 0), Edge)
        threading.Thread(target=edge.serve_forever, daemon=True).start()
        self.addCleanup(edge.server_close)
        self.addCleanup(edge.shutdown)
        return f"http://127.0.0.1:{edge.server_address[1]}"

    def test_an_access_login_redirect_is_named_and_a_server_json_refusal_keeps_its_hint(self):
        login = "https://team.cloudflareaccess.com/cdn-cgi/access/login/admin.example.invalid"
        for status in (302, 308):
            server = dg.FleetServer(self.edge_server(status, b"", "text/html", login), TOKEN, dg.FLEET_TOKEN_NAME,
                                    (ACCESS_ID, ACCESS_SECRET))
            with self.assertRaisesRegex(dg.ServerRefusal, "^Cloudflare Access refused") as caught:
                server.request("GET", "/v1/admin/devices")
            self.assertNotIn(ACCESS_SECRET, str(caught.exception))
            self.assertNotIn(ACCESS_ID, str(caught.exception))
        refusal = json.dumps({"code": "credential-unknown"}).encode()
        server = dg.FleetServer(self.edge_server(401, refusal, "application/json"), TOKEN, dg.FLEET_TOKEN_NAME,
                                (ACCESS_ID, ACCESS_SECRET))
        with self.assertRaisesRegex(dg.ServerRefusal, "the server refused .*credential-unknown.*check the token"):
            server.request("GET", "/v1/admin/devices")
        # Access answers a refused service token with JSON when JSON is accepted; its header names it.
        access_json = json.dumps({"message": "Unauthorized.", "status_code": 401}).encode()
        server = dg.FleetServer(self.edge_server(401, access_json, "application/json", None, "admin.example.invalid"),
                                TOKEN, dg.FLEET_TOKEN_NAME, (ACCESS_ID, ACCESS_SECRET))
        with self.assertRaisesRegex(dg.ServerRefusal, "^Cloudflare Access refused.*set-access"):
            server.request("GET", "/v1/admin/devices")
        server = dg.FleetServer(self.edge_server(401, b"", "text/plain"), TOKEN, dg.FLEET_TOKEN_NAME)
        with self.assertRaisesRegex(dg.ServerRefusal, "may need a Cloudflare Access service token"):
            server.request("GET", "/v1/admin/devices")

    def test_set_access_saves_nothing_on_bad_input_and_names_a_half_save(self):
        saved = {}

        def store(name, value):
            saved[name] = value
            return name != dg.FLEET_ACCESS_ID_TARGET

        with patch.object(dg.sys, "platform", "win32"), patch.object(dg, "store_secret", side_effect=store), \
                patch("getpass.getpass", side_effect=["not-an-id", ACCESS_SECRET]):
            with self.assertRaisesRegex(dg.DgError, "nothing was saved"):
                dg.cmd_fleet_set_access(None, SimpleNamespace())
        self.assertEqual({}, saved)
        with patch.object(dg.sys, "platform", "win32"), patch.object(dg, "store_secret", side_effect=store), \
                patch("getpass.getpass", side_effect=[ACCESS_ID, ACCESS_SECRET]):
            with self.assertRaisesRegex(dg.DgError, "may not match") as caught:
                dg.cmd_fleet_set_access(None, SimpleNamespace())
        self.assertNotIn(ACCESS_SECRET, str(caught.exception))
        self.assertEqual([dg.FLEET_ACCESS_KEY_TARGET, dg.FLEET_ACCESS_ID_TARGET], list(saved))

    def test_access_host_rejects_a_trailing_dot_and_empty_labels(self):
        for bad in ("admin.example.org.", ".", "..", "-", "a..b", "-a.example"):
            with tempfile.TemporaryDirectory() as folder:
                config = Path(folder) / "fleet.json"
                config.write_text(json.dumps({"serverUrl": "https://a.example.invalid", "accessHost": bad}),
                                  encoding="utf-8")
                with self.assertRaisesRegex(dg.DgError, "bare host name"):
                    dg.fleet_settings(SimpleNamespace(config=str(config), server=None, token_name=None))

    def test_access_host_must_be_a_bare_name(self):
        with tempfile.TemporaryDirectory() as folder:
            config = Path(folder) / "fleet.json"
            config.write_text(json.dumps({"serverUrl": "https://a.example.invalid",
                                          "accessHost": "https://a.example.invalid/"}), encoding="utf-8")
            args = SimpleNamespace(config=str(config), server=None, token_name=None)
            with self.assertRaisesRegex(dg.DgError, "bare host name"):
                dg.fleet_settings(args)

    def test_config_folder_is_outside_the_checkout(self):
        self.assertEqual(Path("C:/Users/x/AppData/Roaming/DeviceGuard"),
                         dg.config_dir("win32", {"APPDATA": "C:/Users/x/AppData/Roaming"}))
        self.assertEqual(Path("/home/x/.config/DeviceGuard"),
                         dg.config_dir("linux", {"XDG_CONFIG_HOME": "/home/x/.config"}))


if __name__ == "__main__":
    unittest.main()
