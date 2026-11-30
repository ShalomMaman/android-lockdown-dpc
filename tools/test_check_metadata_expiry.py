import base64
import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest

import check_metadata_expiry as check

DAY = check.SECONDS_PER_DAY
NOW = 1_800_000_000


def envelope(payload) -> str:
    raw = json.dumps(payload).encode("utf-8")
    encoded = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    return json.dumps({"payload": encoded, "signature": "unused"})


class CheckMetadataExpiryTest(unittest.TestCase):
    def run_check(self, content: str, *extra: str) -> tuple[int, str]:
        with tempfile.TemporaryDirectory() as directory:
            manifest = Path(directory) / "latest.json"
            manifest.write_text(content, encoding="utf-8")
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                code = check.main(["--manifest", str(manifest), "--now", str(NOW), *extra])
        return code, output.getvalue()

    def test_committed_pilot_envelope_is_readable(self):
        issued_at, expires_at = check.read_expiry(check.DEFAULT_MANIFEST)
        self.assertLess(issued_at, expires_at)

    def test_passes_with_enough_time_left(self):
        code, output = self.run_check(envelope({"issuedAt": NOW - DAY, "expiresAt": NOW + 20 * DAY}))
        self.assertEqual(0, code)
        self.assertIn("valid until", output)

    def test_fails_inside_the_warning_window(self):
        content = envelope({"issuedAt": NOW - DAY, "expiresAt": NOW + 9 * DAY})
        code, output = self.run_check(content, "--min-days", "10")
        self.assertEqual(1, code)
        self.assertIn("::error::", output)
        self.assertIn("renew", output)

        code, output = self.run_check(content, "--min-days", "10", "--warn-only")
        self.assertEqual(0, code)
        self.assertIn("::warning::", output)

    def test_fails_after_expiry(self):
        code, output = self.run_check(envelope({"issuedAt": NOW - 40 * DAY, "expiresAt": NOW - 1}))
        self.assertEqual(1, code)
        self.assertIn("EXPIRED", output)

    def test_malformed_envelopes_fail_even_in_warn_only_mode(self):
        bad = [
            "not json",
            json.dumps({"payload": 5}),
            json.dumps({"payload": "!!!"}),
            envelope({"issuedAt": NOW}),
            envelope({"issuedAt": NOW, "expiresAt": "later"}),
            envelope({"issuedAt": NOW, "expiresAt": True}),
            envelope({"issuedAt": NOW, "expiresAt": NOW}),
        ]
        for content in bad:
            code, output = self.run_check(content, "--warn-only")
            self.assertEqual(1, code, content)
            self.assertIn("::error::", output)


if __name__ == "__main__":
    unittest.main()
