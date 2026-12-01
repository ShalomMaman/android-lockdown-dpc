from pathlib import Path
import re
import unittest

import release_local

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = (ROOT / ".github" / "workflows" / "publish-pilot-release.yml").read_text(encoding="utf-8")
LOCAL = (ROOT / "tools" / "release_local.py").read_text(encoding="utf-8")


class MemoryStore:
    def __init__(self, values=None):
        self.values = dict(values or {})

    def get(self, name):
        return self.values.get(name)

    def put(self, name, value):
        self.values[name] = value


class ReleaseLocalTest(unittest.TestCase):
    def test_refuses_without_every_key_in_the_os_keystore(self):
        partial = {name: b"x" for name in list(release_local.SECRETS)[:-1]}
        with self.assertRaises(release_local.ReleaseError) as raised:
            release_local.load_secrets(MemoryStore(partial))
        self.assertIn("update-key-password", str(raised.exception))
        self.assertIn("docs/release-local.md", str(raised.exception))

    def test_loads_a_complete_set(self):
        complete = {name: name.encode() for name in release_local.SECRETS}
        self.assertEqual(release_local.load_secrets(MemoryStore(complete)), complete)

    def test_runs_the_same_release_tools_as_the_workflow(self):
        # The local fallback must not drift from the workflow (ADR 44 risk).
        workflow_tools = set(re.findall(r"tools/(\w+)\.py", WORKFLOW))
        local_tools = set(re.findall(r"tools/(\w+)\.py", LOCAL)) - {"release_local"}
        self.assertEqual(workflow_tools, local_tools)
        self.assertIn("pilot-update.init.gradle.kts", WORKFLOW)
        self.assertIn("pilot-update.init.gradle.kts", LOCAL)
        # The workflow reuses green Android CI on the same SHA for tests and
        # lint; the local fallback, used when CI is unavailable, runs them.
        self.assertIn("verifyPilotRelease", WORKFLOW)
        self.assertIn("pilotChannelRelease", LOCAL)

    def test_release_is_published_before_metadata_is_merged(self):
        publish = LOCAL.index('"gh", "release", "edit"')
        merge = LOCAL.index('"gh", "pr", "merge"')
        status = LOCAL.index('"context=local-verified"')
        expiry = LOCAL.index("tools/check_metadata_expiry.py")
        self.assertLess(expiry, status)
        self.assertLess(status, publish)
        self.assertLess(publish, merge)

    def test_keys_are_never_written_outside_a_destroyed_private_folder(self):
        self.assertIn("finally:\n        destroy(work)", LOCAL)
        self.assertNotIn("--private-key-file", LOCAL)
        self.assertNotRegex(LOCAL, r"open\([^)]*\.pem")


if __name__ == "__main__":
    unittest.main()
