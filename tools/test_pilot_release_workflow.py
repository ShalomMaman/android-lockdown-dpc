from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github" / "workflows" / "publish-pilot-release.yml"
ANDROID_CI = ROOT / ".github" / "workflows" / "android-ci.yml"
PILOT_INIT = ROOT / "gradle" / "pilot-update.init.gradle.kts"
PILOT_SIGNING = ROOT / "gradle" / "pilot-signing.gradle"
PILOT_CHANNEL = ROOT / "gradle" / "pilot-update.gradle"


class PilotReleaseWorkflowTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.workflow = WORKFLOW.read_text(encoding="utf-8")

    def test_release_is_manual_serialized_and_environment_scoped(self):
        self.assertIn("workflow_dispatch:", self.workflow)
        self.assertNotIn("pull_request:", self.workflow)
        self.assertIn("group: publish-pilot-release", self.workflow)
        self.assertIn("cancel-in-progress: false", self.workflow)
        self.assertIn("environment: pilot-release", self.workflow)
        self.assertIn('"$GITHUB_REF" != "refs/heads/main"', self.workflow)

    def test_every_release_secret_is_environment_referenced(self):
        for name in (
            "PILOT_SIGNING_KEYSTORE_B64",
            "PILOT_SIGNING_STORE_PASSWORD",
            "PILOT_SIGNING_KEY_ALIAS",
            "PILOT_SIGNING_KEY_PASSWORD",
            "PILOT_UPDATE_PRIVATE_KEY_B64",
            "PILOT_UPDATE_KEY_PASSWORD",
        ):
            self.assertIn(f"secrets.{name}", self.workflow)
        self.assertNotIn("BEGIN PRIVATE KEY", self.workflow)

    def test_artifact_is_published_before_metadata_is_merged(self):
        ci = self.workflow.index("context=local-verified")
        publish = self.workflow.index("gh release edit")
        merge = self.workflow.index("gh pr merge")
        public_readback = self.workflow.index("Verify the active public metadata")
        self.assertLess(ci, publish)
        self.assertLess(publish, merge)
        self.assertLess(merge, public_readback)
        self.assertIn("if: steps.merge.outputs.merged == 'true'", self.workflow[public_readback:])

    def test_generated_metadata_gets_a_metadata_only_check(self):
        step = self.workflow.split("Verify the generated metadata commit (metadata only)", 1)[1]
        step = step.split("Publish the release before activating its channel metadata", 1)[0]
        # The commit must be exactly the signed envelope on top of the released commit.
        self.assertIn('git rev-parse "$METADATA_SHA^")" != "$GITHUB_SHA"', step)
        self.assertIn('[[ "$changed" != "updates/pilot/latest.json" ]]', step)
        self.assertIn('cmp --silent "$RUNNER_TEMP/pilot-release/latest.json" "$committed"', step)
        # It is re-verified from the commit itself, signature and expiry included.
        self.assertIn("tools/verify_pilot_apk.py", step)
        self.assertIn('--manifest "$committed"', step)
        self.assertIn('tools/check_metadata_expiry.py --manifest "$committed" --min-days 10', step)
        self.assertNotIn("--warn-only", step)
        # Only then is the required status posted, on that exact SHA.
        status = step.index("context=local-verified")
        self.assertLess(step.index("tools/check_metadata_expiry.py"), status)
        self.assertIn('statuses/$METADATA_SHA', step)
        self.assertNotIn("gh workflow run", self.workflow)
        self.assertNotIn("actions: write", self.workflow)

    def test_release_reuses_a_green_check_or_runs_tests_itself(self):
        gate = self.workflow.index("Reuse a green check on this exact commit")
        keys = self.workflow.index("Restore release keys into the ephemeral runner")
        build = self.workflow.index("Build and verify the enrolled pilot APK")
        self.assertLess(gate, keys)
        step = self.workflow[gate:keys]
        # Only the verify check or local-verified on the exact SHA count.
        self.assertIn("commits/$GITHUB_SHA/check-runs?check_name=verify", step)
        self.assertIn('select(.context == "local-verified")', step)
        self.assertNotIn("device-matrix", step)
        # No signal, a failure or a timeout falls back to the full old path.
        self.assertIn('echo "build_tasks=verifyPilotRelease"', step)
        self.assertIn('echo "build_tasks=pilotChannelRelease"', step)
        self.assertLess(step.index("reuse=false"), step.index("for attempt in"))
        self.assertIn('if [[ -z "$ci_run" && "$attempt" -le 2 ]]; then', step)
        self.assertIn("checks: read", self.workflow)
        # verify appears only at the end of a CI run, so a running Android CI
        # push run on the same SHA also means "wait".
        self.assertIn("actions/workflows/android-ci.yml/runs?head_sha=$GITHUB_SHA&event=push", step)
        self.assertIn("queued*|in_progress*", step)
        self.assertIn("actions: read", self.workflow)
        build_step = self.workflow[build:]
        self.assertIn("BUILD_TASKS: ${{ steps.reuse.outputs.build_tasks }}", build_step)
        self.assertIn("verifyPilotRelease|pilotChannelRelease", build_step)
        android_ci = ANDROID_CI.read_text(encoding="utf-8")
        for leg in ("testDebugUnitTest", "testReleaseUnitTest", "testRemoteTestUnitTest", "lintRelease"):
            self.assertIn(f"tasks: {leg}", android_ci)

    def test_green_verify_satisfies_local_verified_for_same_repo_only(self):
        android_ci = ANDROID_CI.read_text(encoding="utf-8")
        verify = android_ci[android_ci.index("\n  verify:"):android_ci.index("\n  changes:")]
        self.assertIn("permissions:\n      statuses: write", verify)
        step = verify[verify.index("Satisfy the required local-verified status"):]
        self.assertIn("github.event.pull_request.head.repo.full_name == github.repository", step)
        self.assertIn("success() &&", step)
        self.assertIn("context=local-verified", step)
        self.assertIn("satisfied by CI verify", step)
        # The workflow default stays read-only.
        self.assertIn("permissions:\n  contents: read\n", android_ci)

    def test_release_build_never_writes_shared_gradle_caches(self):
        setup = self.workflow.index("Set up Gradle")
        self.assertIn("cache-read-only: true", self.workflow[setup : setup + 400])
        self.assertNotIn("--configuration-cache", self.workflow)

    def test_metadata_merge_reads_back_merged_or_armed_state(self):
        merge = self.workflow.index("Merge the verified metadata pull request")
        readback = self.workflow.index("Verify the active public metadata")
        merge_step = self.workflow[merge:readback]
        self.assertIn('--auto', merge_step)
        self.assertIn('--match-head-commit "$METADATA_SHA"', merge_step)
        self.assertIn('repos/$GITHUB_REPOSITORY/pulls/$pr_number', merge_step)
        self.assertIn('[.merged, .state, (.auto_merge != null), .head.sha]', merge_step)
        self.assertRegex(merge_step, r'if \[\[ "\$head_sha" != "\$METADATA_SHA" \]\]; then\n[^\n]+\n\s+exit 1')
        self.assertRegex(merge_step, r'if \[\[ "\$state" != "open" \]\]; then\n[^\n]+\n\s+exit 1')
        self.assertRegex(merge_step, r'if \[\[ "\$auto_merge" != "true" \]\]; then\n[^\n]+\n\s+exit 1')
        self.assertIn('echo "merged=true" >> "$GITHUB_OUTPUT"', merge_step)
        pending = merge_step.index('echo "merged=false" >> "$GITHUB_OUTPUT"')
        self.assertLess(merge_step.index('if [[ "$auto_merge" != "true" ]]'), pending)
        self.assertIn("exit 0", merge_step[pending:])

    def test_metadata_merge_wait_allows_thirty_minutes_and_fits_job_timeout(self):
        merge = self.workflow.index("Merge the verified metadata pull request")
        readback = self.workflow.index("Verify the active public metadata")
        merge_step = self.workflow[merge:readback]
        wait = re.search(r"(?m)^\s*merge_wait_seconds=(\d+)$", merge_step)
        self.assertIsNotNone(wait)
        self.assertGreaterEqual(int(wait[1]), 30 * 60)
        self.assertIn('deadline=$((SECONDS + merge_wait_seconds))', merge_step)
        self.assertIn('if (( SECONDS >= deadline )); then', merge_step)
        self.assertIn('sleep "$poll_interval_seconds"', merge_step)

        ci = self.workflow.index("Verify the generated metadata commit (metadata only)")
        job_minutes, ci_minutes, merge_minutes = (
            int(re.search(r"timeout-minutes: (\d+)", step)[1])
            for step in (self.workflow[:ci], self.workflow[ci:merge], merge_step)
        )
        self.assertGreater(merge_minutes * 60, int(wait[1]))
        self.assertGreater(job_minutes, ci_minutes + merge_minutes)

    def test_ephemeral_keys_have_unconditional_cleanup(self):
        cleanup = self.workflow.index("Remove ephemeral key material")
        self.assertIn("if: always()", self.workflow[cleanup : cleanup + 300])
        self.assertIn("$RUNNER_TEMP/device-guard-pilot.keystore", self.workflow[cleanup:])
        self.assertIn("$RUNNER_TEMP/device-guard-pilot-update.pem", self.workflow[cleanup:])

    def test_every_action_is_pinned_to_an_immutable_commit(self):
        action_ref = re.compile(r"^\s*uses:\s+[^#\s]+@([^\s#]+)", re.MULTILINE)
        for workflow_path in (WORKFLOW, ANDROID_CI):
            workflow = workflow_path.read_text(encoding="utf-8")
            refs = action_ref.findall(workflow)
            self.assertTrue(refs, f"no action references found in {workflow_path}")
            for ref in refs:
                self.assertRegex(
                    ref,
                    r"^[0-9a-f]{40}$",
                    f"{workflow_path} contains a mutable action reference: {ref}",
                )

    def test_external_pilot_signing_is_configured_before_app_evaluation(self):
        init_script = PILOT_INIT.read_text(encoding="utf-8")
        early_signing = 'apply(from = rootProject.file("gradle/pilot-signing.gradle"))'
        late_channel = 'apply(from = rootProject.file("gradle/pilot-update.gradle"))'
        self.assertIn(early_signing, init_script)
        self.assertIn(late_channel, init_script)
        self.assertLess(init_script.index(early_signing), init_script.index("afterEvaluate"))
        self.assertGreater(init_script.index(late_channel), init_script.index("afterEvaluate"))

        signing_script = PILOT_SIGNING.read_text(encoding="utf-8")
        self.assertIn("plugins.withId('com.android.application')", signing_script)
        self.assertIn("android.signingConfigs.create('pilot')", signing_script)
        self.assertIn("storeFile = externalStoreFile", signing_script)
        # The external signer never replaces, and is never replaced by, the
        # shared debug keystore.
        self.assertNotIn("getByName('debug')", signing_script)
        self.assertNotIn("DEVICE_GUARD_PILOT_STORE_FILE", PILOT_CHANNEL.read_text(encoding="utf-8"))

    def test_restored_keystore_identity_is_verified_before_the_expensive_build(self):
        preflight = self.workflow.index("Verify the restored pilot signing identity")
        build = self.workflow.index("Build and verify the enrolled pilot APK")
        self.assertLess(preflight, build)
        self.assertIn("tools/verify_pilot_keystore.py", self.workflow[preflight:build])
        self.assertIn("--store-password-env", self.workflow[preflight:build])

    def test_identity_reset_skips_only_the_in_place_rehearsal_and_records_it(self):
        rehearsal = self.workflow.index("Rehearse the signed in-place update offline")
        draft = self.workflow.index("Create a draft release with verified artifacts")
        step = self.workflow[rehearsal:draft]
        self.assertIn("steps.plan.outputs.identity_reset", step)
        reset = step.index('if [[ "$IDENTITY_RESET" == "true" ]]')
        self.assertLess(reset, step.index("tools/update_drill.py"))
        self.assertIn('"inPlaceUpdate": False', step)
        self.assertIn("update-drill.json", step[reset:step.index("tools/update_drill.py")])
        # Signing and APK verification happen before the rehearsal, for every release.
        self.assertLess(self.workflow.index("tools/publish_update.py"), rehearsal)
        self.assertLess(self.workflow.index("--minimum-version-code"), rehearsal)


if __name__ == "__main__":
    unittest.main()
