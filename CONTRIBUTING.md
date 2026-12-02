# Contributing

Thank you for helping improve Maakeh.

## Before you start

- Use a dedicated test device or emulator. Device Owner provisioning can require a factory reset.
- Never test destructive policy changes on a personal device.
- Do not commit APK-signing keys, metadata-signing keys, PINs, recovery codes, device identifiers, or customer data.
- Open an issue before a large architectural change so the security and migration impact can be discussed first.

## Development workflow

1. Create a focused branch.
2. Keep policy changes fail-closed and preserve recovery paths.
3. Add or update tests for policy-state, update verification, and UI logic.
4. Run:

   ```bash
   ./gradlew -PdeviceGuardUnpublishedReleaseSigner=true test lintRelease assembleRelease
   python3 -m unittest discover -s tools -p 'test_*.py'
   ```

5. Explain security assumptions, Android-version constraints, and physical-device testing in the pull request.

### One-command local check

`tools/check.sh` (macOS/Linux) and `tools/check.ps1` (Windows) run the same
tasks as the required CI check `verify`, with the Gradle build cache and
configuration cache on. Run one before you push. To run it on every push,
install the opt-in hook with `tools/check.sh --install-hook` or
`tools\check.ps1 -InstallHook`; `git push --no-verify` skips it once.
On macOS, `tools/check.sh` does not run the Gradle build unless
`DG_ALLOW_MAC_GRADLE=1` is set; the pre-push hook then lets the push through,
and a green CI `verify` on a same-repository pull request posts `local-verified`.

See [docs/ci.md](docs/ci.md) for the CI layout, the `local-verified` fallback and the release-fallback ADR.

English is the source locale and Hebrew is a complete RTL translation. New user-facing strings must use Android resources, update both locales, preserve placeholder and plural parity, and render correctly in both LTR and RTL layouts.

By submitting a contribution, you agree that it is licensed under the GNU Affero General Public License v3.0 only (AGPL-3.0-only).
