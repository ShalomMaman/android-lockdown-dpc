#!/usr/bin/env bash
# One-command local check: runs what the required CI check `verify` runs.
# That is unit and Robolectric tests, release lint, release hardening and
# remote-test isolation, the publisher tests, and the explicit pilot-channel
# APK check. The Gradle build cache and configuration cache are on.
#
#   tools/check.sh                 run the check
#   tools/check.sh --publish-status  also post the `local-verified` commit status (docs/ci.md)
#   tools/check.sh --install-hook  install an opt-in git pre-push hook that runs it
#
# Windows: use tools/check.ps1 (it also handles python3 and the SDK path).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

if [[ "${1:-}" == "--install-hook" ]]; then
  hook="$(git rev-parse --git-path hooks)/pre-push"
  mkdir -p "$(dirname "$hook")"
  cat > "$hook" <<'HOOK'
#!/usr/bin/env bash
# Installed by tools/check.sh --install-hook. Skip once with: git push --no-verify
root="$(git rev-parse --show-toplevel)"
if [[ "${OS:-}" == "Windows_NT" ]] && command -v powershell.exe >/dev/null 2>&1; then
  exec powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$root/tools/check.ps1"
fi
status=0
bash "$root/tools/check.sh" || status=$?
if [[ $status -eq 3 && "$(uname -s)" == "Darwin" && "${DG_ALLOW_MAC_GRADLE:-}" != "1" ]]; then
  echo "pre-push: local Gradle check skipped on macOS; CI verify runs it." >&2
  exit 0
fi
exit $status
HOOK
  chmod +x "$hook"
  echo "Installed pre-push hook: $hook"
  exit 0
fi

PUBLISH_STATUS=false
[[ "${1:-}" == "--publish-status" ]] && PUBLISH_STATUS=true

# macOS: the project's Mac is a shared machine that also runs services, so the
# Gradle build does not run there by default. A green CI `verify` (Linux) posts
# `local-verified` by itself (docs/ci.md). Opt in for one run with
# DG_ALLOW_MAC_GRADLE=1, e.g. when a device or emulator check needs a local build.
if [[ "$(uname -s)" == "Darwin" && "${DG_ALLOW_MAC_GRADLE:-}" != "1" ]]; then
  echo "check.sh: Gradle does not run on macOS by default; let CI verify run, or set DG_ALLOW_MAC_GRADLE=1." >&2
  exit 3
fi

# --publish-status: after a pass, post the commit status `local-verified` (never
# `verify`, which only CI reports) on the exact SHA that was tested. Only for a
# clean tree whose HEAD is already on GitHub. See docs/ci.md.
if $PUBLISH_STATUS; then
  if [[ -n "$(git status --porcelain --untracked-files=normal)" ]]; then
    echo "--publish-status needs a clean working tree." >&2; exit 2
  fi
  TESTED_SHA="$(git rev-parse HEAD)"
  REPO="$(gh repo view --json nameWithOwner -q .nameWithOwner)"
  if ! gh api "repos/$REPO/commits/$TESTED_SHA" --silent 2>/dev/null; then
    echo "--publish-status needs HEAD ($TESTED_SHA) pushed to $REPO first." >&2; exit 2
  fi
fi

# Release builds fail closed without a signer; like CI, use the throwaway,
# never-distributed one.
FLAGS=(-PdeviceGuardUnpublishedReleaseSigner=true --build-cache --configuration-cache --configuration-cache-problems=warn)
started=$(date +%s)

# Hostile ambient values, exactly as in CI: they must not reach any build.
export DEVICE_GUARD_UPDATE_MANIFEST_URL=https://attacker.invalid/latest.json
export DEVICE_GUARD_UPDATE_PUBLIC_KEY=attacker-controlled

./gradlew "${FLAGS[@]}" \
  testDebugUnitTest testReleaseUnitTest testRemoteTestUnitTest \
  lintRelease lintRemoteTest \
  verifyRemoteTestIsolation verifyReleaseHardening verifyChannelDisabledRelease

# The publisher tests need the pinned QR dependency; keep it in a private venv.
VENV=.gradle/check-python-posix
[[ -x "$VENV/bin/python3" ]] || python3 -m venv "$VENV"
"$VENV/bin/python3" -m pip install -q --require-hashes --no-deps -r tools/requirements-provisioning.txt
"$VENV/bin/python3" -m unittest discover -s tools -p 'test_*.py'

DEVICE_GUARD_UPDATE_MANIFEST_URL=http://attacker.invalid/latest.json \
  ./gradlew -I gradle/pilot-update.init.gradle.kts "${FLAGS[@]}" \
  verifyPilotChannelForCi verifyReleaseHardening test lintRelease

echo "Local verify check passed in $(( $(date +%s) - started ))s."

if $PUBLISH_STATUS; then
  if [[ -n "$(git status --porcelain --untracked-files=normal)" || "$(git rev-parse HEAD)" != "$TESTED_SHA" ]]; then
    echo "Tree or HEAD changed during the check; not publishing a status." >&2
    exit 2
  fi
  elapsed=$(( $(date +%s) - started ))
  description="tools/check.sh passed on $(hostname -s 2>/dev/null || hostname) ($(uname -s)) in ${elapsed}s for ${TESTED_SHA:0:12}"
  gh api -X POST "repos/$REPO/statuses/$TESTED_SHA" \
    -f state=success -f context=local-verified -f description="${description:0:140}" --silent
  echo "Posted local-verified on $TESTED_SHA."
fi
