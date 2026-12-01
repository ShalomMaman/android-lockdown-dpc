#!/usr/bin/env python3
"""Local pilot release fallback (ADR 44): build, sign, verify and publish a
pilot release from the owner's machine when GitHub Actions is unavailable.

The normal path is the `Publish Pilot Release` workflow. This tool runs the same
gates with the same tools, in the same order:

  keystore identity -> pilotChannelRelease (tests, lint, signed APK, channel
  checks) -> release plan -> refuse existing names -> sign and verify the
  envelope -> offline in-place update drill -> draft release -> metadata PR ->
  metadata-only check and `local-verified` -> publish release -> merge metadata
  -> read back public metadata.

Keys live only in the OS keystore: Windows Credential Manager or the macOS
Keychain. They are never stored in a file. For the duration of one run they are
written to a fresh private temporary folder, because Gradle and openssl read
files, exactly as the workflow writes them to the ephemeral runner. That folder
is deleted in a `finally` block, whatever happens.

Usage (from the repository root, normally through tools/release-local.ps1 or
tools/release-local.sh, which set up the toolchain):

  python3 tools/release_local.py import-keys --keystore PATH --metadata-key PATH
  python3 tools/release_local.py check-keys
  python3 tools/release_local.py release [--notes TEXT] [--dry-run]
"""
from __future__ import annotations

import argparse
import base64
import getpass
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
SERVICE = "DeviceGuard/pilot-release"
# Names of the OS keystore entries. Values are bytes; text values are UTF-8.
SECRETS = {
    "signing-keystore": "the pilot APK signing keystore (PKCS12 file contents)",
    "signing-store-password": "the keystore password",
    "signing-key-alias": "the signing key alias",
    "signing-key-password": "the signing key password",
    "update-private-key": "the update-metadata private key (encrypted PEM)",
    "update-key-password": "the update-metadata key passphrase",
}


class ReleaseError(RuntimeError):
    pass


# --------------------------------------------------------------------------
# OS keystore access
# --------------------------------------------------------------------------

class WindowsCredentialStore:
    """Generic credentials in Windows Credential Manager (DPAPI-protected).

    A generic credential holds at most 2,560 bytes, so a value is stored as
    base64 chunks: `<name>/count` plus `<name>/0`, `<name>/1`, ...
    """

    CHUNK = 2000

    def __init__(self):
        import ctypes
        from ctypes import wintypes

        class FILETIME(ctypes.Structure):
            _fields_ = [("low", wintypes.DWORD), ("high", wintypes.DWORD)]

        class CREDENTIAL(ctypes.Structure):
            _fields_ = [
                ("Flags", wintypes.DWORD),
                ("Type", wintypes.DWORD),
                ("TargetName", wintypes.LPWSTR),
                ("Comment", wintypes.LPWSTR),
                ("LastWritten", FILETIME),
                ("CredentialBlobSize", wintypes.DWORD),
                ("CredentialBlob", ctypes.POINTER(ctypes.c_ubyte)),
                ("Persist", wintypes.DWORD),
                ("AttributeCount", wintypes.DWORD),
                ("Attributes", ctypes.c_void_p),
                ("TargetAlias", wintypes.LPWSTR),
                ("UserName", wintypes.LPWSTR),
            ]

        self.ctypes = ctypes
        self.CREDENTIAL = CREDENTIAL
        advapi = ctypes.WinDLL("advapi32", use_last_error=True)
        self.read = advapi.CredReadW
        self.read.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(ctypes.POINTER(CREDENTIAL))]
        self.read.restype = wintypes.BOOL
        self.write_ = advapi.CredWriteW
        self.write_.argtypes = [ctypes.POINTER(CREDENTIAL), wintypes.DWORD]
        self.write_.restype = wintypes.BOOL
        self.free = advapi.CredFree
        self.free.argtypes = [ctypes.c_void_p]

    def _target(self, name: str) -> str:
        return f"{SERVICE}/{name}"

    def _get_raw(self, target: str) -> bytes | None:
        ctypes = self.ctypes
        pointer = ctypes.POINTER(self.CREDENTIAL)()
        if not self.read(target, 1, 0, ctypes.byref(pointer)):  # CRED_TYPE_GENERIC
            return None
        try:
            cred = pointer.contents
            return bytes(cred.CredentialBlob[: cred.CredentialBlobSize])
        finally:
            self.free(pointer)

    def _put_raw(self, target: str, blob: bytes) -> None:
        ctypes = self.ctypes
        buffer = (ctypes.c_ubyte * len(blob)).from_buffer_copy(blob)
        cred = self.CREDENTIAL()
        cred.Type = 1  # CRED_TYPE_GENERIC
        cred.TargetName = target
        cred.CredentialBlobSize = len(blob)
        cred.CredentialBlob = ctypes.cast(buffer, ctypes.POINTER(ctypes.c_ubyte))
        cred.Persist = 2  # CRED_PERSIST_LOCAL_MACHINE: this user on this machine only
        cred.UserName = "device-guard"
        if not self.write_(ctypes.byref(cred), 0):
            raise ReleaseError(f"Credential Manager refused {target} (error {ctypes.get_last_error()})")

    def get(self, name: str) -> bytes | None:
        count = self._get_raw(self._target(f"{name}/count"))
        if count is None:
            return None
        chunks = []
        for index in range(int(count.decode("ascii"))):
            chunk = self._get_raw(self._target(f"{name}/{index}"))
            if chunk is None:
                raise ReleaseError(f"Credential Manager entry {name} is incomplete; import it again")
            chunks.append(chunk)
        return base64.b64decode(b"".join(chunks), validate=True)

    def put(self, name: str, value: bytes) -> None:
        encoded = base64.b64encode(value)
        chunks = [encoded[i : i + self.CHUNK] for i in range(0, len(encoded), self.CHUNK)] or [b""]
        for index, chunk in enumerate(chunks):
            self._put_raw(self._target(f"{name}/{index}"), chunk)
        self._put_raw(self._target(f"{name}/count"), str(len(chunks)).encode("ascii"))


class MacKeychainStore:
    """Generic passwords in the login Keychain (or the default Keychain)."""

    def get(self, name: str) -> bytes | None:
        result = subprocess.run(
            ["security", "find-generic-password", "-s", SERVICE, "-a", name, "-w"],
            capture_output=True, text=True,
        )
        if result.returncode != 0:
            return None
        return base64.b64decode(result.stdout.strip(), validate=True)

    def put(self, name: str, value: bytes) -> None:
        # -U updates an existing item. The value passes as an argument to
        # `security`, which the owner runs once, interactively.
        subprocess.run(
            ["security", "add-generic-password", "-U", "-s", SERVICE, "-a", name,
             "-w", base64.b64encode(value).decode("ascii")],
            check=True,
        )


def open_store():
    system = platform.system()
    if system == "Windows":
        return WindowsCredentialStore()
    if system == "Darwin":
        return MacKeychainStore()
    raise ReleaseError("The local release fallback supports only Windows and macOS keystores")


def load_secrets(store) -> dict[str, bytes]:
    values, missing = {}, []
    for name, description in SECRETS.items():
        value = store.get(name)
        if not value:
            missing.append(f"  {SERVICE}/{name}: {description}")
        else:
            values[name] = value
    if missing:
        raise ReleaseError(
            "The release keys are not in the OS keystore. The owner imports them once\n"
            "(see docs/release-local.md). Missing:\n" + "\n".join(missing)
        )
    return values


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------

def run(args: list[str], *, env: dict[str, str] | None = None, capture: bool = False, check: bool = True) -> str:
    print("+ " + " ".join(str(a) for a in args), flush=True)
    result = subprocess.run(
        [str(a) for a in args], cwd=ROOT, env=env, check=False,
        text=True, stdout=subprocess.PIPE if capture else None,
    )
    if check and result.returncode != 0:
        raise ReleaseError(f"Command failed ({result.returncode}): {args[0]} {args[1] if len(args) > 1 else ''}")
    return (result.stdout or "").strip() if capture else ""


def succeeds(args: list[str]) -> bool:
    return subprocess.run([str(a) for a in args], cwd=ROOT, capture_output=True).returncode == 0


def gradlew() -> str:
    return str(ROOT / ("gradlew.bat" if os.name == "nt" else "gradlew"))


def step(title: str, started: float) -> None:
    print(f"\n== [{time.monotonic() - started:6.0f}s] {title}", flush=True)


def private_dir() -> Path:
    path = Path(tempfile.mkdtemp(prefix="dg-release-"))
    if os.name != "nt":
        os.chmod(path, 0o700)
    else:
        # No inherited entries: other standard users cannot read the keys.
        # SYSTEM and Administrators can always read any file; a machine with
        # untrusted admins must not run this tool.
        user = os.environ["USERDOMAIN"] + "\\" + os.environ["USERNAME"]
        subprocess.run(["icacls", str(path), "/inheritance:r", "/grant:r", f"{user}:(OI)(CI)F"],
                       check=True, capture_output=True)
    return path


def destroy(path: Path) -> None:
    for item in path.rglob("*"):
        if item.is_file():
            try:
                item.write_bytes(b"\0" * item.stat().st_size)
            except OSError:
                pass
    shutil.rmtree(path, ignore_errors=True)


# --------------------------------------------------------------------------
# Commands
# --------------------------------------------------------------------------

def import_keys(args: argparse.Namespace) -> None:
    store = open_store()
    keystore = Path(args.keystore).read_bytes()
    metadata_key = Path(args.metadata_key).read_bytes()
    if b"ENCRYPTED" not in metadata_key:
        raise ReleaseError("The metadata key must be an encrypted PEM, as in the pilot-release environment")
    values = {
        "signing-keystore": keystore,
        "signing-store-password": getpass.getpass("Keystore password: ").encode(),
        "signing-key-alias": input("Signing key alias: ").strip().encode(),
        "signing-key-password": getpass.getpass("Signing key password: ").encode(),
        "update-private-key": metadata_key,
        "update-key-password": getpass.getpass("Metadata key passphrase: ").encode(),
    }
    for name, value in values.items():
        if not value:
            raise ReleaseError(f"{name} is empty")
        store.put(name, value)
    print(f"Imported {len(values)} entries under {SERVICE} into the OS keystore.")
    print("Now delete the source files you imported from, unless they are your offline backup.")


def check_keys(_: argparse.Namespace) -> None:
    load_secrets(open_store())
    print(f"All {len(SECRETS)} release entries are present under {SERVICE}.")


def release(args: argparse.Namespace) -> None:
    started = time.monotonic()
    secrets = load_secrets(open_store())
    repo = run(["gh", "repo", "view", "--json", "nameWithOwner", "-q", ".nameWithOwner"], capture=True)
    machine = platform.node() or "unknown"

    step("Require a clean tree at the current origin/main", started)
    if run(["git", "status", "--porcelain", "--untracked-files=normal"], capture=True):
        raise ReleaseError("The working tree is not clean")
    run(["git", "fetch", "--no-tags", "origin", "main"])
    head = run(["git", "rev-parse", "HEAD"], capture=True)
    if head != run(["git", "rev-parse", "origin/main"], capture=True):
        raise ReleaseError("HEAD is not the current origin/main; check out main and pull first")

    work = private_dir()
    try:
        keystore = work / "device-guard-pilot.keystore"
        metadata_key = work / "device-guard-pilot-update.pem"
        keystore.write_bytes(secrets["signing-keystore"])
        metadata_key.write_bytes(secrets["update-private-key"])
        out = work / "pilot-release"
        out.mkdir()
        env = dict(os.environ)
        env.update({
            "DEVICE_GUARD_PILOT_STORE_FILE": str(keystore),
            "DEVICE_GUARD_PILOT_STORE_PASSWORD": secrets["signing-store-password"].decode(),
            "DEVICE_GUARD_PILOT_KEY_ALIAS": secrets["signing-key-alias"].decode(),
            "DEVICE_GUARD_PILOT_KEY_PASSWORD": secrets["signing-key-password"].decode(),
            "DEVICE_GUARD_UPDATE_KEY_PASSWORD": secrets["update-key-password"].decode(),
        })
        for name in ("DEVICE_GUARD_UPDATE_MANIFEST_URL", "DEVICE_GUARD_UPDATE_PUBLIC_KEY"):
            env.pop(name, None)
        py = sys.executable

        step("Verify the pilot signing identity", started)
        run([py, "tools/verify_pilot_keystore.py", "--keystore", keystore,
             "--channel", "updates/pilot/channel.json",
             "--store-password-env", "DEVICE_GUARD_PILOT_STORE_PASSWORD",
             "--key-alias-env", "DEVICE_GUARD_PILOT_KEY_ALIAS"], env=env)

        step("Build and verify the enrolled pilot APK (tests, lint, signed APK)", started)
        run([gradlew(), "-I", "gradle/pilot-update.init.gradle.kts", "--build-cache",
             "clean", "pilotChannelRelease"], env=env)

        step("Create the fail-closed release plan", started)
        plan_file = work / "plan.txt"
        run([py, "tools/plan_pilot_release.py", "--apk", "app/build/outputs/apk/release/app-release.apk",
             "--channel", "updates/pilot/channel.json", "--current-manifest", "updates/pilot/latest.json",
             "--github-output", plan_file], env=env)
        plan = dict(line.split("=", 1) for line in plan_file.read_text(encoding="utf-8").splitlines() if "=" in line)
        tag, branch, asset = plan["tag"], plan["metadata_branch"], plan["asset_name"]

        step(f"Refuse existing names for {tag}", started)
        if succeeds(["gh", "release", "view", tag, "--repo", repo]):
            raise ReleaseError(f"Release {tag} already exists; releases are never overwritten")
        if succeeds(["git", "ls-remote", "--exit-code", "--tags", "origin", f"refs/tags/{tag}"]):
            raise ReleaseError(f"Tag {tag} already exists")
        if succeeds(["git", "ls-remote", "--exit-code", "--heads", "origin", f"refs/heads/{branch}"]):
            raise ReleaseError(f"Metadata branch {branch} already exists; inspect the prior run")

        step("Sign and verify the exact release envelope", started)
        apk = out / asset
        shutil.copyfile(ROOT / "app/build/outputs/apk/release/app-release.apk", apk)
        envelope = out / "latest.json"
        run([py, "tools/publish_update.py", "--apk", apk, "--apk-url", plan["release_url"],
             "--expected-package", plan["package_name"], "--expected-signer-sha256", plan["signer_sha256"],
             "--private-key", metadata_key, "--expected-metadata-key-sha256", plan["metadata_key_sha256"],
             "--key-passphrase-env", "DEVICE_GUARD_UPDATE_KEY_PASSWORD", "--output", envelope], env=env)
        verify_envelope = [
            py, "tools/verify_pilot_apk.py", "--apk", apk,
            "--expected-package", plan["package_name"], "--expected-version-code", plan["version_code"],
            "--expected-version-name", plan["version_name"], "--expected-signer-sha256", plan["signer_sha256"],
            "--expected-manifest-url", plan["manifest_url"],
            "--expected-public-key-file", plan["metadata_public_key"],
            "--expected-public-key-sha256", plan["metadata_key_sha256"],
            "--expected-apk-url", plan["release_url"], "--minimum-version-code", plan["current_version_code"],
        ]
        run(verify_envelope + ["--manifest", envelope], env=env)
        metadata_key.unlink()  # not needed past signing

        step("Rehearse the signed in-place update offline", started)
        drill = out / "update-drill.json"
        if plan.get("identity_reset") == "true":
            drill.write_text(json.dumps({
                "result": "identity-reset", "inPlaceUpdate": False,
                "fromPackage": plan["current_package_name"], "toPackage": plan["package_name"],
                "fromVersionCode": int(plan["current_version_code"]),
                "reason": "application ID changed; devices on the old ID must be re-enrolled",
            }, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        else:
            current = out / "current.apk"
            run(["curl", "--fail", "--location", "--max-redirs", "3", "--proto", "=https", "--tlsv1.2",
                 "--output", current, plan["current_apk_url"]])
            import hashlib
            data = current.read_bytes()
            if str(len(data)) != plan["current_apk_size"] or hashlib.sha256(data).hexdigest() != plan["current_apk_sha256"]:
                raise ReleaseError("The published current APK does not match its signed metadata")
            run([py, "tools/update_drill.py", "--from-apk", current, "--to-apk", apk, "--envelope", envelope,
                 "--metadata-public-key", plan["metadata_public_key"],
                 "--expected-metadata-key-sha256", plan["metadata_key_sha256"],
                 "--expected-package", plan["package_name"], "--expected-signer-sha256", plan["signer_sha256"],
                 "--expected-apk-url", plan["release_url"],
                 "--highest-authorized-version-code", plan["current_version_code"], "--record", drill], env=env)

        if args.dry_run:
            step("Dry run: every gate passed; nothing was published", started)
            return

        step("Create the draft release", started)
        notes = out / "release-notes.md"
        provenance = (f"Built locally on {machine} with tools/release_local.py because GitHub Actions "
                      f"was unavailable. Source commit {head}. ADR 44.")
        notes.write_text(((args.notes + "\n\n") if args.notes else "") + provenance + "\n", encoding="utf-8")
        run(["gh", "release", "create", tag, f"{apk}#{asset}", f"{envelope}#latest.json",
             f"{drill}#update-drill.json", "--repo", repo, "--target", head, "--title", plan["release_name"],
             "--draft", "--prerelease", "--notes-file", notes])

        step("Open the metadata pull request", started)
        tree = work / "metadata-tree"
        run(["git", "worktree", "add", "--quiet", "-b", branch, tree, head])
        try:
            shutil.copyfile(envelope, tree / "updates/pilot/latest.json")
            subprocess.run(["git", "add", "--", "updates/pilot/latest.json"], cwd=tree, check=True)
            subprocess.run(["git", "commit", "--quiet", "-m", f"Publish {tag} update metadata"], cwd=tree, check=True)
            metadata_sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=tree, check=True,
                                          capture_output=True, text=True).stdout.strip()
            subprocess.run(["git", "push", "--quiet", "origin", f"HEAD:refs/heads/{branch}"], cwd=tree, check=True)
        finally:
            run(["git", "worktree", "remove", "--force", tree], check=False)
        body = out / "metadata-pr.md"
        body.write_text(
            "## Release metadata\n\n"
            f"Publishes the signed update envelope for **Pilot {plan['version_name']}** "
            f"(`versionCode {plan['version_code']}`), built locally on {machine} (ADR 44).\n\n"
            "- The same gates as the release workflow passed: signer, metadata key, package, version, "
            "hash, size, URL, and the offline in-place update drill.\n"
            "- The release is published before this PR merges.\n\n"
            "## Hebrew summary\n\n"
            f"מעטפת חתומה לגרסת הפיילוט {plan['version_name']}, שנבנתה מקומית על {machine} כי GitHub Actions "
            "לא היה זמין. אותן בדיקות כמו ב-workflow עברו.\n", encoding="utf-8")
        pr_url = run(["gh", "pr", "create", "--repo", repo, "--base", "main", "--head", branch,
                      "--title", f"Publish {tag} update metadata", "--body-file", body], capture=True)

        step("Metadata-only check of the generated commit", started)
        if run(["git", "rev-parse", f"{metadata_sha}^"], capture=True) != head:
            raise ReleaseError("The metadata commit is not a direct child of the released commit")
        if run(["git", "diff", "--name-only", head, metadata_sha], capture=True) != "updates/pilot/latest.json":
            raise ReleaseError("The metadata commit changes more than updates/pilot/latest.json")
        committed = out / "committed-latest.json"
        committed.write_bytes(subprocess.run(["git", "show", f"{metadata_sha}:updates/pilot/latest.json"],
                                             cwd=ROOT, check=True, capture_output=True).stdout)
        if committed.read_bytes() != envelope.read_bytes():
            raise ReleaseError("The committed metadata differs from the verified envelope")
        run(verify_envelope + ["--manifest", committed], env=env)
        run([py, "tools/check_metadata_expiry.py", "--manifest", committed, "--min-days", "10"], env=env)
        run(["gh", "api", "-X", "POST", f"repos/{repo}/statuses/{metadata_sha}", "-f", "state=success",
             "-f", "context=local-verified",
             "-f", f"description=Metadata-only check by tools/release_local.py on {machine[:60]}",
             "--silent"])

        step("Publish the release before activating its metadata", started)
        run(["gh", "release", "edit", tag, "--repo", repo, "--draft=false", "--prerelease"])
        release_done = time.monotonic() - started

        step("Merge the metadata pull request", started)
        run(["gh", "pr", "merge", pr_url, "--repo", repo, "--auto", "--squash",
             "--match-head-commit", metadata_sha, "--delete-branch"])
        deadline = time.monotonic() + 600
        while True:
            state = json.loads(run(["gh", "pr", "view", pr_url, "--repo", repo, "--json", "state,headRefOid"],
                                   capture=True))
            if state["headRefOid"] != metadata_sha:
                raise ReleaseError("The metadata PR head no longer matches the verified commit")
            if state["state"] == "MERGED":
                break
            if state["state"] != "OPEN" or time.monotonic() > deadline:
                raise ReleaseError(f"The metadata PR is {state['state']} and not merged; inspect {pr_url}")
            time.sleep(10)

        step("Verify the active public metadata", started)
        public = run(["gh", "api", f"repos/{repo}/contents/updates/pilot/latest.json?ref=main", "--jq", ".content"],
                     capture=True)
        if base64.b64decode(public) != envelope.read_bytes():
            raise ReleaseError("Public latest.json on main differs from the verified envelope")
        total = time.monotonic() - started
        print(f"\nReleased {tag}: installable after {release_done:.0f}s, channel active after {total:.0f}s.")
    finally:
        destroy(work)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    imp = commands.add_parser("import-keys", help="one-time owner step: store the release keys in the OS keystore")
    imp.add_argument("--keystore", required=True, help="pilot signing keystore (PKCS12)")
    imp.add_argument("--metadata-key", required=True, help="encrypted update-metadata private key (PEM)")
    imp.set_defaults(func=import_keys)
    commands.add_parser("check-keys", help="confirm that every release entry is present").set_defaults(func=check_keys)
    rel = commands.add_parser("release", help="build, verify and publish a pilot release")
    rel.add_argument("--notes", default="", help="optional release notes")
    rel.add_argument("--dry-run", action="store_true", help="run every gate, publish nothing")
    rel.set_defaults(func=release)
    args = parser.parse_args(argv)
    try:
        args.func(args)
    except ReleaseError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
