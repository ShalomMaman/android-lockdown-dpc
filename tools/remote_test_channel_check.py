#!/usr/bin/env python3
"""End-to-end check of the remote-test update channel build switch.

Uses only throwaway material made in a temporary directory: a P-256 metadata
key (openssl) and a remote-test keystore (keytool). Never use either for a
real channel. The check proves that:

* a remoteTest build with half a channel, a malformed key, no signer pin, a
  wrong signer pin, the clone-local keystore, no versionCode or a missing
  explicit keystore fails before building;
* a debug build ignores the remote-test settings;
* a complete channel compiles the exact URL and key into the remoteTest APK,
  with the pinned signer and the raised versionCode;
* tools/publish_update.py --remote-test signs a manifest for that APK, and
  tools/verify_pilot_apk.py binds APK, channel and manifest together.

Run from the repository root:  python3 tools/remote_test_channel_check.py
It needs a JDK, the Android SDK build tools and openssl, like the release checks.
"""

from __future__ import annotations

import base64
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import publish_update  # noqa: E402
import verify_pilot_apk  # noqa: E402

MANIFEST_URL = "https://updates.example.test/updates/remotetest/manifest.json"
APK_URL = "https://updates.example.test/updates/remotetest/apk/device-guard-remotetest-check.apk"
PACKAGE = "il.co.shalommaman.deviceguard.remotetest"
APK = ROOT / "app/build/outputs/apk/remoteTest/app-remoteTest.apk"
SETTINGS = (
    "DEVICE_GUARD_REMOTE_TEST_UPDATE_MANIFEST_URL",
    "DEVICE_GUARD_REMOTE_TEST_UPDATE_PUBLIC_KEY",
    "DEVICE_GUARD_REMOTE_TEST_APK_SIGNER_SHA256",
    "DEVICE_GUARD_REMOTE_TEST_VERSION_CODE",
    "DEVICE_GUARD_REMOTE_TEST_KEYSTORE",
)


def run(command: list[str], **kwargs) -> subprocess.CompletedProcess[str]:
    return subprocess.run(command, cwd=ROOT, text=True, capture_output=True, **kwargs)


def gradle(properties: dict[str, str], *tasks: str) -> subprocess.CompletedProcess[str]:
    wrapper = ROOT / ("gradlew.bat" if os.name == "nt" else "gradlew")
    # Ambient settings must not leak into a case; only the explicit -P values count.
    environment = {key: value for key, value in os.environ.items() if key not in SETTINGS}
    arguments = [f"-P{name}={value}" for name, value in properties.items()]
    return run([str(wrapper), "--no-configuration-cache", "-q", *arguments, *tasks], env=environment)


def expect_failure(label: str, properties: dict[str, str], message: str) -> None:
    result = gradle(properties, ":app:verifyRemoteTestUpdateChannel")
    output = result.stdout + result.stderr
    if result.returncode == 0 or message not in output:
        raise SystemExit(f"FAIL {label}: expected a refusal containing {message!r}\n{output[-3000:]}")
    print(f"ok   {label}: refused")


def main() -> int:
    for tool in ("openssl", "keytool"):
        if shutil.which(tool) is None:
            raise SystemExit(f"{tool} is required")
    with tempfile.TemporaryDirectory(prefix="dg-remote-test-channel-") as directory:
        work = Path(directory)
        private_key = work / "test-only-metadata.pem"
        keystore = work / "test-only-remote-test.p12"
        subprocess.run(
            ["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256",
             "-out", str(private_key)], check=True, capture_output=True,
        )
        public_der = subprocess.run(
            ["openssl", "pkey", "-in", str(private_key), "-pubout", "-outform", "DER"],
            check=True, capture_output=True,
        ).stdout
        public_pem = work / "test-only-metadata.pub"
        public_pem.write_text(
            "-----BEGIN PUBLIC KEY-----\n" + base64.encodebytes(public_der).decode("ascii")
            + "-----END PUBLIC KEY-----\n"
        )
        public_key = base64.b64encode(public_der).decode("ascii")
        key_sha256 = hashlib.sha256(public_der).hexdigest()
        p384_der = subprocess.run(
            "openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 | openssl pkey -pubout -outform DER",
            shell=True, check=True, capture_output=True,
        ).stdout
        subprocess.run(
            ["keytool", "-genkeypair", "-keystore", str(keystore), "-storetype", "PKCS12",
             "-storepass", "android", "-alias", "remote-test", "-keyalg", "RSA", "-keysize", "2048",
             "-validity", "30", "-dname", "CN=Device Guard Remote Test Channel Check"],
            check=True, capture_output=True,
        )
        certificate = subprocess.run(
            ["keytool", "-exportcert", "-keystore", str(keystore), "-storepass", "android",
             "-alias", "remote-test"], check=True, capture_output=True,
        ).stdout
        signer_sha256 = hashlib.sha256(certificate).hexdigest()
        with open(ROOT / "app/build.gradle.kts", encoding="utf-8") as script:
            source_version = int(next(
                line.split("=")[1] for line in script if line.strip().startswith("versionCode =")
            ))
        version_code = source_version + 1

        complete = {
            "deviceGuardRemoteTestUpdateManifestUrl": MANIFEST_URL,
            "deviceGuardRemoteTestUpdatePublicKey": public_key,
            "deviceGuardRemoteTestApkSignerSha256": signer_sha256,
            "deviceGuardRemoteTestVersionCode": str(version_code),
            "deviceGuardRemoteTestKeystore": str(keystore),
        }

        def without(*names: str, **changes: str) -> dict[str, str]:
            values = {key: value for key, value in complete.items() if key not in names}
            values.update(changes)
            return values

        expect_failure("URL without key", without("deviceGuardRemoteTestUpdatePublicKey"), "or neither")
        expect_failure("key without URL", without("deviceGuardRemoteTestUpdateManifestUrl"), "or neither")
        expect_failure(
            "plain HTTP URL",
            without(deviceGuardRemoteTestUpdateManifestUrl=MANIFEST_URL.replace("https:", "http:")),
            "clean HTTPS URL",
        )
        expect_failure(
            "P-384 key",
            without(deviceGuardRemoteTestUpdatePublicKey=base64.b64encode(p384_der).decode("ascii")),
            "EC P-256",
        )
        expect_failure("no signer pin", without("deviceGuardRemoteTestApkSignerSha256"), "SIGNER_SHA256")
        expect_failure(
            "channel on the clone-local keystore",
            without("deviceGuardRemoteTestKeystore"),
            "DEVICE_GUARD_REMOTE_TEST_KEYSTORE",
        )
        expect_failure(
            "channel without a versionCode", without("deviceGuardRemoteTestVersionCode"),
            "DEVICE_GUARD_REMOTE_TEST_VERSION_CODE",
        )
        expect_failure(
            "wrong signer pin", without(deviceGuardRemoteTestApkSignerSha256="00" * 32), "cannot install",
        )
        expect_failure(
            "missing explicit keystore",
            without(deviceGuardRemoteTestKeystore=str(work / "missing.p12")),
            "never generated",
        )
        expect_failure(
            "versionCode not raised",
            without(deviceGuardRemoteTestVersionCode=str(source_version)),
            "above the source versionCode",
        )

        result = gradle(without("deviceGuardRemoteTestUpdatePublicKey"), ":app:preDebugBuild")
        if result.returncode != 0:
            raise SystemExit(f"FAIL debug build read remote-test settings\n{result.stderr[-3000:]}")
        print("ok   debug build ignores remote-test settings")

        result = gradle(complete, ":app:assembleRemoteTest")
        if result.returncode != 0:
            raise SystemExit(f"FAIL complete channel build\n{(result.stdout + result.stderr)[-3000:]}")
        version_name = next(
            line.split('"')[1] for line in (ROOT / "app/build.gradle.kts").read_text(encoding="utf-8").splitlines()
            if line.strip().startswith("versionName =")
        )
        common = [
            "--apk", str(APK), "--expected-package", PACKAGE,
            "--expected-version-code", str(version_code), "--expected-version-name", version_name,
            "--expected-signer-sha256", signer_sha256,
            "--expected-manifest-url", MANIFEST_URL,
            "--expected-public-key-file", str(public_pem), "--expected-public-key-sha256", key_sha256,
        ]
        if verify_pilot_apk.main(common) != 0:
            raise SystemExit("FAIL compiled remote-test channel does not match")
        # The health report shows BuildConfig.VERSION_CODE, so it must follow the override too.
        compiled = verify_pilot_apk.read_compiled_build_config(
            APK, publish_update.find_android_build_tool("dexdump", None))
        if compiled.get("VERSION_CODE") != str(version_code):
            raise SystemExit(
                f"FAIL compiled BuildConfig.VERSION_CODE is {compiled.get('VERSION_CODE')}, not {version_code}")
        print("ok   remoteTest APK embeds the channel, signer and versionCode")

        manifest = work / "manifest.json"
        result = run([
            sys.executable, str(ROOT / "tools/publish_update.py"), "--remote-test",
            "--apk", str(APK), "--apk-url", APK_URL, "--expected-package", PACKAGE,
            "--expected-signer-sha256", signer_sha256, "--private-key", str(private_key),
            "--expected-metadata-key-sha256", key_sha256, "--output", str(manifest), "--first-release",
        ])
        if result.returncode != 0:
            raise SystemExit(f"FAIL publish_update.py --remote-test\n{result.stderr}")
        if verify_pilot_apk.main(common + ["--manifest", str(manifest), "--expected-apk-url", APK_URL]) != 0:
            raise SystemExit("FAIL signed manifest does not bind the APK")
        print("ok   publish_update.py --remote-test signed a manifest that binds the APK")

        def republish(apk_url: str, output: str) -> subprocess.CompletedProcess[str]:
            return run([
                sys.executable, str(ROOT / "tools/publish_update.py"), "--remote-test",
                "--apk", str(APK), "--apk-url", apk_url, "--expected-package", PACKAGE,
                "--expected-signer-sha256", signer_sha256, "--private-key", str(private_key),
                "--expected-metadata-key-sha256", key_sha256, "--output", str(work / output),
                "--previous-manifest", str(manifest),
            ])

        result = republish(APK_URL, "renewed.json")
        if result.returncode != 0:
            raise SystemExit(f"FAIL renewing the published APK was refused\n{result.stderr}")
        print("ok   publish_update.py renews the manifest of exactly the published APK")
        result = republish(APK_URL.replace("-check.apk", "-other.apk"), "same.json")
        if result.returncode == 0 or "not above the published versionCode" not in result.stderr:
            raise SystemExit(f"FAIL the same versionCode under another URL was accepted\n{result.stderr}")
        print("ok   publish_update.py refuses a same-versionCode APK that is not a renewal")

        result = run([
            sys.executable, str(ROOT / "tools/publish_update.py"),
            "--apk", str(APK), "--apk-url", APK_URL, "--expected-package", PACKAGE,
            "--expected-signer-sha256", signer_sha256, "--private-key", str(private_key),
            "--expected-metadata-key-sha256", key_sha256, "--output", str(work / "refused.json"),
        ])
        if result.returncode == 0 or "lab package identity" not in result.stderr:
            raise SystemExit(f"FAIL the default (release) path accepted a lab APK\n{result.stderr}")
        print("ok   default publish path still refuses the lab APK")
    print("Remote-test update channel check passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
