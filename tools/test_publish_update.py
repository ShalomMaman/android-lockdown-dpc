#!/usr/bin/env python3

import argparse
import base64
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock
from zipfile import BadZipFile

import publish_update
import verify_release_apk


class PublishUpdateTest(unittest.TestCase):
    def test_rejects_non_https_and_credentialed_urls(self) -> None:
        invalid = (
            "http://updates.example.test/app.apk",
            "https://user@updates.example.test/app.apk",
            "https://updates.example.test/app.apk#fragment",
        )
        for value in invalid:
            with self.subTest(value=value), self.assertRaises(publish_update.PublishError):
                publish_update.validate_https_url(value)

    def test_payload_is_canonical_and_contains_required_schema(self) -> None:
        payload = publish_update.canonical_payload(
            "com.example.lockdowndpc",
            9,
            "0.5.0",
            "https://updates.example.test/app.apk",
            "ab" * 32,
            1234,
            1_799_999_940,
            1_800_000_000,
        )

        self.assertEqual(payload, json.dumps(json.loads(payload), separators=(",", ":"), sort_keys=True).encode())
        self.assertEqual(1, json.loads(payload)["schemaVersion"])

    def test_signer_preflight_requires_exactly_the_expected_certificate(self) -> None:
        certificate = b"expected-pilot-certificate"
        expected = hashlib.sha256(certificate).hexdigest()
        encoded = base64.b64encode(certificate).decode("ascii")
        accepted = mock.Mock(
            returncode=0,
            stdout=f"-----BEGIN CERTIFICATE-----\n{encoded}\n-----END CERTIFICATE-----\n",
            stderr="",
        )
        with mock.patch.object(
            publish_update.subprocess, "run", return_value=accepted
        ) as run:
            publish_update.verify_apk_signer(Path("app.apk"), Path("apksigner"), expected)
        self.assertEqual(
            ["apksigner", "verify", "--print-certs-pem", "app.apk"],
            [str(value) for value in run.call_args.args[0]],
        )

        rejected_certificate = b"unexpected-runner-certificate"
        rejected_digest = hashlib.sha256(rejected_certificate).hexdigest()
        rejected = mock.Mock(
            returncode=0,
            stdout=(
                "-----BEGIN CERTIFICATE-----\n"
                f"{base64.b64encode(rejected_certificate).decode('ascii')}\n"
                "-----END CERTIFICATE-----\n"
            ),
            stderr="",
        )
        with (
            mock.patch.object(publish_update.subprocess, "run", return_value=rejected),
            self.assertRaisesRegex(
                publish_update.PublishError,
                f"expected {expected}, observed {rejected_digest}",
            ),
        ):
            publish_update.verify_apk_signer(Path("app.apk"), Path("apksigner"), expected)

    def test_signer_preflight_rejects_multiple_signers(self) -> None:
        first = base64.b64encode(b"first-certificate").decode("ascii")
        second = base64.b64encode(b"second-certificate").decode("ascii")
        expected = "ab" * 32
        result = mock.Mock(
            returncode=0,
            stdout=(
                f"-----BEGIN CERTIFICATE-----\n{first}\n-----END CERTIFICATE-----\n"
                f"-----BEGIN CERTIFICATE-----\n{second}\n-----END CERTIFICATE-----\n"
            ),
            stderr="",
        )
        with (
            mock.patch.object(publish_update.subprocess, "run", return_value=result),
            self.assertRaises(publish_update.PublishError),
        ):
            publish_update.verify_apk_signer(Path("app.apk"), Path("apksigner"), expected)

        duplicate = mock.Mock(
            returncode=0,
            stdout=(
                f"-----BEGIN CERTIFICATE-----\n{first}\n-----END CERTIFICATE-----\n"
                f"-----BEGIN CERTIFICATE-----\n{first}\n-----END CERTIFICATE-----\n"
            ),
            stderr="",
        )
        with (
            mock.patch.object(publish_update.subprocess, "run", return_value=duplicate),
            self.assertRaises(publish_update.PublishError),
        ):
            publish_update.verify_apk_signer(Path("app.apk"), Path("apksigner"), expected)

    def test_refuses_to_replace_existing_output_without_force(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "manifest.json"
            output.write_bytes(b"original")

            with self.assertRaises(publish_update.PublishError):
                publish_update.write_atomic(output, b"replacement", force=False)

            self.assertEqual(b"original", output.read_bytes())

    def test_openssl_passin_is_non_interactive_and_does_not_read_the_secret(self) -> None:
        self.assertEqual("pass:", publish_update.openssl_passin(None))
        secret = "not-observed-by-the-tool"
        with mock.patch.dict("os.environ", {"UPDATE_KEY_PASSWORD": secret}, clear=False):
            self.assertEqual(
                "env:UPDATE_KEY_PASSWORD",
                publish_update.openssl_passin("UPDATE_KEY_PASSWORD"),
            )
        with self.assertRaises(publish_update.PublishError):
            publish_update.openssl_passin("INVALID-NAME")

    def test_signing_passes_only_the_environment_reference_to_openssl(self) -> None:
        key_checked = mock.Mock(
            returncode=0,
            stdout=b"ASN1 OID: prime256v1\nNIST CURVE: P-256\n",
        )
        signed = mock.Mock(returncode=0, stdout=b"der-signature")
        with (
            tempfile.TemporaryDirectory() as directory,
            mock.patch.dict("os.environ", {"UPDATE_KEY_PASSWORD": "secret"}, clear=False),
            mock.patch.object(
                publish_update.subprocess,
                "run",
                side_effect=[key_checked, signed],
            ) as runner,
        ):
            result = publish_update.sign_payload(
                b"payload",
                Path(directory) / "key.pem",
                "UPDATE_KEY_PASSWORD",
            )

        self.assertEqual(b"der-signature", result)
        self.assertEqual(2, runner.call_count)
        for call in runner.call_args_list:
            command = call.args[0]
            self.assertIn("env:UPDATE_KEY_PASSWORD", command)
            self.assertNotIn("secret", command)

    def test_signing_rejects_a_non_p256_ec_key(self) -> None:
        wrong_curve = mock.Mock(returncode=0, stdout=b"ASN1 OID: secp384r1\n")
        with (
            mock.patch.object(publish_update.subprocess, "run", return_value=wrong_curve),
            self.assertRaises(publish_update.PublishError),
        ):
            publish_update.sign_payload(b"payload", Path("key.pem"), None)

    def test_publish_builds_decodable_envelope_without_copying_key(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            apk = root / "release.apk"
            key = root / "offline.pem"
            output = root / "update.json"
            apk.write_bytes(b"signed-apk-placeholder")
            key.write_text("external key placeholder")
            args = argparse.Namespace(
                apk=apk,
                apk_url="https://updates.example.test/app.apk",
                expected_package="com.example.lockdowndpc",
                expected_signer_sha256="ab" * 32,
                expected_metadata_key_sha256="ef" * 32,
                private_key=key,
                key_passphrase_env=None,
                output=output,
                valid_for_hours=1,
                aapt2=Path("/unused/aapt2"),
                apksigner=Path("/unused/apksigner"),
                force=False,
            )

            with (
                mock.patch.object(
                    publish_update,
                    "find_android_build_tool",
                    side_effect=lambda name, explicit: Path(f"/mock/{name}"),
                ),
                mock.patch.object(
                    publish_update,
                    "read_apk_identity",
                    return_value=("com.example.lockdowndpc", 9, "0.5.0"),
                ),
                mock.patch.object(publish_update, "verify_apk_signer"),
                mock.patch.object(
                    verify_release_apk,
                    "verify_release",
                    return_value={"REMOTE_ENROLMENT_ENABLED": "false"},
                ) as release_verifier,
                mock.patch.object(
                    publish_update,
                    "metadata_public_key_sha256",
                    return_value="ef" * 32,
                ),
                mock.patch.object(publish_update, "sign_payload", return_value=b"der-signature"),
            ):
                summary = publish_update.publish(args, now_epoch_seconds=1_800_000_000)

            release_verifier.assert_called_once_with(
                apk.resolve(),
                Path("/mock/aapt2"),
                Path("/mock/dexdump"),
            )

            envelope = json.loads(output.read_text())
            payload = json.loads(_decode_url_base64(envelope["payload"]))
            self.assertEqual("com.example.lockdowndpc", payload["packageName"])
            self.assertEqual(1_800_000_000, payload["issuedAt"])
            self.assertEqual(1_800_003_600, payload["expiresAt"])
            self.assertEqual(b"der-signature", _decode_url_base64(envelope["signature"]))
            self.assertEqual(9, summary["versionCode"])
            self.assertEqual("ab" * 32, summary["signerSha256"])
            self.assertEqual("ef" * 32, summary["metadataKeySha256"])
            self.assertNotIn(key.read_text(), output.read_text())

    def test_publish_rejects_an_unexpected_package_before_signing(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            apk = root / "release.apk"
            key = root / "offline.pem"
            apk.write_bytes(b"apk")
            key.write_text("key")
            args = argparse.Namespace(
                apk=apk,
                apk_url="https://updates.example.test/app.apk",
                expected_package="com.example.lockdowndpc",
                expected_signer_sha256="ab" * 32,
                expected_metadata_key_sha256="ef" * 32,
                private_key=key,
                key_passphrase_env=None,
                output=root / "update.json",
                valid_for_hours=1,
                aapt2=None,
                apksigner=None,
                force=False,
            )
            with (
                mock.patch.object(
                    publish_update,
                    "find_android_build_tool",
                    return_value=Path("/mock/aapt2"),
                ),
                mock.patch.object(
                    publish_update,
                    "read_apk_identity",
                    return_value=("com.attacker.app", 9, "0.5.0"),
                ),
                mock.patch.object(publish_update, "sign_payload") as signer,
                self.assertRaises(publish_update.PublishError),
            ):
                publish_update.publish(args, now_epoch_seconds=1_800_000_000)
            signer.assert_not_called()

    def test_publish_blocks_signing_when_release_verification_fails(self) -> None:
        failures = (
            (
                verify_release_apk.VerificationError("release enables debuggable"),
                "release APK verification failed: release enables debuggable",
            ),
            (
                verify_release_apk.VerificationError("release DEX contains lab-only code"),
                "release APK verification failed: release DEX contains lab-only code",
            ),
            (
                subprocess.CalledProcessError(1, ["aapt2"]),
                "release APK verification failed:",
            ),
            (
                BadZipFile("File is not a zip file"),
                "release APK verification failed: File is not a zip file",
            ),
        )
        for error, expected_message in failures:
            with self.subTest(error=type(error).__name__, detail=str(error)):
                with tempfile.TemporaryDirectory() as directory:
                    root = Path(directory)
                    apk = root / "release.apk"
                    key = root / "offline.pem"
                    output = root / "update.json"
                    apk.write_bytes(b"apk")
                    key.write_text("key")
                    args = argparse.Namespace(
                        apk=apk,
                        apk_url="https://updates.example.test/app.apk",
                        expected_package="com.example.lockdowndpc",
                        expected_signer_sha256="ab" * 32,
                        expected_metadata_key_sha256="ef" * 32,
                        private_key=key,
                        key_passphrase_env=None,
                        output=output,
                        valid_for_hours=1,
                        aapt2=Path("/unused/aapt2"),
                        apksigner=Path("/unused/apksigner"),
                        dexdump=Path("/unused/dexdump"),
                        force=False,
                    )
                    with (
                        mock.patch.object(
                            publish_update,
                            "find_android_build_tool",
                            side_effect=lambda name, explicit: Path(f"/mock/{name}"),
                        ),
                        mock.patch.object(
                            publish_update,
                            "read_apk_identity",
                            return_value=("com.example.lockdowndpc", 9, "0.5.0"),
                        ),
                        mock.patch.object(publish_update, "verify_apk_signer"),
                        mock.patch.object(
                            verify_release_apk,
                            "verify_release",
                            side_effect=error,
                        ) as release_verifier,
                        mock.patch.object(
                            publish_update,
                            "metadata_public_key_sha256",
                            return_value="ef" * 32,
                        ) as metadata_key,
                        mock.patch.object(publish_update, "sign_payload") as signer,
                        self.assertRaisesRegex(publish_update.PublishError, expected_message),
                    ):
                        publish_update.publish(args, now_epoch_seconds=1_800_000_000)

                    release_verifier.assert_called_once_with(
                        apk.resolve(),
                        Path("/mock/aapt2"),
                        Path("/mock/dexdump"),
                    )
                    metadata_key.assert_not_called()
                    signer.assert_not_called()
                    self.assertFalse(output.exists())

    def test_publish_proceeds_when_release_verification_succeeds(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            apk = root / "release.apk"
            key = root / "offline.pem"
            output = root / "update.json"
            apk.write_bytes(b"verified-release-apk")
            key.write_text("external key placeholder")
            args = argparse.Namespace(
                apk=apk,
                apk_url="https://updates.example.test/app.apk",
                expected_package="com.example.lockdowndpc",
                expected_signer_sha256="ab" * 32,
                expected_metadata_key_sha256="ef" * 32,
                private_key=key,
                key_passphrase_env=None,
                output=output,
                valid_for_hours=1,
                aapt2=Path("/unused/aapt2"),
                apksigner=Path("/unused/apksigner"),
                dexdump=Path("/unused/dexdump"),
                force=False,
            )
            with (
                mock.patch.object(
                    publish_update,
                    "find_android_build_tool",
                    side_effect=lambda name, explicit: Path(f"/mock/{name}"),
                ) as find_tool,
                mock.patch.object(
                    publish_update,
                    "read_apk_identity",
                    return_value=("com.example.lockdowndpc", 9, "0.5.0"),
                ),
                mock.patch.object(publish_update, "verify_apk_signer"),
                mock.patch.object(
                    verify_release_apk,
                    "verify_release",
                    return_value={"REMOTE_ENROLMENT_ENABLED": "false"},
                ) as release_verifier,
                mock.patch.object(
                    publish_update,
                    "metadata_public_key_sha256",
                    return_value="ef" * 32,
                ),
                mock.patch.object(
                    publish_update,
                    "sign_payload",
                    return_value=b"der-signature",
                ) as signer,
            ):
                summary = publish_update.publish(args, now_epoch_seconds=1_800_000_000)

            find_tool.assert_any_call("dexdump", Path("/unused/dexdump"))
            release_verifier.assert_called_once_with(
                apk.resolve(),
                Path("/mock/aapt2"),
                Path("/mock/dexdump"),
            )
            signer.assert_called_once()
            self.assertTrue(output.is_file())
            self.assertEqual("com.example.lockdowndpc", summary["packageName"])
            self.assertEqual(9, summary["versionCode"])

    def test_parse_args_accepts_optional_dexdump_override(self) -> None:
        base_argv = [
            "--apk", "release.apk",
            "--apk-url", "https://updates.example.test/app.apk",
            "--expected-package", "com.example.lockdowndpc",
            "--expected-signer-sha256", "ab" * 32,
            "--private-key", "offline.pem",
            "--expected-metadata-key-sha256", "ef" * 32,
            "--output", "update.json",
        ]
        default_args = publish_update.parse_args(base_argv)
        self.assertIsNone(default_args.dexdump)

        override_args = publish_update.parse_args(base_argv + ["--dexdump", "/opt/sdk/dexdump"])
        self.assertEqual(Path("/opt/sdk/dexdump"), override_args.dexdump)


class PublishRemoteTestTest(unittest.TestCase):
    """--remote-test publishes lab APKs without weakening the release path."""

    KEY_DER = b"test-only-metadata-public-key-der"
    KEY_SHA256 = hashlib.sha256(KEY_DER).hexdigest()
    PACKAGE = "il.co.shalommaman.deviceguard.remotetest"
    URL = "https://updates.example.test/updates/remotetest/manifest.json"

    def fields(self, **overrides: str) -> dict[str, str]:
        fields = {
            "REMOTE_ENROLMENT_ENABLED": "true",
            "UPDATE_MANIFEST_URL": self.URL,
            "UPDATE_PUBLIC_KEY": base64.b64encode(self.KEY_DER).decode("ascii"),
        }
        fields.update(overrides)
        return fields

    def check(
        self,
        fields: dict[str, str],
        package: str = PACKAGE,
        application: str = "    A: android:debuggable(0x0101000f)=false\n",
    ) -> None:
        import verify_pilot_apk

        xmltree = "N: android=http://schemas.android.com/apk/res/android\n  E: application (line=1)\n" + application
        with (
            mock.patch.object(publish_update.subprocess, "check_output", return_value=xmltree),
            mock.patch.object(verify_pilot_apk, "read_compiled_build_config", return_value=fields),
        ):
            publish_update.verify_remote_test_build(
                Path("lab.apk"), Path("/mock/aapt2"), Path("/mock/dexdump"), package, self.KEY_SHA256,
            )

    def test_accepts_a_lab_apk_with_the_approved_channel(self) -> None:
        self.check(self.fields())

    def test_rejects_the_release_package(self) -> None:
        with self.assertRaisesRegex(publish_update.PublishError, "requires a .remotetest package"):
            self.check(self.fields(), package="il.co.shalommaman.deviceguard")

    def test_rejects_an_apk_without_a_channel(self) -> None:
        for missing in ("UPDATE_MANIFEST_URL", "UPDATE_PUBLIC_KEY"):
            with self.subTest(missing=missing):
                with self.assertRaisesRegex(publish_update.PublishError, "could never update again"):
                    self.check(self.fields(**{missing: ""}))

    def test_rejects_an_apk_bound_to_another_metadata_key(self) -> None:
        other = base64.b64encode(b"another-key").decode("ascii")
        with self.assertRaisesRegex(publish_update.PublishError, "different update public key"):
            self.check(self.fields(UPDATE_PUBLIC_KEY=other))

    def test_rejects_an_unclean_manifest_url(self) -> None:
        with self.assertRaisesRegex(publish_update.PublishError, "unclean update manifest URL"):
            self.check(self.fields(UPDATE_MANIFEST_URL="http://updates.example.test/manifest.json"))

    def test_rejects_a_non_remote_test_build(self) -> None:
        with self.assertRaisesRegex(publish_update.PublishError, "not a remote-test build"):
            self.check(self.fields(REMOTE_ENROLMENT_ENABLED="false"))

    def test_rejects_a_debuggable_apk(self) -> None:
        with self.assertRaisesRegex(publish_update.PublishError, "enables debuggable"):
            self.check(self.fields(), application="    A: android:debuggable(0x0101000f)=true\n")

    def publish(self, remote_test: bool) -> tuple[mock.MagicMock, mock.MagicMock]:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            apk = root / "lab.apk"
            key = root / "offline.pem"
            apk.write_bytes(b"lab-apk")
            key.write_text("external key placeholder")
            args = argparse.Namespace(
                apk=apk, apk_url="https://updates.example.test/apk/lab.apk",
                expected_package=self.PACKAGE, expected_signer_sha256="ab" * 32,
                expected_metadata_key_sha256=self.KEY_SHA256, private_key=key,
                key_passphrase_env=None, output=root / "manifest.json", valid_for_hours=1,
                aapt2=None, apksigner=None, dexdump=None, force=False, remote_test=remote_test,
                previous_manifest=None, first_release=remote_test,
            )
            with (
                mock.patch.object(
                    publish_update, "find_android_build_tool",
                    side_effect=lambda name, explicit: Path(f"/mock/{name}"),
                ),
                mock.patch.object(publish_update, "read_apk_identity", return_value=(self.PACKAGE, 28, "0.7.6")),
                mock.patch.object(publish_update, "verify_apk_signer"),
                mock.patch.object(
                    verify_release_apk, "verify_release",
                    side_effect=verify_release_apk.VerificationError("release uses the lab package identity"),
                ) as release_verifier,
                mock.patch.object(publish_update, "verify_remote_test_build") as lab_verifier,
                mock.patch.object(publish_update, "metadata_public_key_sha256", return_value=self.KEY_SHA256),
                mock.patch.object(publish_update, "sign_payload", return_value=b"der-signature"),
            ):
                try:
                    publish_update.publish(args, now_epoch_seconds=1_800_000_000)
                except publish_update.PublishError:
                    pass
                return release_verifier, lab_verifier

    def test_remote_test_mode_replaces_only_the_hardening_check(self) -> None:
        release_verifier, lab_verifier = self.publish(remote_test=True)
        release_verifier.assert_not_called()
        lab_verifier.assert_called_once()
        self.assertEqual(self.PACKAGE, lab_verifier.call_args.args[3])
        self.assertEqual(self.KEY_SHA256, lab_verifier.call_args.args[4])

    def test_default_mode_still_refuses_a_lab_package(self) -> None:
        release_verifier, lab_verifier = self.publish(remote_test=False)
        release_verifier.assert_called_once()
        lab_verifier.assert_not_called()

    APK_URL = "https://updates.example.test/updates/remotetest/apk/lab-28.apk"

    @classmethod
    def write_manifest(cls, path: Path, version_code: int, sha: str = "aa" * 32, size: int = 100) -> Path:
        payload = json.dumps({
            "versionCode": version_code, "apkSha256": sha, "apkSize": size, "apkUrl": cls.APK_URL,
        }).encode()
        path.write_text(json.dumps({
            "payload": base64.urlsafe_b64encode(payload).decode().rstrip("="),
            "signature": "c2ln",
        }))
        return path

    def version_args(self, **values) -> argparse.Namespace:
        defaults = {"previous_manifest": None, "first_release": False, "remote_test": True}
        defaults.update(values)
        return argparse.Namespace(**defaults)

    def require(self, args, version_code, sha="aa" * 32, size=100, url=APK_URL) -> None:
        publish_update.require_version_above_previous(args, version_code, sha, size, url)

    def test_remote_test_needs_the_previous_manifest_or_first_release(self) -> None:
        with self.assertRaisesRegex(publish_update.PublishError, "--previous-manifest"):
            self.require(self.version_args(), 28)
        self.require(self.version_args(first_release=True), 28)

    def test_refuses_a_version_code_not_above_the_published_one(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            previous = self.write_manifest(Path(directory) / "manifest.json", 28)
            args = self.version_args(previous_manifest=previous)
            with self.assertRaisesRegex(publish_update.PublishError, "not above the published versionCode 28"):
                self.require(args, 27)
            self.require(args, 29, sha="bb" * 32)

    def test_renews_exactly_the_published_apk(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            previous = self.write_manifest(Path(directory) / "manifest.json", 28)
            self.require(self.version_args(previous_manifest=previous), 28)

    def test_same_version_code_with_another_apk_is_not_a_renewal(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            args = self.version_args(previous_manifest=self.write_manifest(Path(directory) / "m.json", 28))
            for label, changes in (
                ("hash", {"sha": "bb" * 32}),
                ("size", {"size": 101}),
                ("url", {"url": self.APK_URL.replace("lab-28", "lab-28b")}),
            ):
                with self.subTest(label):
                    with self.assertRaisesRegex(publish_update.PublishError, "not a renewal"):
                        self.require(args, 28, **changes)

    def test_previous_manifest_and_first_release_exclude_each_other(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            previous = self.write_manifest(Path(directory) / "manifest.json", 28)
            with self.assertRaisesRegex(publish_update.PublishError, "mutually exclusive"):
                self.require(self.version_args(previous_manifest=previous, first_release=True), 29)

    def test_rejects_an_unreadable_previous_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            broken = Path(directory) / "manifest.json"
            broken.write_text("not json")
            with self.assertRaisesRegex(publish_update.PublishError, "cannot read versionCode"):
                self.require(self.version_args(previous_manifest=broken), 29)

    def test_release_path_without_previous_manifest_is_unchanged(self) -> None:
        self.require(self.version_args(remote_test=False), 9)

    def test_parse_args_remote_test_flag_defaults_off(self) -> None:
        argv = [
            "--apk", "lab.apk", "--apk-url", "https://updates.example.test/apk/lab.apk",
            "--expected-package", self.PACKAGE, "--expected-signer-sha256", "ab" * 32,
            "--private-key", "offline.pem", "--expected-metadata-key-sha256", "ef" * 32,
            "--output", "manifest.json",
        ]
        self.assertFalse(publish_update.parse_args(argv).remote_test)
        self.assertTrue(publish_update.parse_args(argv + ["--remote-test"]).remote_test)


def _decode_url_base64(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


if __name__ == "__main__":
    unittest.main()
