import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from zipfile import ZipFile

from verify_release_apk import VerificationError, verify_manifest, verify_release


MANIFEST = """
  E: manifest (line=1)
      E: application (line=2)
        A: http://schemas.android.com/apk/res/android:usesCleartextTraffic(0x010104ec)=false
          E: activity (line=3)
            A: android:name(0x01010003)=".ui.MainActivity" (Raw: ".ui.MainActivity")
            A: android:exported(0x01010010)=true
          E: service (line=4)
            A: android:name(0x01010003)=".updates.UpdateCheckJobService"
            A: android:exported(0x01010010)=true
            A: android:permission(0x01010006)="android.permission.BIND_JOB_SERVICE"
          E: provider (line=5)
            A: android:name(0x01010003)=".security.ShellPinProvider"
            A: android:exported(0x01010010)=true
          E: service (line=6)
            A: android:name(0x01010003)="com.example.lockdowndpc.policy.RemoteTestJobService"
            A: android:exported(0x01010010)=true
            A: android:permission(0x01010006)="android.permission.BIND_JOB_SERVICE"
          E: receiver (line=7)
            A: android:name(0x01010003)="com.example.lockdowndpc.policy.RemoteTestLifecycleReceiver"
            A: android:exported(0x01010010)=false
"""


class VerifyReleaseApkTest(unittest.TestCase):
    package = "com.example.lockdowndpc"

    def verify(self, gate="true", secondary_dex=b""):
        with tempfile.TemporaryDirectory() as directory:
            apk = Path(directory) / "app.apk"
            with ZipFile(apk, "w") as archive:
                archive.writestr("classes.dex", b"")
                archive.writestr("classes2.dex", secondary_dex)
            with (
                patch("verify_release_apk.read_apk_identity", return_value=(self.package, 14, "1.0")),
                patch("verify_release_apk.subprocess.check_output", return_value=MANIFEST),
                patch("verify_release_apk.read_compiled_build_config",
                      return_value={} if gate is None else {"REMOTE_ENROLMENT_ENABLED": gate}),
            ):
                verify_release(apk, Path("aapt2"), Path("dexdump"))

    def test_release_boundary_accepts_enabled_gate_transport_and_expected_exports(self):
        self.verify()

    def test_accepts_transport_code_in_dex(self):
        self.verify(secondary_dex=b"remote_test_client RemoteTestJobService; dg.remote.ticket")

    def test_rejects_disabled_or_missing_compiled_gate(self):
        for value in ("false", None):
            with self.subTest(value=value), self.assertRaisesRegex(VerificationError, "must be true"):
                self.verify(gate=value)

    def test_rejects_test_gate_override_in_secondary_dex(self):
        with self.assertRaisesRegex(VerificationError, "lab-only code"):
            self.verify(secondary_dex=b"openedByTest")

    def test_requires_both_transport_components(self):
        for component in ("RemoteTestJobService", "RemoteTestLifecycleReceiver"):
            manifest = MANIFEST.replace(f"policy.{component}", f"policy.Other{component}")
            with self.subTest(component=component), self.assertRaises(VerificationError):
                verify_manifest(manifest, self.package)

    def test_rejects_exported_transport_receiver(self):
        receiver = 'RemoteTestLifecycleReceiver"\n            A: android:exported(0x01010010)='
        manifest = MANIFEST.replace(receiver + "false", receiver + "true")
        self.assertNotEqual(manifest, MANIFEST)
        with self.assertRaisesRegex(VerificationError, "unexpected release export"):
            verify_manifest(manifest, self.package)

    def test_rejects_debug_test_cleartext_and_network_config(self):
        for field in ("debuggable", "testOnly", "usesCleartextTraffic", "networkSecurityConfig"):
            manifest = MANIFEST.replace(
                "usesCleartextTraffic(0x010104ec)=false",
                f"usesCleartextTraffic(0x010104ec)={'true' if field == 'usesCleartextTraffic' else 'false'}",
            )
            if field != "usesCleartextTraffic":
                manifest = manifest.replace("          E: activity", f"        A: android:{field}=true\n          E: activity")
            with self.subTest(field=field), self.assertRaises(VerificationError):
                verify_manifest(manifest, self.package)

    def test_rejects_unexpected_export_or_missing_platform_permission(self):
        for manifest in (
            MANIFEST.replace(".ui.MainActivity", ".ui.UnexpectedActivity"),
            MANIFEST.replace(".security.ShellPinProvider", ".security.UnexpectedProvider"),
            MANIFEST.replace("android.permission.BIND_JOB_SERVICE", "android.permission.INTERNET"),
        ):
            with self.assertRaisesRegex(VerificationError, "unexpected release export"):
                verify_manifest(manifest, self.package)
