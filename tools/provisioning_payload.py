#!/usr/bin/env python3
"""Build and validate an Android Device Owner provisioning payload for QR or NFC enrolment."""

from __future__ import annotations

import argparse
import base64
import getpass
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from bisect import bisect_right
from functools import cache
from pathlib import Path
from shlex import quote
from urllib.parse import urlsplit

import publish_update
import wifi_networks
from remote_contract import SCHEMA, schema_error, ticket_bytes, write_private_bundle

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
PILOT_CHANNEL = REPOSITORY_ROOT / "updates" / "pilot" / "channel.json"
# The receiver class keeps the source namespace, which differs from the
# application ID; see docs/provisioning.md#the-identity-being-provisioned.
ADMIN_RECEIVER_CLASS = "com.example.lockdowndpc.admin.LockdownAdminReceiver"
RELEASE_DOWNLOAD_BASE = "https://github.com/ShalomMaman/android-lockdown-dpc/releases/download/"
RELEASE_TAG = re.compile(r"pilot-v[0-9A-Za-z][0-9A-Za-z._-]{0,63}")

KIOSK_EXTRA_PREFIX = "dg.kiosk."
KIOSK_MODES = ("SINGLE_SITE", "MULTI_SITE", "SINGLE_APP")
# Mirrors KioskSites.MAX_SITES / MAX_EXTRA_ORIGINS / MAX_LABEL_LENGTH on the device.
KIOSK_MAX_SITES = 4
KIOSK_MAX_EXTRA_ORIGINS = 8
KIOSK_MAX_LABEL_LENGTH = 40
# Mirrors KioskSites.MAX_APPS / MAX_TILES.
KIOSK_MAX_APPS = 4
KIOSK_MAX_TILES = 6

EXTRA_COMPONENT = "android.app.extra.PROVISIONING_DEVICE_ADMIN_COMPONENT_NAME"
EXTRA_DOWNLOAD_LOCATION = (
    "android.app.extra.PROVISIONING_DEVICE_ADMIN_PACKAGE_DOWNLOAD_LOCATION"
)
EXTRA_SIGNATURE_CHECKSUM = (
    "android.app.extra.PROVISIONING_DEVICE_ADMIN_SIGNATURE_CHECKSUM"
)
EXTRA_LEAVE_SYSTEM_APPS = "android.app.extra.PROVISIONING_LEAVE_ALL_SYSTEM_APPS_ENABLED"
EXTRA_SKIP_ENCRYPTION = "android.app.extra.PROVISIONING_SKIP_ENCRYPTION"
EXTRA_WIFI_SSID = "android.app.extra.PROVISIONING_WIFI_SSID"
EXTRA_WIFI_SECURITY_TYPE = "android.app.extra.PROVISIONING_WIFI_SECURITY_TYPE"
EXTRA_WIFI_PASSWORD = "android.app.extra.PROVISIONING_WIFI_PASSWORD"
EXTRA_WIFI_HIDDEN = "android.app.extra.PROVISIONING_WIFI_HIDDEN"
EXTRA_LOCALE = "android.app.extra.PROVISIONING_LOCALE"
EXTRA_TIME_ZONE = "android.app.extra.PROVISIONING_TIME_ZONE"
EXTRA_ADMIN_EXTRAS_BUNDLE = "android.app.extra.PROVISIONING_ADMIN_EXTRAS_BUNDLE"

# A version-40 byte-mode QR code holds 2331 bytes at error-correction level M.
# Refuse anything close to that: a maximal symbol is unreliable to scan from a
# printed sheet on a setup-wizard camera.
MAX_PAYLOAD_BYTES = 1800
MAX_ADMIN_EXTRA_VALUE_CHARACTERS = 512

SUPPORTED_WIFI_SECURITY_TYPES = ("NONE", "WPA")
ENVIRONMENT_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
JAVA_IDENTIFIER = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]*")
LOCALE = re.compile(r"[a-z]{2,3}(_[A-Z]{2})?")
TIME_ZONE = re.compile(r"(UTC|[A-Za-z][A-Za-z0-9+_-]*(/[A-Za-z0-9+_.-]+){1,2})")
ADMIN_EXTRA_KEY = re.compile(r"[A-Za-z][A-Za-z0-9_.-]{0,63}")
HEX_PSK = re.compile(r"[0-9a-fA-F]{64}")
# Android's WifiConfiguration accepts only printable ASCII in a WPA passphrase.
PRINTABLE_ASCII = re.compile(r"[ -~]+")
# The provisioning network again, for the device owner itself: Android consumes the
# PROVISIONING_WIFI_* extras during setup and passes only the admin extras on.
WIFI_EXTRA_PREFIX = "dg.wifi."
# Keys whose value would put a device credential into a printable QR code.
FORBIDDEN_ADMIN_EXTRA_FRAGMENTS = (
    "credential",
    "passcode",
    "passphrase",
    "password",
    "pin",
    "recovery",
    "secret",
    "ticket",
    "token",
)


class ProvisioningError(Exception):
    """A safe, operator-facing provisioning-payload failure."""


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Build the JSON provisioning payload that enrols a factory-reset device "
            "as a Device Owner, verified against the real APK where possible."
        ),
    )
    parser.add_argument(
        "--admin-component",
        help="Fully qualified package/class of the device admin receiver",
    )
    parser.add_argument(
        "--download-location",
        help="HTTPS URL the setup wizard downloads the DPC APK from",
    )
    parser.add_argument(
        "--signer-sha256",
        help="Expected APK signing-certificate SHA-256 (hex, colons optional, or Base64)",
    )
    parser.add_argument(
        "--pilot-channel",
        action="store_true",
        help=(
            "Take the admin component and signer from updates/pilot/channel.json, "
            "the same trust record the signed update channel uses"
        ),
    )
    parser.add_argument(
        "--github-release",
        metavar="TAG",
        help="Use the pilot APK asset of this GitHub release (e.g. pilot-v0.6.1) as the download location",
    )
    parser.add_argument(
        "--kiosk-policy",
        type=Path,
        help="JSON file with the initial kiosk profile the device applies right after provisioning",
    )
    parser.add_argument(
        "--policy",
        type=Path,
        help=(
            "Local policy document (the localPolicy shape, see docs/provisioning.md) the device "
            "stores right after provisioning: kiosk, apps, filter, controls, update window, FRP"
        ),
    )
    parser.add_argument(
        "--qr-png",
        type=Path,
        help="Also render the payload as a QR PNG here (needs the segno package)",
    )
    parser.add_argument(
        "--apk",
        type=Path,
        help="Release APK the payload is built for; its package and signer are verified",
    )
    parser.add_argument(
        "--skip-apk-verification",
        action="store_true",
        help="Emit an explicitly unverified payload when the APK is not at hand",
    )
    parser.add_argument("--wifi-ssid", help="Optional provisioning Wi-Fi network name")
    parser.add_argument(
        "--wifi-security-type",
        choices=SUPPORTED_WIFI_SECURITY_TYPES,
        help="Security of the provisioning Wi-Fi network",
    )
    wifi_secret = parser.add_mutually_exclusive_group()
    wifi_secret.add_argument(
        "--wifi-password-env",
        metavar="ENV_NAME",
        help="Environment variable holding the Wi-Fi passphrase (never the value itself)",
    )
    wifi_secret.add_argument(
        "--wifi-password-prompt",
        action="store_true",
        help="Ask for the Wi-Fi passphrase on the terminal, without echo",
    )
    parser.add_argument(
        "--wifi-hidden",
        action="store_true",
        help="The provisioning Wi-Fi network does not broadcast its SSID",
    )
    parser.add_argument(
        "--wifi-setup-only",
        action="store_true",
        help=(
            "Use the provisioning Wi-Fi network for setup only; by default the device owner "
            "also saves it as its own network, so it stays after setup and reboots"
        ),
    )
    parser.add_argument(
        "--wifi-network",
        action="append",
        metavar="ssid=NAME,security=WPA,password-env=VAR",
        help=(
            "Repeatable (up to 3): a Wi-Fi network the device saves and roams between, as "
            "ssid=,security=NONE|WPA|SAE and password-env=VAR or password-prompt, optionally "
            "hidden. Never the password itself. Goes into the local policy (wifi.networks)"
        ),
    )
    parser.add_argument("--locale", help="Provisioning locale, for example en_US or iw_IL")
    parser.add_argument("--time-zone", help="Provisioning time zone, for example Asia/Jerusalem")
    parser.add_argument(
        "--admin-extra",
        action="append",
        metavar="KEY=VALUE",
        default=[],
        help="Repeatable non-secret entry for the admin extras bundle",
    )
    parser.add_argument(
        "--frp-account",
        action="append",
        metavar="GOOGLE_ACCOUNT_ID",
        help=(
            "Repeatable numeric Google account ID (People API people/<id>) allowed to "
            "unlock the tablet after a recovery-mode factory reset; local provisioning only"
        ),
    )
    parser.add_argument(
        "--update-window",
        metavar="HH:MM-HH:MM",
        help="Daily OS update install window in local time (device default 02:00-04:00); local provisioning only",
    )
    parser.add_argument(
        "--family-dns",
        metavar="adult|family|off|HOST",
        help=(
            "Light family filter: pin Private DNS to CleanBrowsing's adult filter (adult), "
            "its family filter (family), or a DNS-over-TLS HOST; local provisioning only"
        ),
    )
    parser.add_argument(
        "--profile",
        choices=("standard", "light"),
        help="light: hide no apps; only the family filter and its anti-bypass locks (local provisioning only)",
    )
    parser.add_argument("--mac-dns", metavar="TAILSCALE_IP",
                        help="The Mac filter's Tailscale IPv4 (100.64.0.0/10) for --family-dns")
    parser.add_argument("--on-mac-down", choices=("fallback", "closed"),
                        help="When the Mac's DNS does not answer: public family filter (default) or no internet")
    parser.add_argument("--tailnet", metavar="TAILNET_ID",
                        help="Tailscale tailnet ID (T...) for the DNS-only route to the Mac")
    parser.add_argument("--tailscale-login-url", metavar="URL", help="Tailscale login URL (https)")
    parser.add_argument("--tailscale-org", metavar="NAME", help="Organization name shown by Tailscale")
    parser.add_argument("--tailscale-signer", metavar="SHA256",
                        help="Optional Tailscale APK signing-certificate SHA-256 to pin")
    names = parser.add_mutually_exclusive_group()
    names.add_argument(
        "--device-name",
        metavar="NAME",
        help=f"The tablet's name, for example a class and a number (at most {DEVICE_NAME_MAX_LENGTH} characters)",
    )
    names.add_argument(
        "--name-prefix",
        metavar="PREFIX",
        help=(
            "Batch: name each tablet PREFIX plus its number (1, 2, ...); with --count N "
            "for a local class, or one per line of the enrolment ticket file"
        ),
    )
    parser.add_argument(
        "--count",
        type=int,
        metavar="N",
        help=f"Local batch: write N numbered payloads (2-{MAX_LOCAL_BATCH}) into a new --output directory; needs --name-prefix",
    )
    parser.add_argument(
        "--session-reset",
        choices=SESSION_RESET_MODES,
        help="When the kiosk clears site sign-ins and data between students (device default: both)",
    )
    parser.add_argument(
        "--session-reset-time",
        metavar="HH:MM",
        help="Local time of the nightly clear (device default 02:30)",
    )
    parser.add_argument(
        "--school-hours",
        metavar="DAYS HH:MM-HH:MM|off",
        help=(
            "Rest the kiosk outside these hours, for example 'sun-fri 07:30-16:00' or "
            "'sun,mon,wed 08:00-13:00' (device default: off; sun-fri 07:30-16:00 when turned on)"
        ),
    )
    parser.add_argument("--school-hours-zone", metavar="ZONE",
                        help="Time zone of the school hours (device default Asia/Jerusalem)")
    parser.add_argument(
        "--update-ring",
        choices=UPDATE_RINGS,
        help="Staged updates on the signed channel: pilot installs at once, general waits (device default: general)",
    )
    parser.add_argument(
        "--update-delay-hours",
        type=int,
        metavar="HOURS",
        help=f"How long a general tablet waits after an update is published (0-{MAX_UPDATE_DELAY_HOURS}, device default 24)",
    )
    parser.add_argument("--remote-server", help="Remote enrolment HTTPS server base URL")
    parser.add_argument("--remote-root", help="Unpadded base64url SHA-256 of the fleet root SPKI")
    parser.add_argument("--remote-tls-pin", action="append", help="Optional SPKI pin (up to two)")
    parser.add_argument("--remote-fleet", help="Remote fleet display label")
    tickets = parser.add_mutually_exclusive_group()
    tickets.add_argument("--enrolment-ticket-env", metavar="NAME", help="Variable holding one ticket")
    tickets.add_argument(
        "--enrolment-tickets-file-env", metavar="NAME",
        help="Variable holding a mode-0600 ticket file path (use a new output directory)",
    )
    parser.add_argument(
        "--leave-system-apps-enabled",
        choices=("true", "false"),
        default="true",
        help="Keep OEM system applications enabled after provisioning (default: true)",
    )
    parser.add_argument(
        "--skip-encryption",
        action="store_true",
        help="Ask the setup wizard to skip storage encryption (not recommended)",
    )
    parser.add_argument("--output", required=True, type=Path, help="Payload JSON output path")
    parser.add_argument("--aapt2", type=Path, help="Explicit aapt2 binary")
    parser.add_argument("--apksigner", type=Path, help="Explicit apksigner binary")
    parser.add_argument("--force", action="store_true", help="Atomically replace an existing output")
    return parser.parse_args(argv)


def validate_admin_component(value: str) -> str:
    component = value.strip()
    if not component or component.count("/") != 1:
        raise ProvisioningError(
            "--admin-component must be exactly one package/class pair, for example "
            "il.co.shalommaman.deviceguard/com.example.lockdowndpc.admin.LockdownAdminReceiver"
        )
    package_name, class_name = component.split("/", 1)
    if not is_dotted_name(package_name):
        raise ProvisioningError("--admin-component package is not a valid application ID")
    if class_name.startswith("."):
        raise ProvisioningError(
            "--admin-component must name the receiver class in full; the leading-dot form "
            "resolves against the application ID, which is not the Maakeh receiver "
            "namespace and would enrol a class that does not exist"
        )
    if not is_dotted_name(class_name):
        raise ProvisioningError("--admin-component receiver class is not a valid Java class name")
    return component


def is_dotted_name(value: str) -> bool:
    parts = value.split(".")
    return len(parts) > 1 and all(JAVA_IDENTIFIER.fullmatch(part) for part in parts)


def validate_download_location(value: str) -> str:
    parsed = urlsplit(value)
    if (
        parsed.scheme.lower() != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.fragment
    ):
        raise ProvisioningError(
            "--download-location must be a clean HTTPS URL without credentials or a fragment; "
            "the setup wizard downloads it before any policy or VPN exists on the device"
        )
    try:
        parsed.port
    except ValueError as exc:
        raise ProvisioningError("--download-location contains an invalid port") from exc
    return value


def normalize_signature_digest(value: str) -> tuple[str, str]:
    """Return the (hex, web-safe Base64) forms of a 32-byte signing-certificate digest."""
    candidate = "".join(value.split())
    hexadecimal = candidate.replace(":", "").lower()
    if re.fullmatch(r"[0-9a-f]{64}", hexadecimal):
        digest = bytes.fromhex(hexadecimal)
    else:
        padded = candidate.replace("-", "+").replace("_", "/")
        padded += "=" * (-len(padded) % 4)
        try:
            digest = base64.b64decode(padded, validate=True)
        except ValueError as exc:
            raise ProvisioningError(
                "--signer-sha256 must be a SHA-256 digest as 64 hexadecimal characters "
                "or as Base64 of 32 bytes"
            ) from exc
        if len(digest) != 32:
            raise ProvisioningError(
                "--signer-sha256 must decode to exactly 32 bytes of SHA-256 digest"
            )
    return digest.hex(), base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def read_secret_from_environment(environment_name: str, option_name: str) -> str:
    if not ENVIRONMENT_NAME.fullmatch(environment_name):
        raise ProvisioningError(f"{option_name} must be a valid environment-variable name")
    value = os.environ.get(environment_name)
    if value is None:
        raise ProvisioningError(f"environment variable is not set: {environment_name}")
    if not value:
        raise ProvisioningError(f"environment variable is empty: {environment_name}")
    return value


def build_wifi_settings(
    ssid: str | None,
    security_type: str | None,
    password_environment: str | None,
    hidden: bool,
    prompt: bool = False,
    read_secret=getpass.getpass,
) -> dict[str, object]:
    if ssid is None:
        if security_type or password_environment or hidden or prompt:
            raise ProvisioningError("Wi-Fi options require --wifi-ssid")
        return {}
    if (
        not ssid
        or len(ssid.encode("utf-8")) > 32
        or any(ord(character) < 0x20 or 0x7F <= ord(character) < 0xA0 for character in ssid)
    ):
        raise ProvisioningError("--wifi-ssid must be 1-32 bytes of printable text")
    if security_type is None:
        raise ProvisioningError(
            "--wifi-security-type is required with --wifi-ssid; WEP and enterprise EAP "
            "networks are deliberately unsupported by this tool"
        )
    settings: dict[str, object] = {
        EXTRA_WIFI_SSID: ssid,
        EXTRA_WIFI_SECURITY_TYPE: security_type,
    }
    if hidden:
        settings[EXTRA_WIFI_HIDDEN] = True
    if security_type == "NONE":
        if password_environment or prompt:
            raise ProvisioningError("an open Wi-Fi network cannot carry a passphrase")
        return settings
    if prompt:
        source = "the prompted passphrase"
        try:
            passphrase = read_secret(f"Wi-Fi passphrase for {ssid}: ")
        except (EOFError, KeyboardInterrupt) as exc:
            raise ProvisioningError("no Wi-Fi passphrase was entered") from exc
        if not passphrase:
            raise ProvisioningError("no Wi-Fi passphrase was entered")
    elif password_environment:
        source = f"the Wi-Fi passphrase in {password_environment}"
        passphrase = read_secret_from_environment(password_environment, "--wifi-password-env")
    else:
        raise ProvisioningError(
            "--wifi-password-prompt or --wifi-password-env is required for a WPA network; "
            "the passphrase is never accepted on the command line"
        )
    if not HEX_PSK.fullmatch(passphrase) and not (
        8 <= len(passphrase) <= 63 and PRINTABLE_ASCII.fullmatch(passphrase)
    ):
        raise ProvisioningError(
            f"{source} must be 8-63 printable ASCII characters or a 64-character hexadecimal PSK"
        )
    settings[EXTRA_WIFI_PASSWORD] = passphrase
    return settings


def wifi_admin_extras(wifi_settings: dict[str, object], setup_only: bool = False) -> dict[str, str]:
    """The provisioning network as dg.wifi.* admin extras, for the device owner to save.

    Android joins the network from the PROVISIONING_WIFI_* extras during setup and
    passes only the admin-extras bundle to the DPC, which saves the network as its
    own so it outlives setup (WifiNetworks on the device). The passphrase is already
    in the same payload, so repeating it here adds no new place it is written: the
    payload stays an owner-only file and the QR code stays a credential.
    """
    if not wifi_settings or setup_only:
        return {}
    extras = {
        f"{WIFI_EXTRA_PREFIX}ssid": str(wifi_settings[EXTRA_WIFI_SSID]),
        f"{WIFI_EXTRA_PREFIX}type": str(wifi_settings[EXTRA_WIFI_SECURITY_TYPE]),
    }
    if wifi_settings.get(EXTRA_WIFI_HIDDEN):
        extras[f"{WIFI_EXTRA_PREFIX}hidden"] = "true"
    if EXTRA_WIFI_PASSWORD in wifi_settings:
        extras[f"{WIFI_EXTRA_PREFIX}key"] = str(wifi_settings[EXTRA_WIFI_PASSWORD])
    return extras


def parse_admin_extras(values: list[str]) -> dict[str, str]:
    extras: dict[str, str] = {}
    for entry in values:
        if "=" not in entry:
            raise ProvisioningError("--admin-extra must be KEY=VALUE")
        key, value = entry.split("=", 1)
        if not ADMIN_EXTRA_KEY.fullmatch(key):
            raise ProvisioningError("--admin-extra requires a valid bundle key")
        lowered = key.lower()
        if lowered.startswith("dg.remote."):
            raise ProvisioningError("--admin-extra reserves dg.remote.* for dedicated remote options")
        if lowered.startswith(("dg.frp.", "dg.update.", "dg.filter.", "dg.profile")):
            raise ProvisioningError(
                "--admin-extra reserves dg.frp.*, dg.update.* and dg.filter.* for their dedicated options"
            )
        if lowered.startswith(KIOSK_EXTRA_PREFIX):
            raise ProvisioningError("--admin-extra reserves dg.kiosk.* for --kiosk-policy")
        if lowered == POLICY_EXTRA:
            raise ProvisioningError("--admin-extra reserves dg.policy for --policy")
        if lowered.startswith(WIFI_EXTRA_PREFIX):
            raise ProvisioningError("--admin-extra reserves dg.wifi.* for the --wifi-* options")
        if lowered.startswith(CLASSROOM_EXTRA_PREFIX):
            raise ProvisioningError("--admin-extra reserves dg.class.* for the classroom options")
        if key in extras:
            raise ProvisioningError(f"--admin-extra key is repeated: {key}")
        if any(fragment in lowered for fragment in FORBIDDEN_ADMIN_EXTRA_FRAGMENTS):
            raise ProvisioningError(
                f"--admin-extra key looks like a credential and is refused: {key}. "
                "A provisioning QR code is printed, photographed and shared; an "
                "administrator PIN or recovery code must never travel inside it"
            )
        if len(value) > MAX_ADMIN_EXTRA_VALUE_CHARACTERS:
            raise ProvisioningError(
                f"--admin-extra value for {key} exceeds "
                f"{MAX_ADMIN_EXTRA_VALUE_CHARACTERS} characters"
            )
        extras[key] = value
    return extras


def _https_url(value: object, what: str) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > MAX_ADMIN_EXTRA_VALUE_CHARACTERS:
        raise ProvisioningError(f"kiosk policy {what} must be a non-empty string")
    parsed = urlsplit(value.strip())
    if parsed.scheme.lower() != "https" or not parsed.hostname or parsed.username or parsed.password:
        raise ProvisioningError(f"kiosk policy {what} must be a clean HTTPS URL")
    return value.strip()


def kiosk_policy_extras(policy: object) -> dict[str, str]:
    """Translate a kiosk policy document into the dg.kiosk.* admin extras.

    The device parses the same keys (KioskProvisioningExtras) and then runs the
    console's own validator, so this check is an early, friendly copy of the
    shape rules, not the security boundary. There is deliberately no field for
    an administrator PIN.
    """
    if not isinstance(policy, dict):
        raise ProvisioningError("kiosk policy must be a JSON object")
    allowed = {"mode", "url", "app", "sites", "extraOrigins", "apps", "enter"}
    unknown = sorted(set(policy) - allowed)
    if unknown:
        raise ProvisioningError(f"kiosk policy has unknown fields: {', '.join(unknown)}")
    mode = policy.get("mode")
    if mode not in KIOSK_MODES:
        raise ProvisioningError(f"kiosk policy mode must be one of {', '.join(KIOSK_MODES)}")
    extras = {"dg.kiosk.v": "1", "dg.kiosk.mode": mode}
    present = set(policy) - {"mode", "enter"}
    expected = {"SINGLE_SITE": {"url"}, "SINGLE_APP": {"app"},
                "MULTI_SITE": {"sites", "extraOrigins", "apps"}}[mode]
    if present - expected:
        raise ProvisioningError(
            f"kiosk policy fields {', '.join(sorted(present - expected))} do not apply to {mode}"
        )
    if mode == "SINGLE_SITE":
        extras["dg.kiosk.url"] = _https_url(policy.get("url"), "url")
    elif mode == "SINGLE_APP":
        app = policy.get("app")
        if not isinstance(app, str) or not is_dotted_name(app.strip()):
            raise ProvisioningError("kiosk policy app must be an application ID")
        extras["dg.kiosk.app"] = app.strip()
    else:
        sites = policy.get("sites")
        if not isinstance(sites, list) or not 1 <= len(sites) <= KIOSK_MAX_SITES:
            raise ProvisioningError(f"kiosk policy sites must list 1-{KIOSK_MAX_SITES} sites")
        for number, site in enumerate(sites, 1):
            if not isinstance(site, dict) or set(site) != {"label", "url"}:
                raise ProvisioningError(f"kiosk policy site {number} needs exactly label and url")
            label = site["label"]
            if (not isinstance(label, str) or not label.strip()
                    or len(label.strip()) > KIOSK_MAX_LABEL_LENGTH):
                raise ProvisioningError(
                    f"kiosk policy site {number} label must be 1-{KIOSK_MAX_LABEL_LENGTH} characters"
                )
            extras[f"dg.kiosk.site.{number}.label"] = label.strip()
            extras[f"dg.kiosk.site.{number}.url"] = _https_url(site["url"], f"site {number} url")
        origins = policy.get("extraOrigins", [])
        if not isinstance(origins, list) or len(origins) > KIOSK_MAX_EXTRA_ORIGINS:
            raise ProvisioningError(
                f"kiosk policy extraOrigins must list at most {KIOSK_MAX_EXTRA_ORIGINS} origins"
            )
        cleaned = []
        for origin in origins:
            value = _https_url(origin, "extra origin")
            if "," in value:
                raise ProvisioningError("kiosk policy extra origin must not contain a comma")
            cleaned.append(value)
        if cleaned:
            extras["dg.kiosk.origins"] = ",".join(cleaned)
            if len(extras["dg.kiosk.origins"]) > MAX_ADMIN_EXTRA_VALUE_CHARACTERS:
                raise ProvisioningError("kiosk policy extraOrigins are too long for one QR value")
        apps = policy.get("apps", [])
        if not isinstance(apps, list) or len(apps) > KIOSK_MAX_APPS:
            raise ProvisioningError(f"kiosk policy apps must list at most {KIOSK_MAX_APPS} app tiles")
        if len(sites) + len(apps) > KIOSK_MAX_TILES:
            raise ProvisioningError(f"kiosk policy sites and apps together must be at most {KIOSK_MAX_TILES} tiles")
        seen = set()
        for number, tile in enumerate(apps, 1):
            if not isinstance(tile, dict) or "package" not in tile or set(tile) - {"package", "label"}:
                raise ProvisioningError(f"kiosk policy app {number} needs package and an optional label")
            package = tile["package"]
            if not isinstance(package, str) or not is_dotted_name(package.strip()):
                raise ProvisioningError(f"kiosk policy app {number} package must be an application ID")
            if package.strip() in seen:
                raise ProvisioningError(f"kiosk policy app {number} repeats {package.strip()}")
            seen.add(package.strip())
            extras[f"dg.kiosk.app.{number}.package"] = package.strip()
            if "label" in tile:
                label = tile["label"]
                if (not isinstance(label, str) or not label.strip()
                        or len(label.strip()) > KIOSK_MAX_LABEL_LENGTH):
                    raise ProvisioningError(
                        f"kiosk policy app {number} label must be 1-{KIOSK_MAX_LABEL_LENGTH} characters"
                    )
                extras[f"dg.kiosk.app.{number}.label"] = label.strip()
    enter = policy.get("enter", True)
    if not isinstance(enter, bool):
        raise ProvisioningError("kiosk policy enter must be true or false")
    extras["dg.kiosk.enter"] = "true" if enter else "false"
    return extras


POLICY_EXTRA = "dg.policy"
# Sections whose console flow needs live device state or a running pass; the
# device refuses them in a QR code (LocalPolicySeed). Apply them after enrolment.
POLICY_NOT_IN_QR = ("homeFilter", "builtInExemptions", "schedule")
# The whole payload must stay under MAX_PAYLOAD_BYTES (a reliably scannable
# level-M QR code); the identity, download URL and Wi-Fi need about 600 of them.
MAX_POLICY_EXTRA_CHARACTERS = 1200


def policy_with_defaults(policy: object) -> dict[str, object]:
    """The short policy file with the defaults the device would otherwise ask for.

    Only two defaults are filled: schemaVersion 1, and a configured kiosk is
    locked straight away. Everything absent stays as the device's own default.
    """
    if not isinstance(policy, dict):
        raise ProvisioningError("policy must be a JSON object")
    document = {"schemaVersion": 1, **policy}
    kiosk = document.get("kiosk")
    if isinstance(kiosk, dict) and kiosk.get("mode", "OFF") != "OFF" and "locked" not in kiosk:
        document["kiosk"] = {**kiosk, "locked": True}
    return document


def policy_extras(policy: object) -> dict[str, str]:
    """A local policy document as the dg.policy admin extra (base64url of compact JSON).

    Validated against $defs/localPolicy of the bundled contract first, so a typo
    never reaches a QR code; the device validates it again with the console rules.
    """
    document = policy_with_defaults(policy)
    error = schema_error(SCHEMA["$defs"]["localPolicy"], document)
    if error:
        raise ProvisioningError(f"policy is not a valid local policy document: {error[0]} at {error[1] or '/'}")
    refused = [key for key in POLICY_NOT_IN_QR if key in document]
    if document.get("protection") == "paused":
        refused.append("protection")
    if isinstance(document.get("apps"), dict) and "systemSelection" in document["apps"]:
        refused.append("apps.systemSelection")
    if refused:
        raise ProvisioningError(
            f"policy sections {', '.join(refused)} cannot travel in a QR code; apply them after "
            "enrolment (tools/dg.py apply)"
        )
    raw = json.dumps(document, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    encoded = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    if len(encoded) > MAX_POLICY_EXTRA_CHARACTERS:
        raise ProvisioningError(
            f"policy is too long for one QR code ({len(encoded)} > {MAX_POLICY_EXTRA_CHARACTERS} "
            "characters encoded); drop optional fields and apply them after enrolment"
        )
    return {POLICY_EXTRA: encoded}


def load_policy(path: Path) -> dict:
    try:
        policy = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_unique_pairs)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProvisioningError(f"policy is not readable JSON: {path}") from exc
    if not isinstance(policy, dict):
        raise ProvisioningError("policy must be a JSON object")
    return policy


def policy_with_wifi(policy: dict | None, cli_networks: list[str] | None,
                     read_secret=getpass.getpass) -> tuple[dict | None, list[str]]:
    """The policy with its Wi-Fi passwords read from env vars or the prompt.

    --wifi-network entries and a policy file's wifi section are two ways to write
    the same wifi.networks; one document takes one of them. Every protected network
    needs passwordEnv or passwordPrompt here, because a QR code saves it new.
    Returns the document (None when there is none) and the SSIDs that carry a password.
    """
    try:
        if cli_networks:
            if policy is not None and "wifi" in policy:
                raise ProvisioningError("pass Wi-Fi networks either with --wifi-network or in the policy file")
            networks = [wifi_networks.cli_network(value) for value in cli_networks]
            policy = {**(policy or {}), "wifi": {"networks": networks}}
        if policy is None:
            return None, []
        return wifi_networks.resolve(policy, read_secret=read_secret, require_passwords=True)
    except wifi_networks.WifiSecretError as exc:
        raise ProvisioningError(str(exc)) from None


def read_policy(path: Path) -> dict[str, str]:
    policy, _ = policy_with_wifi(load_policy(path), None)
    return policy_extras(policy)


def _unique_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ProvisioningError(f"policy repeats the key {key}")
        result[key] = value
    return result


def read_kiosk_policy(path: Path) -> dict[str, str]:
    try:
        policy = json.loads(path.expanduser().read_text(encoding="utf-8"))
    except (OSError, UnicodeError, ValueError) as exc:
        raise ProvisioningError(f"kiosk policy is not readable JSON: {path}") from exc
    return kiosk_policy_extras(policy)


def pilot_channel_identity(channel_file: Path = PILOT_CHANNEL) -> tuple[str, str]:
    """(admin component, signer SHA-256) from the committed pilot trust record."""
    try:
        channel = json.loads(channel_file.read_text(encoding="utf-8"))
        package_name = channel["packageName"]
        signer = channel["apkSignerSha256"]
    except (OSError, UnicodeError, ValueError, KeyError, TypeError) as exc:
        raise ProvisioningError(f"pilot channel record is unreadable: {channel_file}") from exc
    if not isinstance(package_name, str) or not isinstance(signer, str):
        raise ProvisioningError("pilot channel record has an unexpected shape")
    return f"{package_name}/{ADMIN_RECEIVER_CLASS}", signer


def release_download_location(tag: str) -> str:
    if not RELEASE_TAG.fullmatch(tag):
        raise ProvisioningError("--github-release must be a pilot release tag such as pilot-v0.6.1")
    # Asset naming is fixed by tools/plan_pilot_release.py.
    return f"{RELEASE_DOWNLOAD_BASE}{tag}/device-guard-{tag}.apk"


def resolve_identity(args: argparse.Namespace) -> tuple[str, str, str]:
    component = args.admin_component
    signer = args.signer_sha256
    download = args.download_location
    if getattr(args, "pilot_channel", False):
        channel_component, channel_signer = pilot_channel_identity()
        if component is not None and component.strip() != channel_component:
            raise ProvisioningError("--admin-component disagrees with --pilot-channel")
        if signer is not None and normalize_signature_digest(signer)[0] != \
                normalize_signature_digest(channel_signer)[0]:
            raise ProvisioningError("--signer-sha256 disagrees with --pilot-channel")
        component, signer = channel_component, channel_signer
    release = getattr(args, "github_release", None)
    if release is not None:
        if download is not None:
            raise ProvisioningError("pass either --download-location or --github-release")
        download = release_download_location(release)
    missing = [name for name, value in (
        ("--admin-component", component), ("--download-location", download),
        ("--signer-sha256", signer)) if value is None]
    if missing:
        raise ProvisioningError(
            f"missing {', '.join(missing)} (or use --pilot-channel / --github-release)"
        )
    return component, download, signer


def render_qr_png(content: bytes, output: Path, force: bool, mode: int) -> str:
    """Write the exact payload bytes as a QR PNG and try to read it back.

    Encoding uses the established segno library (BSD-3-Clause), never a
    home-grown encoder. Returns "verified" when an offline decoder reproduced the
    payload, or "not-verified" when no decoder is installed.
    """
    try:
        import segno  # noqa: PLC0415 - optional dependency, only for --qr-png
    except ImportError as exc:
        raise ProvisioningError(
            "--qr-png needs the segno package: python3 -m pip install -r "
            "tools/requirements-provisioning.txt"
        ) from exc
    import io  # noqa: PLC0415

    symbol = segno.make_qr(content, error="m", mode="byte", boost_error=False)
    buffer = io.BytesIO()
    symbol.save(buffer, kind="png", scale=8, border=4)
    write_atomic(output, buffer.getvalue(), force, mode)
    return verify_qr_png(output.expanduser().resolve(), content)


def verify_qr_png(image: Path, content: bytes) -> str:
    zbarimg = shutil.which("zbarimg")
    decoded: bytes | None = None
    if zbarimg:
        result = subprocess.run(
            [zbarimg, "--raw", "--quiet", "-Sbinary", str(image)],
            capture_output=True, check=False,
        )
        if result.returncode == 0:
            decoded = result.stdout.rstrip(b"\r\n")
    else:
        try:
            import zxingcpp  # noqa: PLC0415 - optional
            from PIL import Image  # noqa: PLC0415 - optional
        except ImportError:
            return "not-verified"
        with Image.open(image) as picture:
            found = zxingcpp.read_barcodes(picture)
        if found:
            decoded = found[0].bytes
    if decoded is None:
        raise ProvisioningError(f"the QR image could not be decoded: {image}")
    if json.loads(decoded) != json.loads(content):
        raise ProvisioningError(f"the QR image does not reproduce the payload: {image}")
    return "verified"


def read_ticket_file(environment_name: str) -> list[str]:
    path = read_secret_from_environment(environment_name, "--enrolment-tickets-file-env")
    try:
        fd = os.open(Path(path).expanduser(), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as source:
            info = os.fstat(source.fileno())
            if (not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600
                    or info.st_uid != os.getuid()):
                raise ProvisioningError("ticket file must be a regular mode-0600 file owned by you")
            tickets = []
            seen = set()
            while line := source.readline(35):
                number = len(tickets) + 1
                try:
                    ticket = line.removesuffix(b"\n").removesuffix(b"\r").decode("ascii")
                    ticket_bytes(ticket)
                except ValueError:
                    raise ProvisioningError(f"invalid enrolment ticket on line {number}") from None
                if ticket in seen:
                    raise ProvisioningError(f"repeated enrolment ticket on line {number}")
                seen.add(ticket)
                tickets.append(ticket)
    except (OSError, ValueError):
        raise ProvisioningError("could not read the ticket file from the named variable") from None
    if not tickets:
        raise ProvisioningError("ticket file is empty")
    return tickets


FRP_ACCOUNTS_EXTRA = "dg.frp.accounts"
MAX_FRP_ACCOUNTS = 10
FRP_ACCOUNT_ID = re.compile(r"[0-9]{1,32}")


def frp_accounts(values: list[str] | None) -> dict[str, str]:
    """The owner's factory reset protection accounts as one sorted admin extra.

    The device parses the same format (FactoryResetProtection.parseAccounts).
    """
    if not values:
        return {}
    accounts = sorted({value.strip() for value in values})
    if any(not FRP_ACCOUNT_ID.fullmatch(account) for account in accounts):
        raise ProvisioningError(
            "--frp-account takes a numeric Google account ID (People API people/<id>), "
            "not an e-mail address"
        )
    if len(accounts) > MAX_FRP_ACCOUNTS:
        raise ProvisioningError(f"--frp-account accepts at most {MAX_FRP_ACCOUNTS} accounts")
    return {FRP_ACCOUNTS_EXTRA: ",".join(accounts)}


UPDATE_WINDOW_EXTRA = "dg.update.window"
UPDATE_WINDOW = re.compile(r"([01][0-9]|2[0-3]):([0-5][0-9])-([01][0-9]|2[0-3]):([0-5][0-9])")


def update_window(value: str | None) -> dict[str, str]:
    """The OS update window as an admin extra, in the format SystemUpdateWindow.parse reads."""
    if value is None:
        return {}
    match = UPDATE_WINDOW.fullmatch(value.strip())
    if not match or match.group(1, 2) == match.group(3, 4):
        raise ProvisioningError("--update-window takes HH:MM-HH:MM (24-hour) with different start and end")
    return {UPDATE_WINDOW_EXTRA: value.strip()}


FAMILY_DNS_EXTRA = "dg.filter.familyDns"
FAMILY_DNS_HOST = re.compile(r"([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}")


def family_dns(value: str | None) -> dict[str, str]:
    """The family filter as an admin extra, in the format FamilyFilter.parseProvisioning reads."""
    if value is None:
        return {}
    normalized = value.strip().lower()
    if normalized not in ("adult", "family", "off") and (
        len(normalized) > 253 or not FAMILY_DNS_HOST.fullmatch(normalized)
    ):
        raise ProvisioningError("--family-dns takes adult, family, off or a DNS-over-TLS hostname")
    return {FAMILY_DNS_EXTRA: normalized}


TAILNET_IP = re.compile(r"100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.([0-9]{1,3})\.([0-9]{1,3})")


def light_filter(args: argparse.Namespace) -> dict[str, str]:
    """The LIGHT profile, the Mac's DNS and the Tailscale route as admin extras."""
    extras: dict[str, str] = {}
    profile = getattr(args, "profile", None)
    if profile:
        extras["dg.profile"] = profile
    mac = getattr(args, "mac_dns", None)
    tailnet = getattr(args, "tailnet", None)
    if (mac or tailnet or getattr(args, "on_mac_down", None)) and not getattr(args, "family_dns", None):
        raise ProvisioningError("--mac-dns, --on-mac-down and --tailnet need --family-dns")
    if mac:
        match = TAILNET_IP.fullmatch(mac.strip())
        if not match or any(int(octet) > 255 for octet in match.groups()[1:]):
            raise ProvisioningError("--mac-dns takes the Mac's Tailscale IPv4 address (100.64.0.0/10)")
        extras["dg.filter.macDns"] = mac.strip()
    if getattr(args, "on_mac_down", None):
        extras["dg.filter.onMacDown"] = args.on_mac_down
    if tailnet:
        login = getattr(args, "tailscale_login_url", None) or ""
        org = (getattr(args, "tailscale_org", None) or "").strip()
        if not re.fullmatch(r"T[A-Za-z0-9]+", tailnet) or not login.startswith("https://") or not org:
            raise ProvisioningError("--tailnet needs a T... ID, an https --tailscale-login-url and --tailscale-org")
        extras.update({"dg.filter.tailnet": tailnet, "dg.filter.loginUrl": login, "dg.filter.org": org})
        signer = getattr(args, "tailscale_signer", None)
        if signer:
            digest, _ = normalize_signature_digest(signer)
            extras["dg.filter.vpnSigner"] = digest
    return extras


CLASSROOM_EXTRA_PREFIX = "dg.class."
DEVICE_NAME_EXTRA = "dg.class.name"
# Mirrors com.example.lockdowndpc.classroom.DeviceName on the device.
DEVICE_NAME_MAX_LENGTH = 40
MAX_LOCAL_BATCH = 200
SESSION_RESET_EXTRA = "dg.class.reset"
SESSION_RESET_TIME_EXTRA = "dg.class.reset.time"
# Mirrors com.example.lockdowndpc.classroom.SessionReset.Mode.
SESSION_RESET_MODES = ("off", "button", "nightly", "both")
CLOCK_TIME = re.compile(r"([01][0-9]|2[0-3]):[0-5][0-9]")
UPDATE_RING_EXTRA = "dg.class.update.ring"
UPDATE_DELAY_EXTRA = "dg.class.update.delay"
# Mirrors com.example.lockdowndpc.classroom.UpdateRollout.
UPDATE_RINGS = ("pilot", "general")
MAX_UPDATE_DELAY_HOURS = 336
SCHOOL_HOURS_EXTRA = "dg.class.hours"
SCHOOL_HOURS_ZONE_EXTRA = "dg.class.hours.zone"
# The week in the order a school in Israel reads it; mirrors SchoolHours.WEEK.
WEEK = ("sun", "mon", "tue", "wed", "thu", "fri", "sat")


def school_hours(value: str) -> str:
    """'sun-fri 07:30-16:00' as the device reads it: 'sun,mon,tue,wed,thu,fri 07:30-16:00', or 'off'."""
    text = " ".join(value.strip().lower().split())
    if text == "off":
        return text
    match = re.fullmatch(r"([a-z,-]+) (\S+)-(\S+)", text)
    if not match or not CLOCK_TIME.fullmatch(match.group(2)) or not CLOCK_TIME.fullmatch(match.group(3)):
        raise ProvisioningError("--school-hours takes DAYS HH:MM-HH:MM, for example 'sun-fri 07:30-16:00', or off")
    if match.group(2) >= match.group(3):
        raise ProvisioningError("--school-hours must close after it opens, on the same day")
    days: list[str] = []
    for part in match.group(1).split(","):
        first, _, last = part.partition("-")
        if first not in WEEK or (last and last not in WEEK):
            raise ProvisioningError("--school-hours days are sun, mon, tue, wed, thu, fri and sat")
        span = WEEK[WEEK.index(first):WEEK.index(last) + 1] if last else (first,)
        if not span:
            raise ProvisioningError("--school-hours day ranges run forward within one week, such as sun-fri")
        for day in span:
            if day in days:
                raise ProvisioningError(f"--school-hours names {day} twice")
            days.append(day)
    ordered = [day for day in WEEK if day in days]
    return f"{','.join(ordered)} {match.group(2)}-{match.group(3)}"


# Matches DeviceName's edge trimming. Control characters are refused even at the edges.
_DEVICE_NAME_EDGE_SPACES = (
    " \u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005"
    "\u2006\u2007\u2008\u2009\u200a\u202f\u205f\u3000"
)


@cache
def _device_name_forbidden_boundaries() -> tuple[int, ...]:
    # Java reads the same inclusive starts and exclusive ends from its packaged resources.
    path = REPOSITORY_ROOT / "app/src/main/resources/device-name-forbidden.txt"
    return tuple(int(word, 16) for line in path.read_text(encoding="ascii").splitlines()
                 if not line.lstrip().startswith("#") for word in line.split())


def device_name(value: str, option: str = "--device-name") -> str:
    """A non-empty QR name using the same character rules as DeviceName.normalize."""
    name = value.strip(_DEVICE_NAME_EDGE_SPACES)
    if not name:
        raise ProvisioningError(f"{option} must not be empty")
    if len(name) > DEVICE_NAME_MAX_LENGTH:
        raise ProvisioningError(f"{option} must be at most {DEVICE_NAME_MAX_LENGTH} characters")
    boundaries = _device_name_forbidden_boundaries()
    if any(bisect_right(boundaries, ord(character)) % 2 for character in name):
        raise ProvisioningError(f"{option} contains a forbidden character")
    return name


def batch_names(prefix: str, count: int) -> list[str]:
    """PREFIX1 ... PREFIXn, each checked like --device-name. The prefix keeps its trailing space."""
    if not prefix.strip():
        raise ProvisioningError("--name-prefix must not be empty")
    return [device_name(f"{prefix}{index}", "--name-prefix plus its number") for index in range(1, count + 1)]


def classroom_options(
    args: argparse.Namespace, remote_extras: dict[str, str], tickets: list[str], batch: bool,
) -> tuple[dict[str, str], list[str]]:
    """The dg.class.* admin extras shared by every payload, and the per-payload names of a batch.

    The device parses the same keys (ClassroomStore.recordFromProvisioning). A
    tablet's name is a label, so a remotely enrolled tablet may carry one too.
    """
    extras: dict[str, str] = {}
    name = getattr(args, "device_name", None)
    prefix = getattr(args, "name_prefix", None)
    count = getattr(args, "count", None)
    if name is not None:
        extras[DEVICE_NAME_EXTRA] = device_name(name)
    local: dict[str, str] = {}
    reset = getattr(args, "session_reset", None)
    if reset is not None:
        if reset not in SESSION_RESET_MODES:
            raise ProvisioningError(f"--session-reset must be one of {', '.join(SESSION_RESET_MODES)}")
        local[SESSION_RESET_EXTRA] = reset
    reset_time = getattr(args, "session_reset_time", None)
    if reset_time is not None:
        if not CLOCK_TIME.fullmatch(reset_time.strip()):
            raise ProvisioningError("--session-reset-time takes HH:MM (24-hour), for example 02:30")
        local[SESSION_RESET_TIME_EXTRA] = reset_time.strip()
    hours = getattr(args, "school_hours", None)
    if hours is not None:
        local[SCHOOL_HOURS_EXTRA] = school_hours(hours)
    zone = getattr(args, "school_hours_zone", None)
    if zone is not None:
        if not TIME_ZONE.fullmatch(zone.strip()) or len(zone.strip()) > 64:
            raise ProvisioningError("--school-hours-zone must be an IANA identifier such as Asia/Jerusalem")
        local[SCHOOL_HOURS_ZONE_EXTRA] = zone.strip()
    ring = getattr(args, "update_ring", None)
    if ring is not None:
        if ring not in UPDATE_RINGS:
            raise ProvisioningError(f"--update-ring must be one of {', '.join(UPDATE_RINGS)}")
        local[UPDATE_RING_EXTRA] = ring
    delay = getattr(args, "update_delay_hours", None)
    if delay is not None:
        if not 0 <= delay <= MAX_UPDATE_DELAY_HOURS:
            raise ProvisioningError(f"--update-delay-hours must be between 0 and {MAX_UPDATE_DELAY_HOURS}")
        local[UPDATE_DELAY_EXTRA] = str(delay)
    if local and remote_extras:
        raise ProvisioningError(
            "the classroom options other than the tablet's name apply to local provisioning only; "
            "v1 fleet policies do not carry them"
        )
    extras |= local
    if count is not None:
        if prefix is None:
            raise ProvisioningError("--count needs --name-prefix, so every tablet in the batch gets its own name")
        if remote_extras:
            raise ProvisioningError("--count is for a local class; a remote batch has one payload per ticket line")
        if not 2 <= count <= MAX_LOCAL_BATCH:
            raise ProvisioningError(f"--count must be between 2 and {MAX_LOCAL_BATCH}")
        return extras, batch_names(prefix, count)
    if prefix is not None:
        if not batch:
            raise ProvisioningError("--name-prefix needs --count N, or an enrolment ticket file with one ticket per tablet")
        return extras, batch_names(prefix, len(tickets))
    return extras, []


def write_batch_directory(output: Path, files: dict[str, bytes], mode: int) -> None:
    """Write numbered payloads into a new directory; nothing is left behind on failure."""
    output = output.expanduser().resolve()
    if output.exists():
        raise ProvisioningError("batch output directory already exists")
    output.mkdir(parents=True)
    try:
        for name, content in files.items():
            write_atomic(output / name, content, False, mode)
    except BaseException:
        shutil.rmtree(output, ignore_errors=True)
        raise


def remote_enrolment(args: argparse.Namespace) -> tuple[dict[str, str], list[str], bool]:
    server = getattr(args, "remote_server", None)
    root = getattr(args, "remote_root", None)
    pins = getattr(args, "remote_tls_pin", None) or []
    fleet = getattr(args, "remote_fleet", None)
    single = getattr(args, "enrolment_ticket_env", None)
    batch = getattr(args, "enrolment_tickets_file_env", None)
    if all(value is None for value in (server, root, fleet, single, batch)) and not pins:
        return {}, [], False
    if not server or not root or not fleet or (single is None) == (batch is None):
        raise ProvisioningError(
            "remote enrolment requires --remote-server, --remote-root, --remote-fleet "
            "and one enrolment ticket source"
        )
    if schema_error({"$ref": "#/$defs/serverUrl"}, server):
        raise ProvisioningError("--remote-server must be a clean HTTPS base URL")
    digest = SCHEMA["$defs"]["base64url32"]
    if schema_error(digest, root):
        raise ProvisioningError("--remote-root must be a base64url SHA-256 digest without padding")
    if len(pins) > 2 or len(set(pins)) != len(pins) or any(schema_error(digest, pin) for pin in pins):
        raise ProvisioningError("--remote-tls-pin accepts up to two distinct base64url SHA-256 digests")
    if not fleet.strip() or len(fleet) > MAX_ADMIN_EXTRA_VALUE_CHARACTERS:
        raise ProvisioningError("--remote-fleet requires a nonempty display label of at most 512 characters")

    extras = {"dg.remote.v": "1", "dg.remote.server": server,
              "dg.remote.root": root, "dg.remote.fleet": fleet}
    if pins:
        extras["dg.remote.tls"] = ",".join(pins)
    if batch is not None:
        return extras, read_ticket_file(batch), True
    ticket = read_secret_from_environment(single, "--enrolment-ticket-env")
    try:
        ticket_bytes(ticket)
    except ValueError:
        raise ProvisioningError("enrolment ticket must encode 24 bytes in unpadded base64url") from None
    return extras, [ticket], False


def build_payload(
    admin_component: str,
    download_location: str,
    signature_checksum: str,
    leave_system_apps_enabled: bool,
    skip_encryption: bool,
    wifi_settings: dict[str, object],
    locale: str | None,
    time_zone: str | None,
    admin_extras: dict[str, str],
) -> dict[str, object]:
    payload: dict[str, object] = {
        EXTRA_COMPONENT: admin_component,
        EXTRA_DOWNLOAD_LOCATION: download_location,
        EXTRA_SIGNATURE_CHECKSUM: signature_checksum,
        EXTRA_LEAVE_SYSTEM_APPS: leave_system_apps_enabled,
        EXTRA_SKIP_ENCRYPTION: skip_encryption,
    }
    payload.update(wifi_settings)
    if locale is not None:
        if not LOCALE.fullmatch(locale):
            raise ProvisioningError("--locale must look like en_US or iw_IL")
        payload[EXTRA_LOCALE] = locale
    if time_zone is not None:
        if not TIME_ZONE.fullmatch(time_zone):
            raise ProvisioningError("--time-zone must be an IANA identifier such as Asia/Jerusalem")
        payload[EXTRA_TIME_ZONE] = time_zone
    if admin_extras:
        payload[EXTRA_ADMIN_EXTRAS_BUNDLE] = dict(admin_extras)
    return payload


def render_payload(payload: dict[str, object]) -> bytes:
    """Encode the payload exactly as it must appear inside the QR symbol.

    The bytes are ASCII-only compact JSON with no trailing newline, so an offline
    encoder can consume the file verbatim and a decoded symbol compares equal.
    """
    encoded = json.dumps(payload, ensure_ascii=True, separators=(",", ":"), sort_keys=True)
    rendered = encoded.encode("ascii")
    if len(rendered) > MAX_PAYLOAD_BYTES:
        raise ProvisioningError(
            f"payload is {len(rendered)} bytes and exceeds the {MAX_PAYLOAD_BYTES}-byte "
            "limit for a reliably scannable QR code; shorten the download URL or the --policy file, or remove "
            "admin extras"
        )
    return rendered


def repository_root() -> Path | None:
    for directory in Path(__file__).resolve().parents:
        if (directory / ".git").exists():
            return directory
    return None


def write_atomic(output: Path, content: bytes, force: bool, mode: int) -> None:
    output = output.expanduser().resolve()
    if output.exists() and not force:
        raise ProvisioningError(f"output already exists (use --force to replace it): {output}")
    output.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(prefix=f".{output.name}.", dir=output.parent)
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "wb") as output_file:
            output_file.write(content)
            output_file.flush()
            os.fsync(output_file.fileno())
        os.chmod(temporary, mode)
        if force:
            os.replace(temporary, output)
        else:
            try:
                os.link(temporary, output)
            except FileExistsError as exc:
                raise ProvisioningError(f"output already exists: {output}") from exc
            temporary.unlink()
    finally:
        temporary.unlink(missing_ok=True)


def verify_against_apk(
    apk: Path,
    package_name: str,
    signer_sha256: str,
    aapt2: Path | None,
    apksigner: Path | None,
) -> tuple[int, str]:
    try:
        found_aapt2 = publish_update.find_android_build_tool("aapt2", aapt2)
        found_apksigner = publish_update.find_android_build_tool("apksigner", apksigner)
        apk_package, version_code, version_name = publish_update.read_apk_identity(apk, found_aapt2)
        publish_update.verify_apk_signer(apk, found_apksigner, signer_sha256)
    except publish_update.PublishError as exc:
        raise ProvisioningError(
            f"{exc}. No payload was written. Install the Android SDK build tools, pass "
            "--aapt2/--apksigner explicitly, or re-run with --skip-apk-verification to "
            "accept an explicitly unverified payload"
        ) from exc
    if apk_package != package_name:
        raise ProvisioningError(
            f"APK package mismatch: --admin-component names {package_name}, "
            f"the APK is {apk_package}"
        )
    if version_code <= 0:
        raise ProvisioningError("APK versionCode must be positive")
    return version_code, version_name


def create(args: argparse.Namespace) -> dict[str, object]:
    output = args.output.expanduser().resolve()
    root = repository_root()
    if root is not None and output.is_relative_to(root):
        raise ProvisioningError(
            "output must not be written inside the Maakeh repository; a provisioning "
            "payload can carry credentials and is never committed"
        )

    qr_png = getattr(args, "qr_png", None)
    if qr_png is not None:
        qr_png = qr_png.expanduser().resolve()
        if root is not None and qr_png.is_relative_to(root):
            raise ProvisioningError("--qr-png must not be written inside the Maakeh repository")
        if qr_png == output:
            raise ProvisioningError("--qr-png must differ from --output")
    raw_component, raw_download, raw_signer = resolve_identity(args)
    admin_component = validate_admin_component(raw_component)
    package_name = admin_component.split("/", 1)[0]
    download_location = validate_download_location(raw_download)
    signer_sha256, signature_checksum = normalize_signature_digest(raw_signer)
    admin_extras = parse_admin_extras(args.admin_extra or [])
    kiosk_policy = getattr(args, "kiosk_policy", None)
    kiosk_extras = read_kiosk_policy(kiosk_policy) if kiosk_policy is not None else {}
    remote_extras, tickets, batch = remote_enrolment(args)
    frp_extras = frp_accounts(getattr(args, "frp_account", None))
    frp_extras |= update_window(getattr(args, "update_window", None))
    frp_extras |= family_dns(getattr(args, "family_dns", None))
    frp_extras |= light_filter(args)
    if frp_extras and remote_extras:
        raise ProvisioningError(
            "--frp-account, --update-window and --family-dns apply to local provisioning only; v1 fleet "
            "policies do not carry them"
        )
    if kiosk_extras and remote_extras:
        raise ProvisioningError(
            "--kiosk-policy applies to locally managed devices; a remotely enrolled "
            "device takes its policy from the fleet instead"
        )
    policy_file = getattr(args, "policy", None)
    policy_document, wifi_carried = policy_with_wifi(
        load_policy(policy_file) if policy_file is not None else None, getattr(args, "wifi_network", None))
    policy_extra = policy_extras(policy_document) if policy_document is not None else {}
    if policy_extra and (kiosk_extras or frp_extras):
        raise ProvisioningError(
            "--policy carries the kiosk, FRP, update window and filter itself; drop --kiosk-policy, "
            "--frp-account, --update-window, --family-dns and --profile"
        )
    if policy_extra and remote_extras:
        raise ProvisioningError(
            "--policy applies to locally managed devices; a remotely enrolled device takes its "
            "policy from the fleet instead"
        )
    classroom_extras, names = classroom_options(args, remote_extras, tickets, batch)
    if classroom_extras and policy_document is not None and "classroom" in policy_document:
        raise ProvisioningError(
            "the policy file has a classroom section; set the classroom switches there or with the "
            "classroom options, not both"
        )
    local_batch = getattr(args, "count", None) is not None
    if (batch or local_batch) and args.force:
        raise ProvisioningError("batch enrolment requires a new --output directory")
    if (batch or local_batch) and qr_png is not None:
        raise ProvisioningError("--qr-png renders one payload; use the batch QR commands instead")
    wifi_settings = build_wifi_settings(
        args.wifi_ssid,
        args.wifi_security_type,
        args.wifi_password_env,
        args.wifi_hidden,
        prompt=getattr(args, "wifi_password_prompt", False),
    )
    setup_only = bool(getattr(args, "wifi_setup_only", False))
    if setup_only and not wifi_settings:
        raise ProvisioningError("--wifi-setup-only needs --wifi-ssid")
    wifi_extras = wifi_admin_extras(wifi_settings, setup_only)

    apk_verification = "skipped-by-operator"
    version_code: int | None = None
    version_name: str | None = None
    if args.apk is not None:
        if args.skip_apk_verification:
            raise ProvisioningError("--apk and --skip-apk-verification are mutually exclusive")
        apk = args.apk.expanduser().resolve()
        if not apk.is_file():
            raise ProvisioningError(f"APK does not exist: {apk}")
        if output == apk:
            raise ProvisioningError("output must not overwrite the APK")
        version_code, version_name = verify_against_apk(
            apk,
            package_name,
            signer_sha256,
            args.aapt2,
            args.apksigner,
        )
        apk_verification = "verified"
    elif not args.skip_apk_verification:
        raise ProvisioningError(
            "pass --apk so the package and signing certificate are read from the real "
            "artifact, or pass --skip-apk-verification to accept an explicitly unverified "
            "payload"
        )

    payload = build_payload(
        admin_component,
        download_location,
        signature_checksum,
        args.leave_system_apps_enabled == "true",
        args.skip_encryption,
        wifi_settings,
        args.locale,
        args.time_zone,
        admin_extras | kiosk_extras | remote_extras | frp_extras | policy_extra | wifi_extras | classroom_extras,
    )
    # The provisioning network's passphrase, or a wifi.networks password inside dg.policy.
    embeds_wifi_password = EXTRA_WIFI_PASSWORD in payload or bool(wifi_carried)
    if tickets or names:
        bundle = payload.setdefault(EXTRA_ADMIN_EXTRAS_BUNDLE, {})
        files = {}
        for number in range(1, max(len(tickets), len(names)) + 1):
            if tickets:
                bundle["dg.remote.ticket"] = tickets[number - 1]
            if names:
                bundle[DEVICE_NAME_EXTRA] = names[number - 1]
            files[f"payload-{number}.json"] = render_payload(payload)
    else:
        files = {"payload-1.json": render_payload(payload)}
    rendered = files["payload-1.json"]
    if batch:
        try:
            write_private_bundle(output, files)
        except FileExistsError:
            raise ProvisioningError("batch output directory already exists") from None
    elif local_batch:
        write_batch_directory(output, files, 0o600 if embeds_wifi_password else 0o644)
    else:
        write_atomic(
            output, rendered, args.force,
            0o600 if embeds_wifi_password or tickets else 0o644,
        )
    qr_readback = None
    if qr_png is not None:
        qr_readback = render_qr_png(
            rendered, qr_png, args.force,
            0o600 if embeds_wifi_password or tickets else 0o644,
        )

    summary: dict[str, object] = {
        "adminComponent": admin_component,
        "apkVerification": apk_verification,
        "downloadLocation": download_location,
        "leaveSystemAppsEnabled": args.leave_system_apps_enabled == "true",
        "output": str(output),
        "packageName": package_name,
        "payloadBytes": len(rendered),
        "qrEncodeCommand": f"qrencode -8 -l M -s 8 -m 4 -o {output}.png -r {output}",
        "qrVerifyCommand": f"zbarimg --raw --quiet {output}.png",
        "signatureChecksum": signature_checksum,
        "signerSha256": signer_sha256,
        "skipEncryption": bool(args.skip_encryption),
        "wifiPasswordEmbedded": embeds_wifi_password,
        "wifiPersisted": bool(wifi_extras),
    }
    if version_code is not None:
        summary["versionCode"] = version_code
        summary["versionName"] = version_name
    if policy_extra:
        decoded = json.loads(base64.urlsafe_b64decode(policy_extra[POLICY_EXTRA] + "=="))
        summary["policySections"] = sorted(key for key in decoded if key != "schemaVersion")
        if "wifi" in decoded:
            summary["wifiNetworks"] = wifi_networks.ssids(decoded)
        if isinstance(decoded.get("kiosk"), dict):
            summary["kioskMode"] = decoded["kiosk"].get("mode")
            summary["kioskEntersImmediately"] = decoded["kiosk"].get("locked") is True
    if kiosk_extras:
        summary["kioskMode"] = kiosk_extras["dg.kiosk.mode"]
        summary["kioskEntersImmediately"] = kiosk_extras["dg.kiosk.enter"] == "true"
        app_tiles = sorted(value for key, value in kiosk_extras.items()
                           if key.startswith("dg.kiosk.app.") and key.endswith(".package"))
        if app_tiles:
            summary["kioskAppTiles"] = app_tiles
    if DEVICE_NAME_EXTRA in classroom_extras:
        summary["deviceName"] = classroom_extras[DEVICE_NAME_EXTRA]
    if local_batch:
        summary.pop("payloadBytes")
        summary["qrEncodeCommand"] = f"qrencode -8 -l M -s 8 -m 4 -o {output}/payload-N.json.png -r {output}/payload-N.json"
        summary["qrVerifyCommand"] = f"zbarimg --raw --quiet {output}/payload-N.json.png"
        summary["payloads"] = [{"number": number, "file": name, "bytes": len(content), "deviceName": names[number - 1]}
                               for number, (name, content) in enumerate(files.items(), 1)]
    if qr_png is not None:
        summary["qrPng"] = str(qr_png)
        summary["qrReadback"] = qr_readback
    if tickets:
        summary["enrolmentTicketEmbedded"] = True
        # Keep secret-bearing files private and verify QR images without printing their content.
        first = output / "payload-1.json" if batch else output
        image = quote(str(first) + ".png")
        source = quote(str(first))
        summary["qrEncodeCommand"] = (
            f"(umask 077; set -C; qrencode -8 -l M -s 8 -m 4 -o - -r {source} > {image})"
        )
        summary["qrVerifyCommand"] = (
            f"zbarimg --raw --quiet {image} 2>/dev/null | tr -d '\\n' | cmp -s - {source}"
        )
        if batch:
            summary.pop("payloadBytes")
            summary["payloads"] = [{"ticketLine": number, "file": name, "bytes": len(content)}
                                   for number, (name, content) in enumerate(files.items(), 1)]
            for entry, name in zip(summary["payloads"], names):
                entry["deviceName"] = name
    return summary


def main(argv: list[str]) -> int:
    try:
        summary = create(parse_args(argv))
    except (ProvisioningError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if summary["apkVerification"] != "verified":
        print(
            "warning: the payload was not checked against an APK; its package and "
            "signing-certificate digest are unverified operator input",
            file=sys.stderr,
        )
    if summary["wifiPasswordEmbedded"]:
        print(
            "warning: the payload file contains a Wi-Fi passphrase; it and any QR image "
            "made from it are credentials",
            file=sys.stderr,
        )
    if summary.get("qrReadback") == "not-verified":
        print(
            "warning: no offline QR decoder (zbarimg, or zxing-cpp with Pillow) was found; "
            "scan the PNG once with a phone and compare before enrolling a class",
            file=sys.stderr,
        )
    if "kioskAppTiles" in summary:
        print(
            "note: app tiles must already be installed on the factory-reset tablet; "
            "otherwise setup stops with config-invalid:app:not-installed",
            file=sys.stderr,
        )
    if "kioskMode" in summary:
        print(
            "note: the QR carries no administrator PIN. Open the console on each tablet "
            "with the admin entry gesture and set the PIN before handing it to a student",
            file=sys.stderr,
        )
    if hasattr(sys.stdout, "reconfigure"):
        # A Hebrew tablet name must not fail on a Windows console's code page.
        sys.stdout.reconfigure(encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
