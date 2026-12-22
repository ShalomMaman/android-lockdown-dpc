#!/usr/bin/env python3
"""dg: manage a Device Guard (Maakeh) tablet from the computer, with no tap on it.

  dg.py status                      kiosk, protection, filter and FRP state
  dg.py get [--out FILE]            the whole local policy document
  dg.py apply FILE                  validate, then apply a local policy document
                                    (Wi-Fi passwords from passwordEnv / passwordPrompt)
  dg.py add-site LABEL URL [--unlocked]
                                    add a tile; a new kiosk starts locked by default
  dg.py remove-site LABEL_OR_URL    remove a kiosk tile
  dg.py lock | unlock               enter or leave the kiosk
  dg.py -s SERIAL set-pin           first PIN from the credential store (once, after the QR)

  dg.py fleet push FILE             remote path: fleet body, review, sign offline with
                                    fleet_admin.py, upload the envelope for relay
  dg.py fleet status [DEVICE_ID..]  the devices' reports through the server (filterStatus too)
  dg.py fleet upload ENVELOPE       retry the exact envelope saved by fleet push
  dg.py fleet set-token             save the server admin token in the credential store
  dg.py fleet set-access            save a Cloudflare Access service token (fleet.json accessHost)

Transport: ADB today, through the PIN-guarded shell bridge
(content://<applicationId>.shellkiosk). The remote path is a signed fleet policy
built offline with fleet_admin.py; `dg.py fleet-body FILE` prints the part of a
local document a fleet policy can carry, the kiosk included. The server only relays it (ADR 43).
`dg.py fleet push FILE` runs the whole remote path: fleet.json (in the user's config
folder) names the signing inputs, the token sits in the credential store as
DeviceGuard/fleet/admin-token, and fleet-state.json keeps the last signed version.
The review uses the server's latest policy. Changes to kiosk or network filtering
need --allow-kiosk or --allow-network respectively, even with --yes.

The administrator PIN comes from Windows Credential Manager or the macOS Keychain,
under the name DeviceGuard/<model>/admin-pin (for example DeviceGuard/SM-X230/admin-pin).
It reaches the device over the adb shell's standard input (no PTY, so nothing echoes
it), so it is on no command line of this computer; it is never printed or written to
a file. On the device, `content call` still carries it as an argument for the length
of the call, as every shell-bridge call does (docs/provisioning.md, security note).
"""
from __future__ import annotations

import argparse
import base64
import ctypes
import datetime
import getpass
import hashlib
import http.client
import json
import os
import re
import shlex
import shutil
import ssl
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit
from typing import Callable, Sequence

import wifi_networks

DEFAULT_PACKAGE = "il.co.shalommaman.deviceguard"
PILOT_PACKAGE = "com.example.lockdowndpc"
REMOTE_TEST_PACKAGE = "il.co.shalommaman.deviceguard.remotetest"
CREDENTIAL_TEMPLATE = "DeviceGuard/{model}/admin-pin"
MAX_SITES = 4
# Installed-app tiles (KioskSites.MAX_APPS) count toward this, next to the site tiles.
MAX_APPS = 4
MAX_TILES = 6
# Sections a v1 fleet policy carries (docs/remote-contract/v1.schema.json, $defs/policy).
FLEET_SECTIONS = ("apps", "systemControls", "homeFilter", "managementPins", "kiosk", "filter", "profile", "locale")
# Kiosk fields only a local document sets ($defs/kiosk but not $defs/fleetKiosk). kiosk.wifiAccess
# is not one of them: a fleet policy carries it.
LOCAL_ONLY_KIOSK_FIELDS = ("adminControls", "brightness", "volume")


class DgError(Exception):
    """A command failure whose details may include untrusted input."""


# ------------------------------------------------------------------ credentials


PIN_PATTERN = r"[0-9]{6,12}"
# The server's admin token alphabet and length (device_guard_server TOKEN).
TOKEN_PATTERN = r"[A-Za-z0-9_-]{32,256}"


def read_pin(name: str, platform: str = sys.platform) -> str:
    """The PIN stored under ``name``. Raises DgError when it is not there."""
    # CI and Linux operators: a secret manager fills DG_ADMIN_PIN.
    pin = _stored_secret(name, PIN_PATTERN, "DG_ADMIN_PIN", platform)
    if not pin:
        raise DgError(f"no administrator PIN stored as {name}; see `dg.py set-pin --help`")
    if not re.fullmatch(PIN_PATTERN, pin):
        raise DgError(f"the credential {name} is not a 6 to 12 digit PIN")
    return pin


def _stored_secret(name: str, pattern: str, environment: str, platform: str) -> str | None:
    if platform == "win32":
        return _windows_credential(name, pattern)
    if platform == "darwin":
        return _keychain_password(name)
    return os.environ.get(environment)


def _windows_credential(name: str, pattern: str = PIN_PATTERN) -> str | None:
    from ctypes import wintypes

    class CREDENTIAL(ctypes.Structure):
        _fields_ = [
            ("Flags", wintypes.DWORD), ("Type", wintypes.DWORD), ("TargetName", wintypes.LPWSTR),
            ("Comment", wintypes.LPWSTR), ("LastWritten", wintypes.FILETIME),
            ("CredentialBlobSize", wintypes.DWORD), ("CredentialBlob", ctypes.POINTER(ctypes.c_ubyte)),
            ("Persist", wintypes.DWORD), ("AttributeCount", wintypes.DWORD), ("Attributes", ctypes.c_void_p),
            ("TargetAlias", wintypes.LPWSTR), ("UserName", wintypes.LPWSTR),
        ]

    advapi = ctypes.WinDLL("advapi32", use_last_error=True)
    advapi.CredReadW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                                 ctypes.POINTER(ctypes.POINTER(CREDENTIAL))]
    advapi.CredReadW.restype = wintypes.BOOL
    advapi.CredFree.argtypes = [ctypes.c_void_p]
    pointer = ctypes.POINTER(CREDENTIAL)()
    if not advapi.CredReadW(name, 1, 0, ctypes.byref(pointer)):  # CRED_TYPE_GENERIC
        return None
    try:
        blob = ctypes.string_at(pointer.contents.CredentialBlob, pointer.contents.CredentialBlobSize)
    finally:
        advapi.CredFree(pointer)
    # cmdkey and the Credential Manager UI store UTF-16; other tools store bytes.
    for encoding in ("utf-16-le", "utf-8"):
        try:
            text = blob.decode(encoding)
        except UnicodeDecodeError:
            continue
        if re.fullmatch(pattern, text):
            return text
    return blob.decode("utf-8", "replace")


def store_secret(name: str, value: str, platform: str = sys.platform) -> bool:
    """Saves ``value`` in the credential store under ``name``; False where there is none."""
    if platform == "win32":
        return _windows_write_credential(name, value)
    if platform == "darwin":
        # `security -i` reads the command from stdin, so the value is on no command line.
        line = " ".join(shlex.quote(part) for part in (
            "add-generic-password", "-U", "-s", name, "-a", "deviceguard", "-w", value))
        return subprocess.run(["security", "-i"], input=line + "\n", capture_output=True,
                              text=True).returncode == 0
    return False


def _windows_write_credential(name: str, value: str) -> bool:
    from ctypes import wintypes

    class CREDENTIAL(ctypes.Structure):
        _fields_ = [
            ("Flags", wintypes.DWORD), ("Type", wintypes.DWORD), ("TargetName", wintypes.LPWSTR),
            ("Comment", wintypes.LPWSTR), ("LastWritten", wintypes.FILETIME),
            ("CredentialBlobSize", wintypes.DWORD), ("CredentialBlob", ctypes.POINTER(ctypes.c_ubyte)),
            ("Persist", wintypes.DWORD), ("AttributeCount", wintypes.DWORD), ("Attributes", ctypes.c_void_p),
            ("TargetAlias", wintypes.LPWSTR), ("UserName", wintypes.LPWSTR),
        ]

    blob = value.encode("utf-16-le")
    buffer = (ctypes.c_ubyte * len(blob)).from_buffer_copy(blob)
    credential = CREDENTIAL(Type=1, TargetName=name, CredentialBlobSize=len(blob),
                            CredentialBlob=ctypes.cast(buffer, ctypes.POINTER(ctypes.c_ubyte)),
                            Persist=2, UserName="deviceguard")  # CRED_TYPE_GENERIC, CRED_PERSIST_LOCAL_MACHINE
    advapi = ctypes.WinDLL("advapi32", use_last_error=True)
    advapi.CredWriteW.argtypes = [ctypes.POINTER(CREDENTIAL), wintypes.DWORD]
    advapi.CredWriteW.restype = wintypes.BOOL
    return bool(advapi.CredWriteW(ctypes.byref(credential), 0))


def _keychain_password(name: str) -> str | None:
    result = subprocess.run(["security", "find-generic-password", "-s", name, "-w"],
                            capture_output=True, text=True)
    return result.stdout.strip() if result.returncode == 0 else None


# ------------------------------------------------------------------------ ADB


class AdbError(DgError):
    """An adb invocation failed."""


class TransportChanged(AdbError):
    """A batch transport no longer identifies the enumerated device."""


class Adb:
    """One device over adb. Every call goes through ``run`` so tests can replace it."""

    def __init__(self, serial: str | None = None, adb: str | None = None,
                 run: Callable[..., subprocess.CompletedProcess] = subprocess.run, *,
                 transport_id: str | None = None):
        self.serial = serial
        self.transport_id = transport_id
        self.adb = adb or shutil.which("adb") or "adb"
        self.run = run

    def _base(self) -> list[str]:
        if self.transport_id is not None:
            return [self.adb, "-t", self.transport_id]
        return [self.adb] + (["-s", self.serial] if self.serial else [])

    def shell(self, command: str, stdin: str | None = None) -> str:
        """Runs ``command`` in the device shell. With ``stdin`` the command is read from it."""
        base = self._base()
        if self.transport_id is not None:
            # A new adb server can reuse this ID. Check immediately before each shell call.
            try:
                serial = self._run(base + ["get-serialno"], "adb did not confirm the serial within 120 s")
            except (AdbError, OSError, UnicodeError):
                raise TransportChanged() from None
            if serial.rstrip("\r\n") != self.serial:
                raise TransportChanged()
        # -T: no PTY, so a command read from stdin (with the PIN) is never echoed back.
        args = base + ["shell", "-T"] + ([] if stdin is not None else [command])
        return self._run(args, "the device did not answer within 120 s", stdin)

    def connected_transports(self) -> list[tuple[str, str | None]]:
        """Return one entry per online row, in discovery order."""
        output = self._run([self.adb, "devices", "-l"], "adb did not list devices within 120 s")
        transports = []
        for line in output.splitlines():
            fields = line.split()
            if len(fields) < 2 or fields[1] != "device":
                continue
            ids = [field.removeprefix("transport_id:") for field in fields[2:]
                   if field.startswith("transport_id:")]
            transport = ids[0] if len(ids) == 1 else ""
            valid = re.fullmatch(r"[1-9][0-9]{0,19}", transport) and int(transport) < 2**64
            transports.append((fields[0], transport if valid else None))
        counts = Counter(transport for _, transport in transports)
        return [(serial, transport if counts[transport] == 1 else None) for serial, transport in transports]

    def _run(self, args: list[str], timeout_error: str, stdin: str | None = None) -> str:
        try:
            result = self.run(args, input=stdin,
                              capture_output=True, text=True, encoding="utf-8", timeout=120)
        except FileNotFoundError:
            raise AdbError("adb was not found; install Android platform-tools and put adb on PATH") from None
        except subprocess.TimeoutExpired:
            raise AdbError(timeout_error) from None
        if result.returncode != 0:
            # Redact first: a cut could split a secret so it no longer matches.
            raise AdbError(f"adb failed: {redact((result.stderr or result.stdout).strip(), stdin)[:300]}")
        return redact(result.stdout, stdin) if stdin is not None else result.stdout

    def prop(self, name: str) -> str:
        return self.shell(f"getprop {shlex.quote(name)}").strip()

    def installed(self, package: str) -> bool:
        return f"package:{package}" in self.shell(f"pm list packages {shlex.quote(package)}").split()


def redact(text: str, stdin: str | None) -> str:
    """Removes any secret that went in on stdin (the PIN, a document with Wi-Fi passwords)."""
    if not stdin:
        return text
    for secret in re.findall(r"pin:s:([0-9]+)", stdin) + re.findall(r"policy-b64:s:([A-Za-z0-9+/=]+)", stdin):
        text = text.replace(secret, "******")
    return text


BUNDLE = re.compile(r"Bundle\[\{(.*)\}\]", re.S)
KEY = re.compile(r"(?:^|, )([A-Za-z0-9][A-Za-z0-9_.-]*)=")


def parse_bundle(output: str) -> dict[str, str]:
    """`content call` prints ``Result: Bundle[{k=v, k=v}]``. Keys are ours, so splitting at ``, key=`` is safe."""
    match = BUNDLE.search(output)
    if not match:
        raise DgError(f"unexpected device answer: {output.strip()[:200]}")
    body = match.group(1)
    keys = list(KEY.finditer(body))
    values: dict[str, str] = {}
    for index, found in enumerate(keys):
        end = keys[index + 1].start() if index + 1 < len(keys) else len(body)
        values[found.group(1)] = body[found.end():end]
    return values


def b64(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def unb64(value: str) -> str:
    return base64.b64decode(value).decode("utf-8")


class Device:
    """The shell bridge of one tablet: status and documents without a PIN, changes with it."""

    def __init__(self, adb: Adb, package: str | None = None, model: str | None = None,
                 pin_reader: Callable[[str], str] = read_pin):
        self.adb = adb
        self.package = package or self._detect_package()
        self._model = model
        self.pin_reader = pin_reader

    def _detect_package(self) -> str:
        for candidate in (DEFAULT_PACKAGE, PILOT_PACKAGE, REMOTE_TEST_PACKAGE):
            if self.adb.installed(candidate):
                return candidate
        raise DgError("Device Guard is not installed on this device (or adb is not authorized)")

    @property
    def model(self) -> str:
        if self._model is None:
            self._model = self.adb.prop("ro.product.model") or "unknown"
        return self._model

    @property
    def credential(self) -> str:
        return CREDENTIAL_TEMPLATE.format(model=self.model)

    def call(self, authority: str, method: str, extras: dict[str, str] | None = None,
             pin: bool = False, private: bool = False) -> dict[str, str]:
        """One shell-bridge call. ``pin`` adds the PIN; ``private`` (a document with Wi-Fi
        passwords) sends the extras over stdin too, so they are on no command line here."""
        parts = ["content", "call", "--uri", f"content://{self.package}.{authority}", "--method", method]
        for key, value in (extras or {}).items():
            parts += ["--extra", f"{key}:s:{value}"]
        command = " ".join(shlex.quote(part) for part in parts)
        if pin:
            # The PIN goes through stdin, so it is on no host or adb command line.
            secret = self.pin_reader(self.credential)
            command += " --extra " + shlex.quote(f"pin:s:{secret}")
            answer = parse_bundle(self.adb.shell("", stdin=command + "\nexit\n"))
        elif private:
            answer = parse_bundle(self.adb.shell("", stdin=command + "\nexit\n"))
        else:
            answer = parse_bundle(self.adb.shell(command))
        return answer

    def kiosk(self, method: str, extras: dict[str, str] | None = None, pin: bool = False,
              private: bool = False) -> dict[str, str]:
        return self.call("shellkiosk", method, extras, pin, private)

    def get_policy(self) -> dict:
        answer = self.kiosk("get-policy")
        require_ok(answer)
        return json.loads(unb64(answer["policy-b64"]))

    def apply(self, document: dict, private: bool = False) -> dict[str, str]:
        """Validates, then applies. ``private``: the document carries Wi-Fi passwords."""
        encoded = b64(json.dumps(document, ensure_ascii=False, separators=(",", ":")))
        checked = self.kiosk("validate-policy", {"policy-b64": encoded}, private=private)
        require_ok(checked)
        return self.kiosk("apply-policy", {"policy-b64": encoded}, pin=True, private=private)


def require_ok(answer: dict[str, str]) -> None:
    if answer.get("status") != "ok":
        parts = (answer.get("code", "error"), answer.get("errors"), answer.get("detail"))
        raise DgError(": ".join(part for part in parts if part))


# ------------------------------------------------------------------ documents


def _unique(pairs: list[tuple[str, object]]) -> dict:
    result: dict = {}
    for key, value in pairs:
        if key in result:
            raise DgError(f"the file repeats the key {key}")
        result[key] = value
    return result


def read_document(path: Path) -> dict:
    try:
        document = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_unique)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise DgError(f"{path} is not readable JSON") from exc
    if not isinstance(document, dict):
        raise DgError(f"{path} must hold a JSON object")
    return {"schemaVersion": 1, **document}


def add_site(policy: dict, label: str, url: str, *, unlocked: bool = False) -> dict:
    """A kiosk-only document with one more tile; the rest of the kiosk (app tiles too) is kept."""
    kiosk = dict(policy.get("kiosk") or {"mode": "OFF"})
    if kiosk.get("mode") not in ("OFF", "MULTI_SITE"):
        raise DgError(f"the kiosk is {kiosk.get('mode')}; add-site works on a multi-site kiosk")
    sites = list(kiosk.get("sites") or [])
    if any(site.get("url", "").rstrip("/") == url.rstrip("/") for site in sites):
        raise DgError("that site is already a tile")
    if len(sites) >= MAX_SITES:
        raise DgError(f"a kiosk has at most {MAX_SITES} tiles")
    if len(sites) + len(kiosk.get("apps") or []) >= MAX_TILES:
        raise DgError(f"a kiosk has at most {MAX_TILES} tiles, app tiles included")
    sites.append({"label": label, "url": url})
    if kiosk.get("mode") == "OFF":
        kiosk = {"mode": "MULTI_SITE", "locked": not unlocked}
    kiosk["sites"] = sites
    return {"schemaVersion": 1, "kiosk": kiosk}


def remove_site(policy: dict, which: str) -> dict:
    kiosk = dict(policy.get("kiosk") or {})
    if kiosk.get("mode") != "MULTI_SITE":
        raise DgError("remove-site works on a multi-site kiosk")
    sites = kiosk.get("sites") or []

    def label_of(site: dict) -> list[str]:
        label = site.get("label")
        return list(label.values()) if isinstance(label, dict) else [label]

    kept = [site for site in sites
            if which not in label_of(site) and site.get("url", "").rstrip("/") != which.rstrip("/")]
    if len(kept) == len(sites):
        raise DgError("no tile has that label or URL")
    if not kept:
        raise DgError("that is the last tile; apply a document with kiosk mode OFF to clear the kiosk")
    kiosk["sites"] = kept
    return {"schemaVersion": 1, "kiosk": kiosk}


def fleet_body(document: dict) -> dict:
    """The part of a local document a signed v1 fleet policy carries, as a fleet policy body."""
    local_only = sorted(set(document) - set(FLEET_SECTIONS) - {"schemaVersion"})
    body: dict = {"managementMode": "REMOTE", "protection": {"state": "ON"}}
    for section in FLEET_SECTIONS:
        if section in document:
            body[section] = document[section]
    kiosk = body.get("kiosk")
    if isinstance(kiosk, dict):
        dropped = [field for field in LOCAL_ONLY_KIOSK_FIELDS if field in kiosk]
        if dropped:
            body["kiosk"] = {key: value for key, value in kiosk.items() if key not in dropped}
            local_only += [f"kiosk.{field}" for field in dropped]
    if "apps" not in body:
        raise DgError("a fleet policy needs an apps section")
    if body.get("profile") == "light":
        # The strict remote pass cannot verify LIGHT yet; the device refuses it before commit.
        raise DgError("a fleet policy cannot carry profile light (remote-light-unsupported); use standard")
    # kiosk.locked is kept: in a fleet policy a kiosk profile is entered unless it says
    # locked: false, so dropping a false would turn an armed kiosk into a locked one.
    if local_only:
        print(f"Not in a v1 fleet policy, left out: {', '.join(local_only)}", file=sys.stderr)
    return body


# ------------------------------------------------------------------- commands


def summarize(answer: dict[str, str], keys: Sequence[str]) -> str:
    return "\n".join(f"{key}: {answer[key]}" for key in keys if key in answer)


def cmd_status(device: Device, args: argparse.Namespace) -> int:
    status = device.kiosk("status")
    require_ok(status)
    if getattr(args, "all", False):
        if status.get("readback") not in (None, "ok", "unavailable"):
            status["readback"] = "failed"
        for key in ("fault", "policy-error"):
            if status.get(key):
                status[key] = "reported"

    # Collect the report before printing in case a later adb call fails.
    lines = [
        f"device: {device.model} ({device.package})",
        summarize(status, ("mode", "state", "locked", "navigation", "lock-task", "protection", "readback",
                           "fault", "policy-error")),
    ]
    for index in range(1, MAX_SITES + 1):
        if f"site{index}-url" in status:
            label = unb64(status[f"site{index}-label-b64"]) if f"site{index}-label-b64" in status else ""
            lines.append(f"site{index}: {label} {status[f'site{index}-url']}")
    for index in range(1, MAX_APPS + 1):
        if f"app{index}-package" in status:
            label = unb64(status[f"app{index}-label-b64"]) if f"app{index}-label-b64" in status else ""
            lines.append(f"app{index}: {label} {status[f'app{index}-package']}")
    frp = device.kiosk("frp-status")
    if frp.get("status") == "ok":
        lines.append(summarize(frp, ("frp-outcome", "frp-confirmed")))
    print("\n".join(lines))
    return 0


def read_remote_extras(path: str) -> dict[str, str]:
    """The QR's ``dg.remote.*`` admin extras as a JSON object. Never printed: it holds the ticket."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise DgError(f"cannot read the remote extras file: {type(error).__name__}") from None
    if not isinstance(data, dict) or not data:
        raise DgError("the remote extras file must be a JSON object of dg.remote.* strings")
    for key, value in data.items():
        if not (isinstance(key, str) and key.startswith("dg.remote.") and isinstance(value, str)):
            raise DgError("the remote extras file must be a JSON object of dg.remote.* strings")
        if any(ch.isspace() for ch in value) or any(ch.isspace() for ch in key):
            raise DgError("the remote extras file has whitespace where none is allowed")
    return data


def cmd_enrol_remote(device: Device, args: argparse.Namespace) -> int:
    """Remote enrolment over USB, no QR: remote-test build, device owner, no PIN set yet."""
    extras = read_remote_extras(args.extras)
    # private: the ticket goes through stdin, so it is on no host or adb command line.
    answer = device.call("shellremote", "enrol-remote", extras, private=True)
    print(summarize(answer, ("status", "code")))
    return 0 if answer.get("status") == "ok" else 1


def cmd_remote_status(device: Device, args: argparse.Namespace) -> int:
    answer = device.call("shellremote", "remote-status")
    require_ok(answer)
    lines = [f"device: {device.model} ({device.package})", f"mode: {answer.get('mode', 'unknown')}"]
    for key in ("last-success", "last-attempt"):
        millis = int(answer.get(key, "0") or 0)
        when = "never" if millis <= 0 else datetime.datetime.fromtimestamp(millis / 1000).strftime("%Y-%m-%d %H:%M:%S")
        lines.append(f"{key}: {when}")
    if answer.get("last-code"):
        lines.append(f"last-code: {plain(answer['last-code'])}")
    print("\n".join(lines))
    return 0


def cmd_get(device: Device, args: argparse.Namespace) -> int:
    text = json.dumps(device.get_policy(), ensure_ascii=False, indent=2) + "\n"
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
        print(f"wrote {args.out}")
    else:
        sys.stdout.buffer.write(text.encode("utf-8"))
    return 0


def report(answer: dict[str, str], args: argparse.Namespace, *batch_codes: str) -> int:
    ok = answer.get("status") == "ok"
    if not getattr(args, "all", False):
        print(summarize(answer, ("status", "code", "steps", "verified", "errors", "detail", "mode", "state", "locked")))
    elif ok:
        print("status: ok")
        for code in batch_codes:
            if answer.get("code") == code:
                print(f"code: {code}")
                break
    return 0 if ok else 1


def with_wifi_passwords(document: dict, read_secret: Callable[[str], str] | None = None) -> tuple[dict, bool]:
    """The document with each Wi-Fi password read from its passwordEnv or prompt.

    A file never holds a Wi-Fi password. A protected network without a source is sent
    without one, which the device reads as "keep the saved network unchanged".
    """
    try:
        resolved, carried = wifi_networks.resolve(
            document, **({"read_secret": read_secret} if read_secret else {}))
    except wifi_networks.WifiSecretError as exc:
        raise DgError(str(exc)) from None
    return resolved, bool(carried)


def cmd_apply(device: Device, args: argparse.Namespace) -> int:
    if getattr(args, "all", False):
        return report(device.apply(args.batch_document), args, "applied")
    document, private = with_wifi_passwords(read_document(Path(args.file)))
    return report(device.apply(document, private=private), args)


def cmd_add_site(device: Device, args: argparse.Namespace) -> int:
    document = add_site(device.get_policy(), args.label, args.url, unlocked=getattr(args, "unlocked", False))
    return report(device.apply(document), args, "applied")


def cmd_remove_site(device: Device, args: argparse.Namespace) -> int:
    return report(device.apply(remove_site(device.get_policy(), args.site)), args, "applied")


def cmd_lock(device: Device, args: argparse.Namespace) -> int:
    return report(device.kiosk("lock", pin=True), args, "locked", "already-locked")


def cmd_unlock(device: Device, args: argparse.Namespace) -> int:
    return report(device.kiosk("unlock", pin=True), args, "unlocked", "already-unlocked")


def cmd_set_pin(device: Device, args: argparse.Namespace,
                save: Callable[[str, str], bool] = store_secret) -> int:
    """Sets the first PIN from the credential store. Refused by the device once a PIN exists.

    The recovery code the device issues goes straight into the credential store
    (DeviceGuard/<model>/<serial>/recovery-code), never to the screen. Without a
    credential store none is requested; rotate one later on the device.
    """
    secret = device.pin_reader(device.credential)
    serial = device.adb.serial or device.adb.prop("ro.serialno") or "device"
    recovery_name = f"DeviceGuard/{device.model}/{serial}/recovery-code"
    can_store = save is not store_secret or sys.platform in ("win32", "darwin")
    parts = ["content", "call", "--uri", f"content://{device.package}.shellpin", "--method", "set-initial",
             "--extra", f"pin:s:{secret}"]
    if can_store:
        parts += ["--extra", "reveal-recovery:b:true"]
    answer = parse_bundle(device.adb.shell("", stdin=" ".join(shlex.quote(p) for p in parts) + "\nexit\n"))
    recovery = answer.pop("recovery", None)
    print(summarize(answer, ("status", "code")))
    if answer.get("status") != "ok":
        return 1
    if recovery and save(recovery_name, recovery):
        print(f"recovery code saved as {recovery_name}")
    elif recovery:
        print("dg: the recovery code could not be saved; rotate it on the device", file=sys.stderr)
        return 1
    return 0


def cmd_fleet_body(device: Device | None, args: argparse.Namespace) -> int:
    body = fleet_body(read_document(Path(args.file)))
    sys.stdout.buffer.write((json.dumps(body, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
    return 0


# ------------------------------------------------------------- fleet (remote)

FLEET_TOKEN_NAME = "DeviceGuard/fleet/admin-token"
# Optional Cloudflare Access service token in front of the admin host. Sent only to fleet.json's
# accessHost, never logged. On Linux the two values come from these environment variables.
FLEET_ACCESS_ID_TARGET = "DeviceGuard/fleet/cf-access-id"
FLEET_ACCESS_KEY_TARGET = "DeviceGuard/fleet/cf-access-secret"
FLEET_ACCESS_ID_ENV = "DG_CF_ACCESS_CLIENT_ID"
FLEET_ACCESS_SECRET_ENV = "DG_CF_ACCESS_CLIENT_SECRET"
ACCESS_ID_PATTERN = r"[0-9a-f]{32}\.access"
# Cloudflare has issued 64-hex secrets and, since, URL-safe base64 ones.
ACCESS_SECRET_PATTERN = r"[A-Za-z0-9_-]{32,128}"
FLEET_TOKEN_ENV = "DG_FLEET_ADMIN_TOKEN"
FLEET_SERVER_ENV = "DG_FLEET_SERVER_URL"
FLEET_POLICY_UPLOAD = "/v1/admin/documents/fleet-policy"
LOOPBACK_HOSTS = ("127.0.0.1", "localhost", "::1")
_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
ACCESS_HOST_PATTERN = rf"(?=.{{1,253}}$){_LABEL}(?:\.{_LABEL})*"
# Statuses Cloudflare's edge answers with (login redirect or refusal) instead of the server's JSON.
EDGE_REFUSAL_STATUSES = (301, 302, 303, 307, 308, 401, 403)
DEVICE_ID = re.compile(r"[A-Za-z0-9_-]{43}")
FLEET_HTTP_TIMEOUT = 30
MAX_SERVER_ANSWER = 4 * 1024 * 1024
# fleet.json keys and the `fleet_admin.py policy` option each one fills. fleet.json
# names files and environment variables only: it holds no secret.
FLEET_OPTIONS = (
    ("fleetId", "--fleet-id", "str"),
    ("privateKey", "--private-key", "path"),
    ("keyPassphraseEnv", "--key-passphrase-env", "str"),
    ("keyset", "--keyset", "path"),
    ("rootPublicKey", "--root-public-key", "path"),
    ("keySetVersion", "--key-set-version", "int"),
    ("deviceIds", "--device-id", "strs"),
    ("enrolmentRecords", "--enrolment-record", "paths"),
    ("inventory", "--inventory", "paths"),
    ("attestationRoots", "--attestation-roots", "path"),
    ("revocationList", "--revocation-list", "path"),
    ("expectedPackage", "--expected-package", "str"),
    ("expectedSignerSha256", "--expected-signer-sha256", "str"),
    ("drillEvidence", "--drill-evidence", "path"),
)
FLEET_CONFIG_KEYS = {key for key, _, _ in FLEET_OPTIONS} | {"serverUrl", "tokenName", "accessHost"}
FLEET_REQUIRED = ("fleetId", "privateKey", "keyset", "rootPublicKey", "keySetVersion", "deviceIds")
ISSUE_FLEET_TOKEN = (
    "Issue a fleet-scoped token on the server machine, then save it here:\n"
    "  python -m device_guard_server issue-credential --db <state.sqlite> --fleet-id <fleet> "
    "--scope fleet-upload --label owner-pc-fleet-upload\n"
    "  py tools\\dg.py fleet set-token\n"
    "הנפיקו במחשב השרת אסימון לצי אחד בפקודה שלמעלה (--scope fleet-upload), "
    "ושמרו אותו כאן עם py tools\\dg.py fleet set-token."
)
ENROL_FIRST = (
    "The tablet must be enrolled first; `py tools\\dg.py fleet status` lists the tablets the server knows.\n"
    "הטאבלט צריך להירשם לשרת קודם; `py tools\\dg.py fleet status` מראה אילו טאבלטים רשומים."
)


def config_dir(platform: str = sys.platform, environ: dict | None = None) -> Path:
    """Where fleet.json and fleet-state.json live: the user's config directory, not the checkout."""
    environ = os.environ if environ is None else environ
    if platform == "win32":
        base = Path(environ["APPDATA"]) if environ.get("APPDATA") else Path.home() / "AppData" / "Roaming"
    elif platform == "darwin":
        base = Path.home() / "Library" / "Application Support"
    else:
        base = Path(environ["XDG_CONFIG_HOME"]) if environ.get("XDG_CONFIG_HOME") else Path.home() / ".config"
    return base / "DeviceGuard"


def read_access(platform: str = sys.platform) -> tuple[str, str]:
    """The Cloudflare Access service-token pair. Never printed, logged or written to a file."""
    client_id = _stored_secret(FLEET_ACCESS_ID_TARGET, ACCESS_ID_PATTERN, FLEET_ACCESS_ID_ENV, platform)
    secret = _stored_secret(FLEET_ACCESS_KEY_TARGET, ACCESS_SECRET_PATTERN, FLEET_ACCESS_SECRET_ENV, platform)
    if not client_id or not secret:
        raise DgError(f"fleet.json names an accessHost but no Cloudflare Access service token is stored as "
                      f"{FLEET_ACCESS_ID_TARGET} and {FLEET_ACCESS_KEY_TARGET}; see `dg.py fleet set-access`")
    if not re.fullmatch(ACCESS_ID_PATTERN, client_id) or not re.fullmatch(ACCESS_SECRET_PATTERN, secret):
        raise DgError(f"the stored Cloudflare Access service token does not look like a client ID "
                      f"(<32 hex>.access) and a URL-safe secret of 32 to 128 characters; store it again with `dg.py fleet set-access`")
    return client_id, secret


def read_token(name: str, platform: str = sys.platform) -> str:
    """The fleet admin token stored under ``name``. It is never printed, logged or written to a file."""
    token = _stored_secret(name, TOKEN_PATTERN, FLEET_TOKEN_ENV, platform)
    if not token:
        raise DgError(f"no fleet admin token stored as {name}; see `dg.py fleet set-token --help`")
    if not re.fullmatch(TOKEN_PATTERN, token):
        raise DgError(f"the credential {name} is not a URL-safe token of 32 to 256 characters")
    return token


def confirm(question: str) -> bool:
    if not sys.stdin.isatty():
        raise DgError("there is no terminal to confirm on; review the changes, then run again with --yes")
    return input(f"{question} [y/N] ").strip().lower() in ("y", "yes")


def confirm_count(count: int) -> bool:
    """The owner types the number of untrusted targets. --yes never answers this."""
    if not sys.stdin.isatty():
        raise DgError("--allow-untrusted needs a terminal: the owner types the number of untrusted devices "
                      "(--yes does not skip it)")
    answer = input(f"Type the number of untrusted devices ({count}) to sign anyway / "
                   "הקלידו את מספר הטאבלטים הלא מאומתים: ")
    return answer.strip() == str(count)


def plain(value: object) -> str:
    """Device-reported text for the terminal, with control characters (escapes) replaced."""
    return re.sub(r"[\x00-\x1f\x7f-\x9f]", "?", str(value))


def load_fleet_config(path: Path, explicit: bool) -> dict:
    if not path.is_file():
        if explicit:
            raise DgError(f"{path} does not exist")
        return {}
    config = read_document(path)
    config.pop("schemaVersion", None)
    if "allowUntrusted" in config:
        raise DgError(f"{path}: allowUntrusted is not a fleet.json setting; untrusted targets need "
                      "--allow-untrusted on the command line, typed confirmation and an audit entry each time")
    unknown = sorted(set(config) - FLEET_CONFIG_KEYS)
    if unknown:
        raise DgError(f"{path}: unknown key {', '.join(unknown)} (fleet.json holds file names and options, "
                      "never a token or passphrase)")
    base = path.parent
    settings: dict = {}
    for key, _, kind in FLEET_OPTIONS:
        if key not in config:
            continue
        value = config[key]
        expected = {"str": str, "path": str, "int": int, "bool": bool}.get(kind, list)
        if not isinstance(value, expected) or isinstance(value, bool) is not (kind == "bool") or (
                kind in ("strs", "paths") and not all(isinstance(item, str) for item in value)):
            raise DgError(f"{path}: {key} has the wrong type")
        if kind == "path":
            value = base / Path(value).expanduser()
        elif kind == "paths":
            value = [base / Path(item).expanduser() for item in value]
        settings[key] = value
    for key in ("serverUrl", "tokenName", "accessHost"):
        if key in config:
            if not isinstance(config[key], str):
                raise DgError(f"{path}: {key} has the wrong type")
            settings[key] = config[key]
    return settings


def fleet_settings(args: argparse.Namespace) -> dict:
    """fleet.json, then the command line on top of it."""
    explicit = args.config is not None
    settings = load_fleet_config(Path(args.config) if explicit else config_dir() / "fleet.json", explicit)
    for key, option, kind in FLEET_OPTIONS:
        value = getattr(args, option[2:].replace("-", "_"), None)
        if value in (None, [], False):
            continue
        if kind == "path":
            value = Path(value)
        elif kind == "paths":
            value = [Path(item) for item in value]
        settings[key] = value
    server = args.server or os.environ.get(FLEET_SERVER_ENV) or settings.get("serverUrl")
    if not server:
        raise DgError(f"no server URL: pass --server, set {FLEET_SERVER_ENV} or add serverUrl to fleet.json")
    settings["serverUrl"] = server_base(server)
    settings["tokenName"] = args.token_name or settings.get("tokenName") or FLEET_TOKEN_NAME
    if "accessHost" in settings and not (isinstance(settings["accessHost"], str)
                                         and re.fullmatch(ACCESS_HOST_PATTERN, settings["accessHost"])):
        raise DgError("accessHost in fleet.json must be a bare host name, such as admin.example.org "
                      "(no scheme, port, path or trailing dot)")
    for device_id in settings.get("deviceIds", []):
        if not DEVICE_ID.fullmatch(device_id):
            raise DgError(f"not a device ID: {plain(device_id)}")
    return settings


def server_base(url: str) -> str:
    """https://host[:port] (or http:// to a loopback address), with no path or credentials."""
    parts = urlsplit(url.strip())
    try:
        parts.port
    except ValueError:
        raise DgError("the server URL has an invalid port") from None
    if (parts.scheme not in ("https", "http") or not parts.hostname or parts.username or parts.password
            or parts.query or parts.fragment or parts.path not in ("", "/")):
        raise DgError("the server URL must be https://host[:port], with no path or credentials")
    if parts.scheme == "http" and parts.hostname not in LOOPBACK_HOSTS:
        raise DgError("plain http is allowed only to a loopback address; use https")
    return f"{parts.scheme}://{parts.netloc}"


class ServerRefusal(DgError):
    """The server answered with an error status. Carries the status and the server's code, never the token."""

    def __init__(self, message: str, status: int, code: str):
        super().__init__(message)
        self.status = status
        self.code = code


class FleetServer:
    """The server's admin API. The token goes only into the Authorization header."""

    def __init__(self, base: str, token: str, token_name: str, access: tuple[str, str] | None = None):
        self.base = base
        self._token = token
        self.token_name = token_name
        self._access = access

    def __repr__(self) -> str:
        return f"FleetServer({self.base})"

    def request(self, method: str, path: str, body: bytes | None = None) -> dict:
        parts = urlsplit(self.base)
        if parts.scheme == "https":
            connection = http.client.HTTPSConnection(parts.hostname, parts.port, timeout=FLEET_HTTP_TIMEOUT,
                                                     context=ssl.create_default_context())
        else:
            connection = http.client.HTTPConnection(parts.hostname, parts.port, timeout=FLEET_HTTP_TIMEOUT)
        headers = {"Authorization": f"Bearer {self._token}", "Accept": "application/json"}
        if self._access is not None:
            headers["CF-Access-Client-Id"], headers["CF-Access-Client-Secret"] = self._access
        if body is not None:
            headers["Content-Type"] = "application/json"
        try:
            # http.client never follows a redirect, so the token reaches this host only.
            connection.request(method, path, body=body, headers=headers)
            response = connection.getresponse()
            raw = response.read(MAX_SERVER_ANSWER + 1)
            status = response.status
            location = (response.getheader("Location") or "") if status in EDGE_REFUSAL_STATUSES else ""
            # Access's own answers carry Cf-Access-Domain (a JSON 401 when JSON is accepted); the
            # origin's refusals passed through Access do not.
            from_access = status in EDGE_REFUSAL_STATUSES and bool(response.getheader("Cf-Access-Domain"))
        except (OSError, http.client.HTTPException) as exc:
            raise DgError(f"the server at {self.base} did not answer: {plain(exc)[:200]}") from None
        finally:
            connection.close()
        try:
            answer = json.loads(raw) if len(raw) <= MAX_SERVER_ANSWER else None
        except (UnicodeDecodeError, json.JSONDecodeError):
            answer = None
        if status in EDGE_REFUSAL_STATUSES and (from_access or not isinstance(answer, dict)):
            # Not the Device Guard server's own JSON refusal: something in front of it answered.
            to_access_login = from_access or "cloudflareaccess.com" in location.lower() or "/cdn-cgi/access/" in location
            who = "Cloudflare Access" if to_access_login else "the edge in front of the server (likely Cloudflare Access)"
            check = ("check the service token saved with `dg.py fleet set-access` and the Access policy"
                     if self._access is not None else
                     "this host may need a Cloudflare Access service token: set accessHost in fleet.json "
                     "and run `dg.py fleet set-access`")
            if not to_access_login:
                check += f", and the admin token stored as {self.token_name}"
            raise ServerRefusal(f"{who} refused {method} {path.split('?')[0]} at {self.base} "
                                f"(HTTP {status}, not a server answer); {check}", status, "")
        if status not in (200, 201):
            code = answer.get("code") if isinstance(answer, dict) and isinstance(answer.get("code"), str) else ""
            hint = {
                401: f"; check the token stored as {self.token_name}",
                403: "; this token's scope does not allow it (uploading needs scope fleet-upload)",
            }.get(status, "")
            raise ServerRefusal(f"the server refused {method} {path.split('?')[0]}: HTTP {status} {plain(code)}{hint}",
                                status, code)
        if not isinstance(answer, dict):
            raise DgError(f"the server's answer to {path} is not a JSON object")
        return answer

    def device_status(self, device_id: str) -> dict:
        return self.known_device("GET", f"/v1/admin/devices/{device_id}", device_id)

    def device_policy(self, device_id: str) -> dict:
        return self.known_device("GET", f"/v1/admin/devices/{device_id}/policy", device_id)

    def known_device(self, method: str, path: str, device_id: str) -> dict:
        try:
            return self.request(method, path)
        except ServerRefusal as refusal:
            if refusal.status == 404:
                raise DgError(f"the server does not know tablet {device_id} in this token's fleet "
                              f"(HTTP 404 {plain(refusal.code)}).\n{ENROL_FIRST}") from None
            raise

    def devices(self, fleet: str | None = None, *, require_complete: bool = False) -> list[str]:
        answer = self.request("GET", "/v1/admin/devices")
        listed = answer.get("devices")
        if require_complete and (not isinstance(listed, list) or answer.get("truncated")):
            raise DgError("the server did not return a complete device list for policy review")
        return [item["deviceId"] for item in (listed or [])
                if isinstance(item, dict) and DEVICE_ID.fullmatch(str(item.get("deviceId")))
                and (fleet is None or item.get("fleetId") == fleet)]

    def check_scope(self, fleet: str | None, upload: bool, bootstrap: bool) -> None:
        """Routine work uses a fleet-scoped token; the all-fleet bootstrap token only with --bootstrap.

        Asked before anything is signed, so a wrong token costs no version.
        """
        me = self.request("GET", "/v1/admin/credentials/self")
        scope, own_fleet = me.get("scope"), me.get("fleetId")
        if scope == "admin":
            if not bootstrap:
                raise DgError(
                    f"the token stored as {self.token_name} is the server's all-fleet bootstrap token; routine "
                    "work uses a token for one fleet (pass --bootstrap to use this one anyway).\n"
                    "האסימון השמור הוא אסימון־העל של השרת לכל הציים; לעבודה שוטפת משתמשים באסימון לצי אחד "
                    f"(או --bootstrap במפורש).\n{ISSUE_FLEET_TOKEN}")
            print("Using the server's all-fleet bootstrap token (--bootstrap).", file=sys.stderr)
            return
        allowed = ("fleet-upload",) if upload else ("fleet-upload", "read", "command")
        if scope not in allowed:
            raise DgError(f"the token stored as {self.token_name} has scope {plain(scope)}; uploading a fleet "
                          f"policy needs scope fleet-upload.\nלהעלאת מדיניות צריך אסימון fleet-upload.\n"
                          f"{ISSUE_FLEET_TOKEN}")
        if fleet is not None and own_fleet != fleet:
            raise DgError(f"the token stored as {self.token_name} is for fleet {plain(own_fleet)}, not {fleet}.\n"
                          f"האסימון השמור שייך לצי אחר.\n{ISSUE_FLEET_TOKEN}")

    def fleet_policies(self, fleet: str, targets: Sequence[str]) -> dict[str, dict | None]:
        """Read the latest policy record per device, including devices outside this push's targets."""
        policies = {}
        for device_id in dict.fromkeys([*targets, *self.devices(fleet, require_complete=True)]):
            answer = self.device_policy(device_id)
            if answer.get("fleetId") != fleet:
                raise DgError(f"the server has device {device_id} in another fleet")
            latest = answer.get("latest")
            if "latest" not in answer or (latest is not None and (
                    not isinstance(latest, dict) or type(latest.get("version")) is not int
                    or latest["version"] < 1)):
                raise DgError(f"the server did not return a valid latest policy record for {device_id}")
            policies[device_id] = latest
        return policies

    def upload_policy(self, envelope: bytes) -> dict:
        return self.request("POST", FLEET_POLICY_UPLOAD, envelope)


def fleet_server(settings: dict) -> FleetServer:
    # The Access pair goes only to the host fleet.json names; --server pointing elsewhere never receives it.
    access_host = settings.get("accessHost")
    parts = urlsplit(settings["serverUrl"])
    # Same host name and, over https, the default port only: another port on that host is another service.
    # (Plain http is allowed only to loopback by server_base, which local tests use.)
    default_port = parts.port in (None, 443) if parts.scheme == "https" else True
    to_access_host = bool(access_host) and parts.hostname == access_host.lower() and default_port
    if access_host and not to_access_host:
        print(f"note: the server {settings['serverUrl']} is not https://{access_host.lower()} (accessHost); "
              "so no Cloudflare Access service token is sent", file=sys.stderr)
    access = read_access() if to_access_host else None
    return FleetServer(settings["serverUrl"], read_token(settings["tokenName"]), settings["tokenName"], access)


def state_path(args: argparse.Namespace) -> Path:
    return Path(args.state) if args.state else config_dir() / "fleet-state.json"


def load_state(path: Path) -> dict:
    """Load per-fleet upload records and the local audit log."""
    if not path.is_file():
        return {"schemaVersion": 1, "fleets": {}, "audit": []}
    state = read_document(path)
    fleets = state.get("fleets")
    if not isinstance(fleets, dict) or not all(
            isinstance(entry, dict) and type(entry.get("version")) is int and isinstance(entry.get("envelope"), str)
            and isinstance(entry.get("uploaded"), bool) for entry in fleets.values()):
        raise DgError(f"{path} is not a fleet state file")
    if not isinstance(state.setdefault("audit", []), list):
        raise DgError(f"{path} is not a fleet state file")
    return state


def record_untrusted(state_file: Path, fleet: str, version: int, count: int) -> None:
    """Every signature with --allow-untrusted leaves a local audit entry (time, device count, version)."""
    state = load_state(state_file)
    state["audit"].append({
        "at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "event": "allow-untrusted", "fleetId": fleet, "fleetPolicyVersion": version, "untrustedDevices": count,
    })
    save_state(state_file, state)


def untrusted_targets(fleet_admin, settings: dict) -> list[str]:
    """The targets without an enrolment record that fleet_admin's own verifier accepts, before review."""
    fleet, devices = settings["fleetId"], settings["deviceIds"]
    verified: set[str] = set()
    records = settings.get("enrolmentRecords", [])
    if records:
        options = argparse.Namespace(
            inventory=settings.get("inventory", []), attestation_roots=settings.get("attestationRoots"),
            revocation_list=settings.get("revocationList"),
            revocation_max_age_days=fleet_admin.DEFAULT_REVOCATION_MAX_AGE_DAYS,
            expected_package=settings.get("expectedPackage"),
            expected_signer_sha256=settings.get("expectedSignerSha256"))
        try:
            verifier = fleet_admin.EnrolmentVerifier.open(options)
        except (fleet_admin.FleetError, fleet_admin.attestation.AttestationError, OSError, ValueError) as exc:
            raise DgError(f"enrolment records cannot be checked: {exc}") from None
        for path in records:
            try:
                record = fleet_admin.read_json(path)
                verifier.verify(record, fleet)
            except (fleet_admin.FleetError, fleet_admin.attestation.AttestationError, OSError, ValueError,
                    UnicodeError) as exc:
                print(f"Enrolment record {path} is not trusted: {exc}", file=sys.stderr)
                continue
            verified.add(record["deviceId"])
    return [device_id for device_id in devices if device_id not in verified]


def save_state(path: Path, state: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(json.dumps(state, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    os.replace(temporary, path)


def envelope_path(state_file: Path, fleet: str, version: int) -> Path:
    folder = fleet if re.fullmatch(r"[A-Za-z0-9._-]{1,64}", fleet) and fleet not in (".", "..") else \
        hashlib.sha256(fleet.encode("utf-8")).hexdigest()[:16]
    return state_file.parent / "fleet-policies" / folder / f"policy-{version}.json"


def signed_policy(path: Path) -> tuple[bytes, dict]:
    """Read a signed envelope once and return its bytes and checked payload."""
    import fleet_admin

    try:
        envelope = fleet_admin.read_bytes(path, fleet_admin.PROTOCOL["envelope"]["maxEncodedBytes"])
        payload = fleet_admin.signed_payload(fleet_admin.parse_envelope(envelope)[1], "fleet-policy")
        return envelope, payload
    except (fleet_admin.FleetError, OSError, ValueError) as exc:
        raise DgError(f"{path}: {exc}") from None


def fleet_admin_argv(settings: dict, body: Path, output: Path, version: int,
                     audit_note: str | None, allow_untrusted: bool = False) -> list[str]:
    # --option=value: a base64url device ID may start with "-".
    argv = ["policy", f"--body={body}", f"--output={output}", f"--version={version}"]
    for key, option, kind in FLEET_OPTIONS:
        if key not in settings:
            continue
        value = settings[key]
        if kind in ("strs", "paths"):
            argv += [f"{option}={item}" for item in value]
        else:
            argv.append(f"{option}={value}")
    if audit_note is not None:
        argv.append(f"--audit-note={audit_note}")
    if allow_untrusted:
        argv.append("--allow-untrusted")
    return argv


def upload(server: FleetServer, envelope: bytes, fleet: str, version: int, state_file: Path) -> None:
    try:
        answer = server.upload_policy(envelope)
    except ServerRefusal as refusal:
        if refusal.status == 409 and refusal.code == "doc-version-rollback":
            raise DgError(f"{refusal}. The reviewed baseline is stale. "
                          "Rerun `dg.py fleet push` to review again.") from None
        raise
    if answer.get("fleetId") != fleet or answer.get("version") != version:
        raise DgError("the server stored something other than this policy; check `dg.py fleet status`")
    state = load_state(state_file)
    entry = state["fleets"].get(fleet)
    if (entry and entry["version"] == version and entry.get("serverUrl") == server.base
            and entry.get("envelopeSha256") == hashlib.sha256(envelope).hexdigest()):
        entry["uploaded"] = True
        save_state(state_file, state)
    print(f"Uploaded fleet policy version {version} to {server.base} for relay. "
          "Each tablet applies it at its next sync; check with `dg.py fleet status`.")


def review_bases(fleet_admin, fleet: str, records: dict[str, dict | None], devices: Sequence[str],
                 previous: Path | None) -> tuple[int, list[dict]]:
    latest = max((record for record in records.values() if record is not None),
                 key=lambda record: record["version"], default=None)
    version = latest["version"] if latest else 0
    supplied = None
    if previous is not None:
        raw = fleet_admin.read_bytes(previous, fleet_admin.PROTOCOL["envelope"]["maxEncodedBytes"])
        supplied = fleet_admin.signed_payload(fleet_admin.parse_envelope(raw)[1], "fleet-policy")
        if latest is None or supplied["fleetId"] != fleet or supplied["fleetPolicyVersion"] != version:
            raise DgError("--previous must be the latest policy version reported by the server for this fleet")
        digest = latest.get("envelopeSha256")
        if digest is None and latest.get("document") is None:
            raise DgError("cannot verify --previous because the server returned neither a policy document "
                          "nor an envelope digest")
        if digest is not None and hashlib.sha256(raw).hexdigest() != digest:
            raise DgError("--previous does not match the latest envelope reported by the server")

    bases = {}
    # Review the latest fleet document and each distinct prior version among the targets.
    for record in (latest, *(records[device_id] for device_id in devices)):
        if record is None:
            bases.setdefault(0, {})
            continue
        number = record["version"]
        if number in bases:
            continue
        before = record.get("document")
        if before is None:
            if number != version:
                raise DgError(f"the server did not return the policy for target version {number}; "
                              "every target's current policy is needed for review")
            if supplied is None:
                if record.get("envelopeSha256") is None:
                    raise DgError(f"the server returned neither a policy document nor an envelope digest "
                                  f"for version {number}. The baseline cannot be reviewed.")
                raise DgError(f"the server did not return the policy document for version {number}; "
                              "supply its latest envelope with --previous")
            before = supplied
        fleet_admin.check_document(before)
        if before["type"] != "fleet-policy" or before["fleetId"] != fleet or before["fleetPolicyVersion"] != number:
            raise DgError("the server's policy document does not match its fleet or version")
        if (supplied is not None and number == version
                and fleet_admin.canonical(before) != fleet_admin.canonical(supplied)):
            raise DgError("--previous does not match the latest policy document reported by the server")
        bases[number] = before
    return version, list(bases.values())


def push_approvals(fleet_admin, args: argparse.Namespace, body: dict, bases: list[dict]) -> list[str]:
    approvals = []
    blocked = []
    for sections, flag, allowed in (
            (("kiosk",), "--allow-kiosk", args.allow_kiosk),
            (("filter", "homeFilter"), "--allow-network", args.allow_network)):
        changed = [section for section in sections if any(
            fleet_admin.canonical(before.get("policy", {}).get(section)) != fleet_admin.canonical(body.get(section))
            for before in bases)]
        if allowed:
            approvals.append(f"{flag} granted for {', '.join(sections)}")
        elif changed:
            blocked.append(f"changes to {', '.join(changed)} require {flag}")
    if blocked:
        raise DgError("; ".join(blocked))
    return approvals


def cmd_fleet_push(device: Device | None, args: argparse.Namespace) -> int:
    """Fleet body, review, offline signature with fleet_admin.py, upload for relay (ADR 43)."""
    import fleet_admin

    settings = fleet_settings(args)
    missing = [option for key, option, _ in FLEET_OPTIONS if key in FLEET_REQUIRED and key not in settings]
    if missing:
        raise DgError(f"missing {', '.join(missing)} (on the command line or in fleet.json)")
    body = fleet_body(read_document(Path(args.file)))
    fleet, devices = settings["fleetId"], settings["deviceIds"]
    if fleet_admin.FIXTURE_KEY_IDS.intersection(devices):
        raise DgError("contract fixture keys are refused as device IDs")
    # The token is read before anything is signed, so a missing one costs no version.
    server = fleet_server(settings)
    server.check_scope(fleet, upload=True, bootstrap=args.bootstrap)
    untrusted = untrusted_targets(fleet_admin, settings)
    if untrusted and not args.allow_untrusted:
        raise DgError(f"{len(untrusted)} target(s) have no verified enrolment record: {', '.join(untrusted)}. "
                      "Supply each record (enrolmentRecords, with the trust inputs), or sign anyway with "
                      "--allow-untrusted.\n"
                      f"ל־{len(untrusted)} טאבלטים אין רישום מאומת; "
                      "צרפו את רשומות ההרשמה, או השתמשו ב־--allow-untrusted.")
    if args.allow_untrusted and not untrusted:
        print("Every target has a verified enrolment record; --allow-untrusted is not needed and is not used.")
    state_file = state_path(args)
    load_state(state_file)  # Refuse a broken state file before signing.
    records = server.fleet_policies(fleet, devices)
    try:
        on_server, bases = review_bases(fleet_admin, fleet, records, devices,
                                        Path(args.previous) if args.previous else None)
    except (OSError, ValueError) as exc:
        raise DgError(f"cannot read the policy for review: {exc}") from None
    # The relay rejects versions at or below its current maximum. Any advance
    # after this review therefore makes this exact successor fail at upload.
    version = on_server + 1
    if args.version is not None and args.version != version:
        raise DgError(f"--version must be {version}, exactly one above the reviewed server version {on_server}")
    output = envelope_path(state_file, fleet, version)
    if output.exists() or output.is_symlink():
        raise DgError(f"{output} already exists. Retry the saved envelope with `dg.py fleet upload`, "
                      "or archive the file before running a fresh review")

    document = {**fleet_admin.header(fleet, "fleet-policy"), "keySetVersion": settings["keySetVersion"],
                "fleetPolicyVersion": version, "deviceIds": devices, "policy": body}
    try:
        approvals = push_approvals(fleet_admin, args, body, bases)
        note_parts = ([args.audit_note] if args.audit_note is not None else []) + approvals
        audit_note = "; ".join(note_parts) if note_parts else None
        if audit_note is not None:
            document["auditNote"] = audit_note
        fleet_admin.check_output(output)
        fleet_admin.check_document(document)
        fleet_admin.validate_policy_body(body)
        if untrusted:
            document["auditNote"] = fleet_admin.untrusted_audit_note(audit_note, untrusted)
        reviewed = fleet_admin.canonical(document)
    except (OSError, ValueError) as exc:
        raise DgError(str(exc)) from None

    print(f"Fleet {fleet}, policy version {version}, {len(devices)} device(s), server {server.base}.")
    fields = ("deviceIds", "policy", "auditNote")
    reviewed_fields = {field: document[field] for field in fields if field in document}
    for before in bases:
        print(f"Field changes from version {before['fleetPolicyVersion']}:" if before else "Policy fields:")
        lines = fleet_admin.policy_diff({field: before[field] for field in fields if field in before},
                                        reviewed_fields)
        print("\n".join(lines) if lines else "No field changes.")
    # The warnings matter before the question.
    if body.get("systemControls", {}).get("app_stores_and_installers") is False:
        print("GLOBAL INSTALL EXPOSURE: app stores and installers are allowed.")
    if body.get("kiosk", {}).get("mode", "OFF") != "OFF":
        print("KIOSK NEEDS A RECOVERY CODE: a device that holds no recovery verifier refuses this policy "
              "(remote-kiosk-needs-recovery). Deliver a `fleet_admin.py recovery` verifier to every target "
              "before or with this policy.")
    if untrusted:
        print("!" * 72)
        print(f"WARNING: {len(untrusted)} UNTRUSTED DEVICE(S): no verified enrolment record for "
              f"{', '.join(untrusted)}.")
        print("This policy will be signed for tablets whose hardware attestation was not checked. fleet_admin "
              "names them in the signed audit note, and this PC records the use in its state file.")
        print(f"אזהרה: {len(untrusted)} טאבלטים לא מאומתים. המדיניות תיחתם עבורם בלי בדיקת אימות החומרה.")
        print("!" * 72)
    if not args.yes and not confirm(f"Sign version {version} and upload it?"):
        print("Nothing was signed or uploaded.")
        return 1
    if untrusted and not confirm_count(len(untrusted)):
        print("The number did not match. Nothing was signed or uploaded.")
        return 1

    if untrusted:
        # Recorded before signing, so no signature for untrusted targets can lack its entry.
        record_untrusted(state_file, fleet, version, len(untrusted))
    with tempfile.TemporaryDirectory(prefix="dg-fleet-") as folder:
        body_file = Path(folder) / "policy-body.json"
        staged = Path(folder) / "signed-policy.json"
        try:
            body_file.write_bytes(fleet_admin.canonical(body))
            signed = fleet_admin.main(fleet_admin_argv(settings, body_file, staged, version, audit_note,
                                                       allow_untrusted=bool(untrusted)), show_policy_diff=False)
            if signed != 0:
                raise DgError("fleet_admin.py did not sign the policy (its reason is above); nothing was uploaded")
            envelope, payload = signed_policy(staged)
        except (OSError, ValueError) as exc:
            raise DgError(f"cannot verify the signed policy for upload: {exc}") from None
    if fleet_admin.canonical(payload) != reviewed:
        raise DgError("the signed payload does not match the reviewed policy, device IDs or metadata; "
                      "nothing was uploaded")
    if server.fleet_policies(fleet, devices) != records:
        raise DgError("the server's policy records changed during review. The reviewed baseline is stale. "
                      "Rerun `dg.py fleet push` to review again.")
    try:
        fleet_admin.publish_update.write_atomic(output, envelope, force=False)
    except (OSError, fleet_admin.publish_update.PublishError) as exc:
        raise DgError(f"cannot save the signed policy: {exc}") from None
    state = load_state(state_file)
    state["fleets"][fleet] = {"version": version, "envelope": str(output.resolve()), "uploaded": False,
                              "envelopeSha256": hashlib.sha256(envelope).hexdigest(), "serverUrl": server.base}
    save_state(state_file, state)
    upload(server, envelope, fleet, version, state_file)
    return 0


def cmd_fleet_upload(device: Device | None, args: argparse.Namespace) -> int:
    """Retry only the exact bytes validated and saved by fleet push."""
    import fleet_admin

    settings = fleet_settings(args)
    path = Path(args.envelope).expanduser().resolve()
    state_file = state_path(args)
    records = load_state(state_file)["fleets"]
    fleet = next((fleet for fleet, entry in records.items() if entry["envelope"] == str(path)), None)
    entry = records.get(fleet)
    if entry is None or not entry.get("envelopeSha256"):
        raise DgError("no validated envelope recorded for this file. Rerun `dg.py fleet push` to review again.")
    if entry.get("serverUrl") != settings["serverUrl"]:
        raise DgError("retry must use the server that supplied the reviewed baseline")
    try:
        envelope = fleet_admin.read_bytes(path, fleet_admin.PROTOCOL["envelope"]["maxEncodedBytes"])
    except (OSError, ValueError):
        raise DgError("the saved validated envelope is missing or unreadable. "
                      "Restore it or rerun `dg.py fleet push` to review again.") from None
    if hashlib.sha256(envelope).hexdigest() != entry["envelopeSha256"]:
        raise DgError("the saved envelope bytes changed. Restore the validated envelope or rerun `dg.py fleet push`.")
    print(f"Fleet {fleet}, policy version {entry['version']}.")
    server = fleet_server(settings)
    server.check_scope(fleet, upload=True, bootstrap=args.bootstrap)
    upload(server, envelope, fleet, entry["version"], state_file)
    return 0


def when(seconds: object) -> str:
    if type(seconds) is not int:
        return "never"
    return datetime.datetime.fromtimestamp(seconds, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def describe_device(status: dict, policy: dict) -> list[str]:
    last = status.get("lastSync") if isinstance(status.get("lastSync"), dict) else {}
    latest = policy.get("latest") if isinstance(policy.get("latest"), dict) else {}
    generation = last.get("verifiedGeneration") if isinstance(last.get("verifiedGeneration"), dict) else {}
    lines = [f"device {plain(status.get('deviceId'))} (fleet {plain(status.get('fleetId'))})",
             f"  last seen: {when(status.get('lastSeen'))}",
             f"  uploaded policy: version {plain(latest.get('version', 'none'))}",
             f"  reported policy: version {plain(last.get('fleetPolicyVersion', 'none'))}"]
    if generation:
        lines.append(f"  verified generation: policy version {plain(generation.get('fleetPolicyVersion'))}, "
                     f"verified {plain(generation.get('verifiedSha256'))}")
        applied = latest.get("version") is not None and generation.get("fleetPolicyVersion") == latest.get("version")
        lines.append("  applied: yes, verified on the device" if applied
                     else "  applied: not yet; the device takes it at its next sync")
    else:
        lines.append("  verified generation: none reported")
    filter_status = status.get("filterStatus") if isinstance(status.get("filterStatus"), dict) else {}
    family = filter_status.get("familyDns") if isinstance(filter_status.get("familyDns"), dict) else {}
    private = filter_status.get("privateDns") if isinstance(filter_status.get("privateDns"), dict) else {}
    home = filter_status.get("homeFilter") if isinstance(filter_status.get("homeFilter"), dict) else {}
    lines.append(f"  filterStatus: {plain(filter_status.get('summary', 'unknown'))}"
                 f" (profile {plain(filter_status.get('profile', 'unknown'))}, family DNS "
                 f"{plain(family.get('outcome', 'unknown'))} via {plain(family.get('route', 'unknown'))}, "
                 f"Private DNS {plain(private.get('mode', 'unknown'))}, "
                 f"home filter {plain(home.get('status', 'unknown'))})")
    errors = filter_status.get("filterPassErrors") or []
    if errors:
        lines.append(f"  filter errors: {plain(', '.join(map(str, errors)))}")
    alerts = status.get("alerts") or []
    lines.append(f"  alerts: {plain(', '.join(map(str, alerts))) if alerts else 'none'}")
    return lines


def cmd_fleet_status(device: Device | None, args: argparse.Namespace) -> int:
    """The device's own report, read back through the server (device-reported, so untrusted)."""
    settings = fleet_settings(args)
    server = fleet_server(settings)
    server.check_scope(settings.get("fleetId"), upload=False, bootstrap=args.bootstrap)
    devices = args.device_ids or settings.get("deviceIds") or server.devices(settings.get("fleetId"))
    if not devices:
        print("The server lists no device for this token.")
        return 0
    for device_id in devices:
        if not DEVICE_ID.fullmatch(device_id):
            raise DgError(f"not a device ID: {plain(device_id)}")
        print("\n".join(describe_device(server.device_status(device_id), server.device_policy(device_id))))
    return 0


def cmd_fleet_set_token(device: Device | None, args: argparse.Namespace) -> int:
    """Saves the admin token in the credential store, typed with no echo. It is never shown."""
    explicit = args.config is not None
    config = load_fleet_config(Path(args.config) if explicit else config_dir() / "fleet.json", explicit)
    name = args.token_name or config.get("tokenName") or FLEET_TOKEN_NAME
    if sys.platform not in ("win32", "darwin"):
        raise DgError(f"no credential store here; let a secret manager fill {FLEET_TOKEN_ENV}")
    token = getpass.getpass(f"Admin token for {name} (not shown): ").strip()
    if not re.fullmatch(TOKEN_PATTERN, token):
        raise DgError("that is not a URL-safe token of 32 to 256 characters; nothing was saved")
    if not store_secret(name, token):
        raise DgError(f"the credential store did not save {name}")
    print(f"Saved as {name}.")
    return 0


def cmd_fleet_set_access(device: Device | None, args: argparse.Namespace) -> int:
    """Saves a Cloudflare Access service token (client ID and secret), typed with no echo. Never shown."""
    if sys.platform not in ("win32", "darwin"):
        raise DgError(f"no credential store here; let a secret manager fill {FLEET_ACCESS_ID_ENV} and "
                      f"{FLEET_ACCESS_SECRET_ENV}")
    client_id = getpass.getpass("Cloudflare Access client ID (not shown): ").strip()
    secret = getpass.getpass("Cloudflare Access client secret (not shown): ").strip()
    if not re.fullmatch(ACCESS_ID_PATTERN, client_id) or not re.fullmatch(ACCESS_SECRET_PATTERN, secret):
        raise DgError("expected a client ID (<32 hex>.access) and a URL-safe secret of 32 to 128 characters; nothing was saved")
    # Secret first: if the second save fails, the old ID no longer pairs with a stale secret unnoticed.
    if not store_secret(FLEET_ACCESS_KEY_TARGET, secret):
        raise DgError("the credential store did not save the service token; nothing was changed")
    if not store_secret(FLEET_ACCESS_ID_TARGET, client_id):
        raise DgError("the credential store saved the secret but not the client ID; the stored pair may not "
                      "match now, so run `dg.py fleet set-access` again")
    print("Saved the Cloudflare Access service token in the credential store. "
          "It is sent only to accessHost in fleet.json.")
    return 0


def add_fleet_parsers(commands: argparse._SubParsersAction) -> None:
    fleet = commands.add_parser("fleet", help="remote path: sign a fleet policy offline, upload it for relay")
    actions = fleet.add_subparsers(dest="fleet_command", required=True)

    def common(parser: argparse.ArgumentParser) -> argparse.ArgumentParser:
        parser.add_argument("--config", help="fleet.json (default: fleet.json in the user's DeviceGuard config folder)")
        parser.add_argument("--state", help="state file (default: fleet-state.json in that folder)")
        parser.add_argument("--server", help=f"admin API https://host[:port] (else {FLEET_SERVER_ENV} or serverUrl)")
        parser.add_argument("--token-name", help=f"credential holding the admin token (default {FLEET_TOKEN_NAME})")
        parser.add_argument("--bootstrap", action="store_true",
                            help="allow the server's all-fleet bootstrap token (routine work: a fleet-upload one)")
        parser.set_defaults(offline=True)
        return parser

    push = common(actions.add_parser("push", help="fleet body, review, sign with fleet_admin.py, upload"))
    push.add_argument("file", help="the local policy document (the same file `dg.py apply` takes)")
    push.add_argument("--yes", action="store_true", help="skip the general confirmation only (scripts)")
    push.add_argument("--version", type=int, help="assert the next version (reviewed server version + 1)")
    push.add_argument("--previous", help="latest envelope file if the API returns only its version and digest")
    push.add_argument("--audit-note")
    push.add_argument("--allow-kiosk", action="store_true", help="approve changes to the kiosk section")
    push.add_argument("--allow-network", action="store_true", help="approve changes to filter and homeFilter")
    push.add_argument("--allow-untrusted", action="store_true",
                      help="sign for targets without a verified enrolment record: loud warning, the owner types "
                           "their number (--yes does not skip it), and an audit entry in the state file")
    for key, option, kind in FLEET_OPTIONS:
        if kind in ("strs", "paths"):
            push.add_argument(option, action="append")
        else:
            push.add_argument(option, type=int if kind == "int" else str)
    push.set_defaults(run=cmd_fleet_push)

    sent = common(actions.add_parser("upload", help="retry the exact envelope saved by fleet push"))
    sent.add_argument("envelope")
    sent.set_defaults(run=cmd_fleet_upload)

    status = common(actions.add_parser("status", help="the devices' reports, read back through the server"))
    status.add_argument("device_ids", nargs="*", metavar="DEVICE_ID",
                        help="default: deviceIds in fleet.json, else every device the token sees")
    status.set_defaults(run=cmd_fleet_status)

    token = common(actions.add_parser("set-token", help="save the admin token in the credential store"))
    token.set_defaults(run=cmd_fleet_set_token)

    access = common(actions.add_parser("set-access", help="save a Cloudflare Access service token for accessHost"))
    access.set_defaults(run=cmd_fleet_set_access)


def parse_args(argv: Sequence[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="dg.py", description=__doc__.split("\n\n")[0],
                                     formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    targets = parser.add_mutually_exclusive_group()
    targets.add_argument("-s", "--serial", help="adb device serial (when more than one is connected)")
    targets.add_argument("--all", action="store_true",
                         help="run a local command on each authorized, online adb device")
    parser.add_argument("--package", help=f"application ID (default: {DEFAULT_PACKAGE}, else the pilot ID)")
    parser.add_argument("--model", help="model for the PIN credential name (default: the device's ro.product.model)")
    parser.add_argument("--adb", help="adb executable")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("status").set_defaults(run=cmd_status, batch_allowed=True)
    get = commands.add_parser("get")
    get.add_argument("--out", help="write the document to this file")
    get.set_defaults(run=cmd_get, batch_allowed=True)
    apply = commands.add_parser("apply")
    apply.add_argument("file")
    apply.set_defaults(run=cmd_apply, batch_allowed=True)
    add = commands.add_parser("add-site")
    add.add_argument("label")
    add.add_argument("url")
    add.add_argument("--unlocked", action="store_true",
                     help="when the kiosk is off, create it unlocked (default: locked)")
    add.set_defaults(run=cmd_add_site, batch_allowed=True)
    remove = commands.add_parser("remove-site")
    remove.add_argument("site", help="the tile's label or URL")
    remove.set_defaults(run=cmd_remove_site, batch_allowed=True)
    commands.add_parser("lock").set_defaults(run=cmd_lock, batch_allowed=True)
    commands.add_parser("unlock").set_defaults(run=cmd_unlock, batch_allowed=True)
    commands.add_parser("set-pin", help=f"first PIN from the credential {CREDENTIAL_TEMPLATE}").set_defaults(
        run=cmd_set_pin)
    enrol = commands.add_parser("enrol-remote", help="remote-test build: enrol on the server over USB, no QR")
    enrol.add_argument("--extras", required=True,
                       help="JSON file of the QR's dg.remote.* admin extras (holds the ticket; never printed)")
    enrol.set_defaults(run=cmd_enrol_remote)
    commands.add_parser("remote-status", help="remote-test build: mode and last sync").set_defaults(
        run=cmd_remote_status, batch_allowed=True)
    body = commands.add_parser("fleet-body", help="print the fleet policy body for fleet_admin.py policy --body")
    body.add_argument("file")
    body.set_defaults(run=cmd_fleet_body, offline=True)
    add_fleet_parsers(commands)
    args = parser.parse_args(argv)
    if args.command == "set-pin" and not args.serial:
        parser.error("set-pin requires explicit -s SERIAL or --serial SERIAL")
    if args.all and getattr(args, "offline", False):
        parser.error("--all only works with local adb commands")
    if args.all and not getattr(args, "batch_allowed", False):
        parser.error("--all is unavailable for this command")
    if args.all and args.command == "get" and args.out is not None:
        parser.error("--all get writes policies to stdout; --out would overwrite the same file for each device")
    return args


def run_all_devices(args: argparse.Namespace) -> int:
    if args.command == "apply":
        try:
            args.batch_document = read_document(Path(args.file))
        except (DgError, ValueError):
            raise DgError("batch-policy-unreadable: could not read the policy document") from None
        # The Wi-Fi section can replace or remove networks with saved credentials.
        if "wifi" in args.batch_document:
            raise DgError("Wi-Fi policy changes require explicit -s SERIAL or --serial SERIAL")

    try:
        adb = Adb(adb=args.adb)
        transports = adb.connected_transports()
    except Exception:
        raise DgError("discovery-failed: could not list online adb transports") from None
    if not transports:
        raise DgError("no authorized, online adb devices found")

    failed = False
    for index, (serial, transport) in enumerate(transports, start=1):
        result = ("transport-id-unavailable" if transport is None
                  else run_batch_device(adb, serial, transport, args))
        # Even a serial is adb output. Use the row's ordinal as the diagnostic label.
        print(f"dg: device #{index}: {result}", file=sys.stderr)
        failed = failed or result != "ok"
    return int(failed)


def run_batch_device(adb: Adb, serial: str, transport: str, args: argparse.Namespace) -> str:
    phase = "preflight"
    try:
        device = Device(Adb(serial=serial, adb=adb.adb, transport_id=transport), args.package, args.model)
        phase = "command"
        return "ok" if args.run(device, args) == 0 else "command-failed"
    except TransportChanged:
        return "transport-changed"
    except AdbError:
        return f"adb-{phase}-failed"
    except Exception:
        # Command errors and exceptions can contain raw device text.
        return f"{phase}-failed"


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    for stream in (sys.stdout, sys.stderr):
        # Hebrew tile labels on a Windows console.
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    try:
        if args.all:
            return run_all_devices(args)
        device = None
        if not getattr(args, "offline", False):
            device = Device(Adb(args.serial, args.adb), args.package, args.model)
        return args.run(device, args)
    except DgError as error:
        print(f"dg: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
