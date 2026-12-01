#!/usr/bin/env python3
"""dg: manage a Device Guard (Maakeh) tablet from the computer, with no tap on it.

  dg.py status                      kiosk, protection, filter and FRP state
  dg.py get [--out FILE]            the whole local policy document
  dg.py apply FILE                  validate, then apply a local policy document
                                    (Wi-Fi passwords from passwordEnv / passwordPrompt)
  dg.py add-site LABEL URL          add a kiosk tile (multi-site kiosk)
  dg.py remove-site LABEL_OR_URL    remove a kiosk tile
  dg.py lock | unlock               enter or leave the kiosk
  dg.py set-pin                     first PIN, from the credential store (once, after the QR)

Transport: ADB today, through the PIN-guarded shell bridge
(content://<applicationId>.shellkiosk). The remote path is a signed fleet policy
built offline with fleet_admin.py; `dg.py fleet-body FILE` prints the part of a
local document a fleet policy can carry, the kiosk included. The server only relays it (ADR 43).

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
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Callable, Sequence

import wifi_networks

DEFAULT_PACKAGE = "il.co.shalommaman.deviceguard"
PILOT_PACKAGE = "com.example.lockdowndpc"
CREDENTIAL_TEMPLATE = "DeviceGuard/{model}/admin-pin"
MAX_SITES = 4
# Installed-app tiles (KioskSites.MAX_APPS) count toward this, next to the site tiles.
MAX_APPS = 4
MAX_TILES = 6
# Sections a v1 fleet policy carries (docs/remote-contract/v1.schema.json, $defs/policy).
FLEET_SECTIONS = ("apps", "systemControls", "homeFilter", "managementPins", "kiosk", "filter", "profile", "locale")


class DgError(Exception):
    """A user-facing failure; the message never contains the PIN."""


# ------------------------------------------------------------------ credentials


def read_pin(name: str, platform: str = sys.platform) -> str:
    """The PIN stored under ``name``. Raises DgError when it is not there."""
    if platform == "win32":
        pin = _windows_credential(name)
    elif platform == "darwin":
        pin = _keychain_password(name)
    else:
        pin = os.environ.get("DG_ADMIN_PIN")  # CI and Linux operators: a secret manager fills it.
    if not pin:
        raise DgError(f"no administrator PIN stored as {name}; see `dg.py set-pin --help`")
    if not re.fullmatch(r"[0-9]{6,12}", pin):
        raise DgError(f"the credential {name} is not a 6 to 12 digit PIN")
    return pin


def _windows_credential(name: str) -> str | None:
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
        if re.fullmatch(r"[0-9]{6,12}", text):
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


class Adb:
    """One device over adb. Every call goes through ``run`` so tests can replace it."""

    def __init__(self, serial: str | None = None, adb: str | None = None,
                 run: Callable[..., subprocess.CompletedProcess] = subprocess.run):
        self.serial = serial
        self.adb = adb or shutil.which("adb") or "adb"
        self.run = run

    def _base(self) -> list[str]:
        return [self.adb] + (["-s", self.serial] if self.serial else [])

    def shell(self, command: str, stdin: str | None = None) -> str:
        """Runs ``command`` in the device shell. With ``stdin`` the command is read from it."""
        # -T: no PTY, so a command read from stdin (with the PIN) is never echoed back.
        args = self._base() + ["shell", "-T"] + ([] if stdin is not None else [command])
        try:
            result = self.run(args, input=stdin if stdin is not None else None,
                              capture_output=True, text=True, encoding="utf-8", timeout=120)
        except FileNotFoundError:
            raise DgError("adb was not found; install Android platform-tools and put adb on PATH") from None
        except subprocess.TimeoutExpired:
            raise DgError("the device did not answer within 120 s") from None
        if result.returncode != 0:
            # Redact first: a cut could split a secret so it no longer matches.
            raise DgError(f"adb failed: {redact((result.stderr or result.stdout).strip(), stdin)[:300]}")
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
        for candidate in (DEFAULT_PACKAGE, PILOT_PACKAGE):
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
        detail = answer.get("errors") or answer.get("detail") or ""
        raise DgError(f"{answer.get('code', 'error')}" + (f": {detail}" if detail else ""))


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


def add_site(policy: dict, label: str, url: str) -> dict:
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
        kiosk = {"mode": "MULTI_SITE", "locked": True}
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
    print(f"device: {device.model} ({device.package})")
    print(summarize(status, ("mode", "state", "locked", "lock-task", "protection", "readback", "fault",
                             "policy-error")))
    for index in range(1, MAX_SITES + 1):
        if f"site{index}-url" in status:
            label = unb64(status[f"site{index}-label-b64"]) if f"site{index}-label-b64" in status else ""
            print(f"site{index}: {label} {status[f'site{index}-url']}")
    for index in range(1, MAX_APPS + 1):
        if f"app{index}-package" in status:
            label = unb64(status[f"app{index}-label-b64"]) if f"app{index}-label-b64" in status else ""
            print(f"app{index}: {label} {status[f'app{index}-package']}")
    frp = device.kiosk("frp-status")
    if frp.get("status") == "ok":
        print(summarize(frp, ("frp-outcome", "frp-confirmed")))
    return 0


def cmd_get(device: Device, args: argparse.Namespace) -> int:
    text = json.dumps(device.get_policy(), ensure_ascii=False, indent=2) + "\n"
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
        print(f"wrote {args.out}")
    else:
        sys.stdout.buffer.write(text.encode("utf-8"))
    return 0


def report(answer: dict[str, str]) -> int:
    print(summarize(answer, ("status", "code", "steps", "verified", "errors", "mode", "state", "locked")))
    return 0 if answer.get("status") == "ok" else 1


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
    document, private = with_wifi_passwords(read_document(Path(args.file)))
    return report(device.apply(document, private=private))


def cmd_add_site(device: Device, args: argparse.Namespace) -> int:
    return report(device.apply(add_site(device.get_policy(), args.label, args.url)))


def cmd_remove_site(device: Device, args: argparse.Namespace) -> int:
    return report(device.apply(remove_site(device.get_policy(), args.site)))


def cmd_lock(device: Device, args: argparse.Namespace) -> int:
    return report(device.kiosk("lock", pin=True))


def cmd_unlock(device: Device, args: argparse.Namespace) -> int:
    return report(device.kiosk("unlock", pin=True))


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


def parse_args(argv: Sequence[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="dg.py", description=__doc__.split("\n\n")[0],
                                     formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    parser.add_argument("-s", "--serial", help="adb device serial (when more than one is connected)")
    parser.add_argument("--package", help=f"application ID (default: {DEFAULT_PACKAGE}, else the pilot ID)")
    parser.add_argument("--model", help="model for the PIN credential name (default: the device's ro.product.model)")
    parser.add_argument("--adb", help="adb executable")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("status").set_defaults(run=cmd_status)
    get = commands.add_parser("get")
    get.add_argument("--out", help="write the document to this file")
    get.set_defaults(run=cmd_get)
    apply = commands.add_parser("apply")
    apply.add_argument("file")
    apply.set_defaults(run=cmd_apply)
    add = commands.add_parser("add-site")
    add.add_argument("label")
    add.add_argument("url")
    add.set_defaults(run=cmd_add_site)
    remove = commands.add_parser("remove-site")
    remove.add_argument("site", help="the tile's label or URL")
    remove.set_defaults(run=cmd_remove_site)
    commands.add_parser("lock").set_defaults(run=cmd_lock)
    commands.add_parser("unlock").set_defaults(run=cmd_unlock)
    commands.add_parser("set-pin", help=f"first PIN from the credential {CREDENTIAL_TEMPLATE}").set_defaults(
        run=cmd_set_pin)
    body = commands.add_parser("fleet-body", help="print the fleet policy body for fleet_admin.py policy --body")
    body.add_argument("file")
    body.set_defaults(run=cmd_fleet_body, offline=True)
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    for stream in (sys.stdout, sys.stderr):
        # Hebrew tile labels on a Windows console.
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    try:
        device = None
        if not getattr(args, "offline", False):
            device = Device(Adb(args.serial, args.adb), args.package, args.model)
        return args.run(device, args)
    except DgError as error:
        print(f"dg: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
