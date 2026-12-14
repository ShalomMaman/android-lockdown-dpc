#!/usr/bin/env python3
"""Issue and verify Maakeh remote-management files offline."""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import os
import re
import secrets
import sys
import tempfile
import time
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

import android_attestation as attestation
import publish_update
from remote_contract import (
    CONTRACT,
    PROTOCOL,
    SCHEMA,
    TICKET_BYTES,
    b64url,
    canonical,
    decode,
    envelope_error,
    hash_hex,
    load,
    parse_wire,
    payload_error,
    pointer,
    schema_error,
    spki_point,
    write_private_bundle,
)


class FleetError(ValueError):
    """An operator-facing refusal with no credential values."""


FIXTURE_VECTORS = CONTRACT / "vectors"
OFFLINE_ADMIN_FIXTURE_SPKI = decode(load(FIXTURE_VECTORS / "offline-admin.json")["adminKeySpki"])
FIXTURE_KEY_IDS = frozenset(
    key["keyId"] for key in load(FIXTURE_VECTORS / "signed-documents.json")["keys"].values()
) | {b64url(hashlib.sha256(OFFLINE_ADMIN_FIXTURE_SPKI).digest())}
IDENTITY_TYPES = {"serial", "enrollmentSpecificId"}
MAX_INPUT_BYTES = 4 * 1024 * 1024
DEFAULT_REVOCATION_MAX_AGE_DAYS = 7
REVOCATION_CLOCK_TOLERANCE_SECONDS = 5 * 60


def read_bytes(path: Path, limit: int = MAX_INPUT_BYTES) -> bytes:
    with path.expanduser().open("rb") as source:
        data = source.read(limit + 1)
    if len(data) > limit:
        raise FleetError("input file is too large")
    return data


def read_json(path: Path) -> object:
    try:
        return parse_wire(read_bytes(path))
    except (ValueError, RecursionError):
        raise FleetError(f"invalid strict JSON input: {path.name}") from None


def check_definition(name: str, value: object, label: str) -> None:
    if error := schema_error(SCHEMA["$defs"][name], value):
        raise FleetError(f"{label}: {error[0]} at {error[1] or '/'}")


def check_document(document: object) -> None:
    if error := payload_error(document):
        raise FleetError(f"{error[0]} at {error[1] or '/'}")


def key_id(spki: bytes) -> str:
    fingerprint = b64url(hashlib.sha256(spki).digest())
    if fingerprint in FIXTURE_KEY_IDS:
        raise FleetError("contract fixture keys are refused")
    return fingerprint


def require_p256(raw: bytes) -> str:
    encoded = b64url(raw)
    if spki_point(encoded) is None:
        raise FleetError("key must use named P-256 with an uncompressed public point")
    key_id(raw)
    return encoded


def public_spki(path: Path) -> str:
    try:
        raw = attestation.openssl(["pkey", "-pubin", "-inform", "PEM", "-in",
                                   str(path.expanduser().resolve()), "-outform", "DER"])
    except attestation.AttestationError:
        raise FleetError("OpenSSL could not read the PEM public key") from None
    return require_p256(raw)


@dataclass(frozen=True)
class SigningKey:
    path: Path
    passin: str
    spki: bytes
    fingerprint: str

    @classmethod
    def open(cls, args: argparse.Namespace) -> SigningKey:
        path = args.private_key.expanduser().resolve()
        if not path.is_file() or path.is_relative_to(CONTRACT.parents[1]):
            raise FleetError("--private-key must name a PEM file outside the checkout")
        check_output(args.output, path)
        passin = publish_update.openssl_passin(args.key_passphrase_env)
        try:
            spki = attestation.openssl(["pkey", "-inform", "PEM", "-in", str(path),
                                        "-passin", passin, "-pubout", "-outform", "DER"])
        except attestation.AttestationError:
            raise FleetError("OpenSSL could not read the private PEM; check the key and passphrase variable") from None
        require_p256(spki)
        return cls(path, passin, spki, key_id(spki))

    def sign(self, payload: bytes) -> bytes:
        try:
            return attestation.openssl(
                ["dgst", "-sha256", "-passin", self.passin, "-sign", str(self.path)], payload,
            )
        except attestation.AttestationError:
            raise FleetError("OpenSSL could not sign the document") from None


def check_output(output: Path, *inputs: Path) -> None:
    path = output.expanduser().resolve()
    if path.is_relative_to(CONTRACT.parents[1]):
        raise FleetError("write fleet files outside the Maakeh checkout")
    for source in inputs:
        other = source.expanduser().resolve()
        if path == other or (path.exists() and other.exists() and path.samefile(other)):
            raise FleetError("output must not overwrite an input file")


def signed_envelope(document: dict, key: SigningKey) -> bytes:
    check_document(document)
    payload = canonical(document)
    limit = PROTOCOL["envelope"]["maxEncodedBytes"]
    if len(payload) > limit:
        raise FleetError("payload exceeds the signed envelope size limit")
    signature = key.sign(payload)
    # Catch a key file replacement between deriving the public key and signing.
    attestation.verify_signature(key.spki, payload, signature)
    envelope = canonical({"format": "dg-signed/1", "keyId": key.fingerprint,
                          "payload": b64url(payload), "signature": b64url(signature)})
    if envelope_error(envelope):
        raise FleetError("signed envelope exceeds the wire limit or is malformed")
    return envelope


def emit(args: argparse.Namespace, document: dict, key: SigningKey) -> None:
    publish_update.write_atomic(args.output, signed_envelope(document, key), args.force)


def header(fleet: str, kind: str) -> dict:
    return {"schemaVersion": 1, "type": kind, "fleetId": fleet}


def checked_key_roles(document: dict, root: str) -> None:
    successor = document.get("successorRoot")
    admin = document.get("offlineAdminKey")
    roles = [root, document["serverKey"], *document["fleetPolicyKeys"]]
    if successor is not None:
        roles.append(successor)
    if admin is not None:
        roles.append(admin)
    for role in roles:
        key_id(decode(role))
    if len(set(roles)) != len(roles):
        raise FleetError("the root, successor, server, fleet policy and offline administrator keys must be distinct")
    servers = document.get("serverUrls")
    if servers is not None and (not servers or servers[0] != document["serverUrl"]):
        raise FleetError("serverUrls must start with serverUrl")


def keyset(args: argparse.Namespace) -> None:
    key = SigningKey.open(args)
    public_inputs = [*args.policy_public_key, args.server_public_key]
    if args.successor_root_public_key:
        public_inputs.append(args.successor_root_public_key)
    if args.offline_admin_public_key:
        public_inputs.append(args.offline_admin_public_key)
    check_output(args.output, *public_inputs)
    document = {
        **header(args.fleet_id, "keyset"),
        "keySetVersion": args.key_set_version,
        "serverUrl": args.server_url[0],
        "fleetPolicyKeys": [public_spki(path) for path in args.policy_public_key],
        "serverKey": public_spki(args.server_public_key),
    }
    if args.successor_root_public_key is not None:
        document["successorRoot"] = public_spki(args.successor_root_public_key)
    if args.offline_admin_public_key is not None:
        document["offlineAdminKey"] = public_spki(args.offline_admin_public_key)
    if len(args.server_url) > 1:
        # Only a list: installed apps that predate serverUrls refuse the field,
        # so a single-server key set keeps the old shape.
        document["serverUrls"] = args.server_url
    checked_key_roles(document, b64url(key.spki))
    emit(args, document, key)
    print(f"Signed key set version {args.key_set_version}. Root fingerprint {key.fingerprint}")


def read_envelope(path: Path) -> tuple[dict, bytes]:
    return parse_envelope(read_bytes(path, PROTOCOL["envelope"]["maxEncodedBytes"]))


def parse_envelope(raw: bytes) -> tuple[dict, bytes]:
    if envelope_error(raw):
        raise FleetError("invalid signed document envelope")
    envelope = parse_wire(raw)
    if envelope["keyId"] in FIXTURE_KEY_IDS:
        raise FleetError("contract fixture keys are refused")
    return envelope, decode(envelope["payload"])


def signed_payload(raw: bytes, expected_type: str) -> dict:
    try:
        document = parse_wire(raw)
    except (ValueError, RecursionError):
        raise FleetError("invalid signed JSON payload") from None
    check_document(document)
    if document["type"] != expected_type:
        raise FleetError(f"expected a {expected_type} document")
    return document


def policy_signing_key(args: argparse.Namespace) -> SigningKey:
    check_output(args.output, args.keyset, args.root_public_key)
    root = public_spki(args.root_public_key)
    envelope, payload = read_envelope(args.keyset)
    if envelope["keyId"] != key_id(decode(root)):
        raise FleetError("key set signer does not match --root-public-key")
    attestation.verify_signature(decode(root), payload, decode(envelope["signature"]))
    document = signed_payload(payload, "keyset")
    checked_key_roles(document, root)
    if document["fleetId"] != args.fleet_id or document["keySetVersion"] != args.key_set_version:
        raise FleetError("key set fleet or version does not match the document")
    key = SigningKey.open(args)
    if b64url(key.spki) not in document["fleetPolicyKeys"]:
        raise FleetError("private key is not a fleet policy key in the verified key set")
    return key


def identity_fields(value: object) -> None:
    if (not isinstance(value, dict) or not {"identityType", "identity", "firmwareFamily"} <= value.keys()
            or any(not isinstance(value[field], str) or not value[field].strip()
                   for field in ("identityType", "identity", "firmwareFamily"))
            or value["identityType"] not in IDENTITY_TYPES):
        raise FleetError("inventory requires an identityType, identity and firmwareFamily for each device")


def issue_credentials(args: argparse.Namespace) -> None:
    check_output(args.output, args.devices)
    if not args.fleet_id.strip():
        raise FleetError("--fleet-id must not be empty")
    devices = read_json(args.devices)
    if not isinstance(devices, list) or not devices or (args.command == "bench-code" and len(devices) != 1):
        raise FleetError("provide a nonempty device list (exactly one device for bench-code)")
    for device in devices:
        identity_fields(device)
        if set(device) != {"identityType", "identity", "firmwareFamily"}:
            raise FleetError("unexpected field in the device list")
    identities = {(device["identityType"], device["identity"]) for device in devices}
    if len(identities) != len(devices):
        raise FleetError("the device list repeats an identity")
    bench = args.command == "bench-code"
    hours = 1 if bench else args.valid_for_hours
    if not 1 <= hours <= 168:
        raise FleetError("enrolment tickets must expire within 1 to 168 hours")
    now = int(time.time())
    inventory, server, codes = [], [], []
    for device in devices:
        random_bytes = secrets.token_bytes(10 if bench else TICKET_BYTES)
        code = base64.b32encode(random_bytes).decode("ascii") if bench else b64url(random_bytes)
        digest = hash_hex(code.encode("ascii") if bench else random_bytes)
        registration = {"ticketSha256": digest, "fleetId": args.fleet_id,
                        "expiresAt": now + hours * 3600, "maxUses": 1}
        if bench:
            registration["maxAttempts"] = 5
        server.append(registration)
        inventory.append({"ticketSha256": digest, "fleetId": args.fleet_id, **device})
        codes.append(code)
    write_private_bundle(args.output.expanduser().resolve(), {
        "bench-code.txt" if bench else "tickets.txt": ("\n".join(codes) + "\n").encode("ascii"),
        "inventory.json": canonical(inventory) + b"\n",
        "server.json": canonical(server) + b"\n",
    })
    print(f"Created {len(codes)} one-use enrolment credential(s) with a {hours}-hour lifetime.")


def load_inventory(paths: list[Path]) -> dict[str, dict]:
    entries = {}
    for path in paths:
        inventory = read_json(path)
        if not isinstance(inventory, list):
            raise FleetError("expected a list of local enrolment inventory entries")
        for entry in inventory:
            identity_fields(entry)
            digest = entry.get("ticketSha256")
            check_definition("sha256Hex", digest, "inventory ticket digest")
            if not isinstance(entry.get("fleetId"), str) or not entry["fleetId"].strip():
                raise FleetError("inventory fleetId is missing")
            if digest in entries:
                raise FleetError("inventory repeats a ticket digest")
            entries[digest] = entry
    return entries


def load_revocations(path: Path, max_age_days: int) -> set[str]:
    if max_age_days <= 0:
        raise FleetError("--revocation-max-age-days must be positive")
    with path.expanduser().open("rb") as source:
        age = time.time() - os.fstat(source.fileno()).st_mtime
        if age < -REVOCATION_CLOCK_TOLERANCE_SECONDS:
            raise FleetError("Android attestation revocation list has a future modification time")
        if age > max_age_days * 24 * 3600:
            raise FleetError(f"Android attestation revocation list is older than {max_age_days} day(s)")
        raw = source.read(MAX_INPUT_BYTES + 1)
    if len(raw) > MAX_INPUT_BYTES:
        raise FleetError("Android attestation revocation list is too large")
    try:
        status = parse_wire(raw)
    except (ValueError, RecursionError):
        raise FleetError("invalid Android attestation revocation list") from None
    if not isinstance(status, dict) or not isinstance(status.get("entries"), dict):
        raise FleetError("invalid Android attestation revocation list")
    serials = set()
    for serial, entry in status["entries"].items():
        if (not re.fullmatch(r"[0-9a-fA-F]+", serial) or not isinstance(entry, dict)
                or entry.get("status") not in ("REVOKED", "SUSPENDED")):
            raise FleetError("invalid Android attestation revocation entry")
        serials.add(serial.lower().lstrip("0") or "0")
    return serials


def enrolment_transcript(record: dict) -> bytes:
    return canonical([
        "dg-enrol/1", record["challenge"], record["ticketSha256"],
        hash_hex(canonical(record["attestationChain"])), hash_hex(canonical(record["facts"])),
    ])


@dataclass(frozen=True)
class EnrolmentVerifier:
    inventory: dict
    roots: list[attestation.Certificate]
    revoked: set[str]
    package: str
    signer: bytes

    @classmethod
    def open(cls, args: argparse.Namespace) -> EnrolmentVerifier:
        if not all((args.inventory, args.attestation_roots, args.revocation_list,
                    args.expected_package, args.expected_signer_sha256)):
            raise FleetError("offline verification requires inventory, attestation roots, "
                             "revocation list, expected package and APK signer SHA-256")
        check_definition("packageName", args.expected_package, "expected package")
        signer = publish_update.normalize_certificate_sha256(args.expected_signer_sha256)
        roots = read_bytes(args.attestation_roots).decode("ascii")
        if roots.lstrip().startswith("["):
            roots = read_json(args.attestation_roots)
            if not isinstance(roots, list):
                raise FleetError("expected an array of attestation roots")
        return cls(
            load_inventory(args.inventory), attestation.root_certificates(roots),
            load_revocations(args.revocation_list, args.revocation_max_age_days), args.expected_package,
            bytes.fromhex(signer),
        )

    def verify(self, record: object, fleet: str) -> tuple[str, str, int]:
        if not isinstance(record, dict):
            raise FleetError("enrolment record must be an object")
        if record.get("fleetId") != fleet:
            raise FleetError("enrolment record belongs to a different fleet")
        ticket_sha = record.get("ticketSha256")
        check_definition("sha256Hex", ticket_sha, "enrolment ticket digest")
        entry = self.inventory.get(ticket_sha)
        if entry is None or entry["fleetId"] != fleet:
            raise FleetError("enrolment ticket is absent from the local fleet inventory")
        check_definition("base64url32", record.get("deviceId"), "device ID")
        check_definition("base64url32", record.get("challenge"), "challenge")
        check_definition("base64url", record.get("transcriptSignature"), "transcript signature")
        encoded_chain = record.get("attestationChain")
        if not isinstance(encoded_chain, list) or not 1 <= len(encoded_chain) <= 16:
            raise FleetError("attestation chain must contain 1 to 16 DER certificates")
        chain = []
        for encoded_cert in encoded_chain:
            check_definition("base64url", encoded_cert, "attestation certificate")
            chain.append(attestation.certificate(decode(encoded_cert)))
        attestation.verify_chain(chain, self.roots, self.revoked)
        serial = attestation.verify_android_fields(
            chain, decode(record["challenge"]), self.package, self.signer,
        )
        device_id = key_id(chain[0].spki)
        if device_id != record["deviceId"]:
            raise FleetError("device ID does not match the attested leaf key")
        facts = record.get("facts")
        if not isinstance(facts, dict) or type(facts.get("sdk")) is not int or facts["sdk"] < 29:
            raise FleetError("enrolment facts must report a supported Android SDK")
        try:
            attestation.verify_signature(chain[0].spki, enrolment_transcript(record),
                                         decode(record["transcriptSignature"]))
        except attestation.AttestationError:
            raise FleetError("enrolment transcript signature does not match the attested key") from None
        identity = serial if entry["identityType"] == "serial" else facts.get("enrollmentSpecificId")
        if entry["identityType"] == "enrollmentSpecificId" and facts["sdk"] < 31:
            raise FleetError("enrollment-specific identity requires Android 12 or newer")
        if identity != entry["identity"]:
            raise FleetError("device identity does not match the local enrolment inventory")
        if facts.get("firmwareFamily") != entry["firmwareFamily"]:
            raise FleetError("firmware family does not match the local enrolment inventory")
        return device_id, entry["firmwareFamily"], facts["sdk"]


def verify_enrolment(args: argparse.Namespace) -> None:
    verifier = EnrolmentVerifier.open(args)
    verifier.verify(read_json(args.record), args.fleet_id)
    print("Enrolment record verified against the local fleet inventory.")


def drill_passes(path: Path | None) -> set[str]:
    if path is None:
        return set()
    records = read_json(path)
    if not isinstance(records, list):
        raise FleetError("drill evidence must list records by firmware family")
    passed = set()
    seen = set()
    for record in records:
        if not isinstance(record, dict) or not isinstance(record.get("firmwareFamily"), str):
            raise FleetError("drill evidence requires a firmwareFamily for each record")
        family = record["firmwareFamily"]
        if not family.strip() or family in seen:
            raise FleetError("drill evidence has an empty or repeated firmware family")
        seen.add(family)
        offline = record.get("offline")
        if (isinstance(offline, dict) and offline.get("tool") == "tools/update_drill.py"
                and offline.get("scope") == "offline-half-only" and offline.get("verdict") == "PASS"
                and record.get("onDevice") == "PASS"
                and isinstance(record.get("onDeviceEvidence"), str)
                and record["onDeviceEvidence"].strip()):
            passed.add(family)
    return passed


def policy_diff(before: object, after: object, path: str = "") -> list[str]:
    if before is MISSING and isinstance(after, dict) and after:
        before = {}
    if after is MISSING and isinstance(before, dict) and before:
        after = {}
    if isinstance(before, dict) and isinstance(after, dict):
        lines = []
        for field in sorted(before.keys() | after.keys()):
            lines.extend(policy_diff(before.get(field, MISSING), after.get(field, MISSING),
                                     pointer(path, field)))
        return lines
    if before is not MISSING and after is not MISSING and canonical(before) == canonical(after):
        return []
    return [f"{path}: {display_value(before)} -> {display_value(after)}"]


MISSING = object()


def display_value(value: object) -> str:
    return "(absent)" if value is MISSING else canonical(value).decode("utf-8")


def validate_policy_body(body: dict) -> None:
    # A kiosk is accepted (blocker 10): the device validates it with the console's
    # rules before commit, and its kiosk-off recovery override is the local way out.
    home_filter = body.get("homeFilter", {})
    if body.get("profile") == "light":
        raise FleetError("the v1 device refuses profile light (remote-light-unsupported); use standard")
    family = body.get("filter", {}).get("familyDns", {})
    if family.get("enabled") and home_filter.get("enabled"):
        raise FleetError("the family DNS filter and the full home filter are exclusive; turn one off")
    if home_filter.get("enabled") and "routing" not in home_filter:
        raise FleetError("an enabled home filter requires routing for device read-back")
    ca = home_filter.get("caCertificate")
    if ca is not None:
        raw = base64.b64decode(ca, validate=True)
        try:
            canonical_der = attestation.openssl(["x509", "-inform", "DER", "-outform", "DER"], raw)
            constraints = attestation.openssl(["x509", "-inform", "DER", "-noout",
                                               "-ext", "basicConstraints"], raw)
        except attestation.AttestationError:
            raise FleetError("homeFilter CA must be a single DER X.509 CA certificate") from None
        if raw != canonical_der or b"CA:TRUE" not in constraints:
            raise FleetError("homeFilter CA must be a single DER X.509 CA certificate")


def untrusted_audit_note(note: str | None, devices: Iterable[str]) -> str:
    exception = "--allow-untrusted used for " + ", ".join(sorted(devices))
    return f"{note}; {exception}" if note else exception


def policy(args: argparse.Namespace, *, show_diff: bool = True) -> None:
    inputs = [args.body, *args.enrolment_record, *args.inventory]
    inputs.extend(path for path in (args.attestation_roots, args.revocation_list,
                                    args.previous, args.drill_evidence) if path is not None)
    check_output(args.output, *inputs)
    body = read_json(args.body)
    document = {
        **header(args.fleet_id, "fleet-policy"), "keySetVersion": args.key_set_version,
        "fleetPolicyVersion": args.version, "deviceIds": args.device_id, "policy": body,
    }
    if args.audit_note is not None:
        document["auditNote"] = args.audit_note
    check_document(document)
    validate_policy_body(body)
    if FIXTURE_KEY_IDS.intersection(args.device_id):
        raise FleetError("contract fixture keys are refused as device IDs")

    previous = None
    if args.previous is not None:
        _, previous_raw = read_envelope(args.previous)
        previous = signed_payload(previous_raw, "fleet-policy")
        if previous["fleetId"] != args.fleet_id or previous["fleetPolicyVersion"] >= args.version:
            raise FleetError("previous policy must be for the same fleet and have a lower version")

    verified = {}
    supplied = set()
    if args.enrolment_record:
        verifier = EnrolmentVerifier.open(args)
        for path in args.enrolment_record:
            record = read_json(path)
            device = record.get("deviceId") if isinstance(record, dict) else None
            check_definition("base64url32", device, "enrolment record device ID")
            if device in supplied or device not in args.device_id:
                raise FleetError("enrolment records must be unique and belong to a policy target")
            supplied.add(device)
            try:
                _, family, sdk = verifier.verify(record, args.fleet_id)
            except (FleetError, attestation.AttestationError, UnicodeError) as exc:
                if not args.allow_untrusted:
                    raise FleetError(f"untrusted device: {exc}") from None
            else:
                verified[device] = (family, sdk)
    untrusted = set(args.device_id) - verified.keys()
    if untrusted:
        if not args.allow_untrusted:
            raise FleetError("untrusted device: each target requires a verified enrolment record")
        document["auditNote"] = untrusted_audit_note(args.audit_note, untrusted)

    controls = body.get("systemControls", {})
    if "locale" in body and any(sdk < 33 for _, sdk in verified.values()):
        raise FleetError("a verified target cannot enforce locale before Android 13")
    # An omitted control inherits the blocking default on production devices.
    if controls.get("developer_options_and_adb", True):
        passed = drill_passes(args.drill_evidence)
        if untrusted or any(family not in passed for family, _ in verified.values()):
            raise FleetError("ADB guard: every target needs a verified firmware family with a "
                             "locally recorded self-update drill PASS")
    key = policy_signing_key(args)
    emit(args, document, key)
    print(f"Signed fleet policy version {args.version} for {len(args.device_id)} device(s).")
    print(f"Verified enrolment records: {len(verified)}. Untrusted targets: {len(untrusted)}.")
    if controls.get("app_stores_and_installers") is False:
        print("GLOBAL INSTALL EXPOSURE: app stores and installers are allowed.")
    kiosk = body.get("kiosk", {})
    if kiosk.get("mode", "OFF") != "OFF":
        print("KIOSK NEEDS A RECOVERY CODE: a device that holds no recovery verifier refuses this "
              "policy (remote-kiosk-needs-recovery), and a used code leaves none. Deliver a fresh "
              "`fleet_admin.py recovery` verifier to every target before or with this policy; "
              "one uploaded with it is processed first, in the same sync.",
              file=sys.stderr)
        if kiosk.get("locked") is not False:
            # Mirrors StudentKioskHardening.requiredControls() (without the drill-gated ADB lock).
            overridden = [field for field in ("factory_reset", "safe_boot", "wifi_configuration") if controls.get(field) is False]
            if overridden:
                print(f"WARNING: the student kiosk floor overrides false for {', '.join(overridden)}. "
                      "These restrictions stay on while the kiosk is active.", file=sys.stderr)
    if not show_diff:
        return
    if previous is None:
        print("Policy fields:")
        comparison = {}
    else:
        print(f"Field changes from supplied version {previous['fleetPolicyVersion']}:")
        comparison = previous
    # Versions and fleet are already named above. Include targets and any audit-note changes.
    fields = ("deviceIds", "policy", "auditNote")
    lines = policy_diff({field: comparison[field] for field in fields if field in comparison},
                        {field: document[field] for field in fields if field in document})
    print("\n".join(lines) if lines else "No field changes.")


def recovery(args: argparse.Namespace) -> None:
    if args.device_id in FIXTURE_KEY_IDS:
        raise FleetError("contract fixture keys are refused as device IDs")
    output = args.output.expanduser()
    if output.exists() or output.is_symlink():
        raise FileExistsError("recovery output directory already exists")
    output = output.resolve()
    key = policy_signing_key(args)
    spec = PROTOCOL["recovery"]
    code = "".join(secrets.choice(spec["codeAlphabet"]) for _ in range(spec["codeCharacters"]))
    salt = secrets.token_bytes(spec["saltBytes"])
    verifier = hashlib.pbkdf2_hmac("sha256", code.encode("ascii"), salt,
                                   spec["iterations"], dklen=spec["derivedBytes"])
    document = {
        **header(args.fleet_id, "recovery"), "keySetVersion": args.key_set_version,
        "recoveryVersion": args.version, "deviceId": args.device_id,
        "salt": b64url(salt), "verifier": b64url(verifier),
    }
    size = spec["displayGroupSize"]
    grouped_code = " ".join(code[start:start + size] for start in range(0, len(code), size))
    code_file = "recovery-code.txt"
    write_private_bundle(output, {
        "recovery.json": signed_envelope(document, key),
        code_file: (grouped_code + "\n").encode("ascii"),
    })
    print(output / code_file)


def reanchor(args: argparse.Namespace) -> None:
    if args.device_id in FIXTURE_KEY_IDS:
        raise FleetError("contract fixture keys are refused as device IDs")
    if args.policy_envelope is not None and args.keyset_envelope is None:
        raise FleetError("--policy-envelope requires --keyset-envelope")
    key = SigningKey.open(args)
    if args.root_fingerprint != key.fingerprint:
        raise FleetError("private key does not match the current root fingerprint")
    floors = {"keyset": args.keyset_floor, "fleet-policy": args.policy_floor,
              "recovery": args.recovery_floor, "command": args.command_floor}
    document = {
        **header(args.fleet_id, "re-anchor"), "deviceId": args.device_id, "nonce": args.nonce,
        "rootFingerprint": key.fingerprint, "rootSpki": b64url(key.spki), "floors": floors,
    }
    verified_payloads = {}
    trusted_signers = {"keyset": (key.spki,)}
    for kind, path, version_field in (
        ("keyset", args.keyset_envelope, "keySetVersion"),
        ("fleet-policy", args.policy_envelope, "fleetPolicyVersion"),
    ):
        if path is None:
            continue
        check_output(args.output, path)
        envelope, raw = read_envelope(path)
        payload = signed_payload(raw, kind)
        if payload["fleetId"] != args.fleet_id or payload[version_field] != floors[kind]:
            raise FleetError(f"{kind} envelope must match the re-anchor fleet and floor version")
        signer = next((spki for spki in trusted_signers[kind] if key_id(spki) == envelope["keyId"]), None)
        if signer is None:
            raise FleetError(f"{kind} envelope signer is not trusted")
        try:
            attestation.verify_signature(signer, raw, decode(envelope["signature"]))
        except attestation.AttestationError:
            raise FleetError(f"{kind} envelope signature is invalid") from None
        if kind == "fleet-policy" and payload["keySetVersion"] < floors["keyset"]:
            # The device refuses a policy whose keySetVersion is below its active key set.
            raise FleetError("fleet-policy envelope must be bound to the re-anchor key set version or later")
        if kind == "keyset":
            checked_key_roles(payload, b64url(key.spki))
            trusted_signers["fleet-policy"] = tuple(decode(spki) for spki in payload["fleetPolicyKeys"])
        verified_payloads[kind] = raw
    if verified_payloads:
        document["floorPayloadSha256"] = {kind: hash_hex(raw) for kind, raw in verified_payloads.items()}
    emit(args, document, key)
    print("Signed the re-anchor document for the supplied console nonce.")


# Offline administrator code (remote-contract README, "Offline administrator code").
OFFLINE_ADMIN = PROTOCOL["offlineAdmin"]
ADMIN_DOMAIN = OFFLINE_ADMIN["domain"]
ADMIN_ALPHABET = OFFLINE_ADMIN["alphabet"]
ADMIN_SCOPES = OFFLINE_ADMIN["scopes"]
ADMIN_MAX_MINUTES = OFFLINE_ADMIN["code"]["minutes"]["maximum"]
ADMIN_DEFAULT_MINUTES = 30
ADMIN_CHALLENGE_BYTES = 35
ADMIN_TAG_BYTES = 10
P256_PRIME = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
# DER SubjectPublicKeyInfo prefix of a compressed named P-256 point (0x02 || x follows).
COMPRESSED_P256_SPKI_PREFIX = bytes.fromhex("3039301306072a8648ce3d020106082a8648ce3d030107032200")


def crockford_normalize(raw: str) -> str:
    text = raw.upper().replace("O", "0").replace("I", "1").replace("L", "1")
    return "".join(char for char in text if char in ADMIN_ALPHABET)


def crockford_encode(data: bytes) -> str:
    bits = "".join(f"{byte:08b}" for byte in data)
    bits += "0" * (-len(bits) % 5)
    return "".join(ADMIN_ALPHABET[int(bits[at:at + 5], 2)] for at in range(0, len(bits), 5))


def crockford_decode(text: str, size: int) -> bytes:
    if len(text) != (size * 8 + 4) // 5 or any(char not in ADMIN_ALPHABET for char in text):
        raise FleetError("the challenge must be 56 characters from the tablet screen")
    bits = "".join(f"{ADMIN_ALPHABET.index(char):05b}" for char in text)
    if "1" in bits[size * 8:]:
        raise FleetError("the challenge has a typing error; check it against the tablet")
    return int(bits[:size * 8], 2).to_bytes(size, "big")


def admin_device_tag(fleet: str, device: str) -> bytes:
    return hashlib.sha256(canonical([ADMIN_DOMAIN, fleet, device])).digest()[:2]


def admin_challenge_x(text: str, fleet: str, device: str) -> bytes:
    """The challenge's x-coordinate after the check byte, device tag and curve checks."""
    raw = crockford_decode(crockford_normalize(text), ADMIN_CHALLENGE_BYTES)
    body, check = raw[:-1], raw[-1:]
    if hashlib.sha256(body).digest()[:1] != check:
        raise FleetError("the challenge has a typing error; check it against the tablet")
    x, tag = body[:32], body[32:]
    if tag != admin_device_tag(fleet, device):
        raise FleetError("the challenge is from another device or fleet; check --device-id and --fleet-id")
    value = int.from_bytes(x, "big")
    rhs = (pow(value, 3, P256_PRIME) - 3 * value + P256_B) % P256_PRIME
    if value >= P256_PRIME or pow(rhs, (P256_PRIME - 1) // 2, P256_PRIME) != 1:
        raise FleetError("the challenge is not a valid device challenge")
    return x


def admin_code(shared: bytes, fleet: str, device: str, admin_spki: str, x: bytes,
               scopes: int, minutes: int) -> str:
    if len(shared) != 32 or not 1 <= scopes <= sum(ADMIN_SCOPES.values()) or not 1 <= minutes <= ADMIN_MAX_MINUTES:
        raise FleetError("invalid offline admin grant")
    info = canonical([ADMIN_DOMAIN, fleet, device, b64url(hashlib.sha256(decode(admin_spki)).digest()), b64url(x)])
    domain = ADMIN_DOMAIN.encode("ascii")
    # HKDF-SHA256 (RFC 5869) with the domain as salt, one 32-byte output block.
    prk = hmac.new(domain, shared, hashlib.sha256).digest()
    key = hmac.new(prk, info + b"\x01", hashlib.sha256).digest()
    head = bytes([scopes, minutes])
    tag = hmac.new(key, domain + b"\x00" + head, hashlib.sha256).digest()[:ADMIN_TAG_BYTES]
    return crockford_encode(head + tag)


def admin_shared_secret(private_key: Path, passin: str, x: bytes) -> bytes:
    with tempfile.TemporaryDirectory(prefix="dg-admin-code-") as temporary:
        peer = Path(temporary) / "challenge.der"
        # Either y works: ECDH with -P has the same x-coordinate as with P.
        peer.write_bytes(COMPRESSED_P256_SPKI_PREFIX + b"\x02" + x)
        try:
            shared = attestation.openssl(["pkeyutl", "-derive", "-inkey", str(private_key), "-passin", passin,
                                          "-peerkey", str(peer), "-peerform", "DER"])
        except attestation.AttestationError:
            raise FleetError("OpenSSL could not derive the code; check the key and passphrase variable") from None
    if len(shared) != 32:
        raise FleetError("OpenSSL returned an unexpected shared value")
    return shared


def admin_scopes(values: list[str] | None) -> int:
    names = values or [OFFLINE_ADMIN["defaultScope"]]
    unknown = sorted(set(names) - ADMIN_SCOPES.keys())
    if unknown:
        raise FleetError(f"unknown scope: {', '.join(unknown)} (choose from {', '.join(ADMIN_SCOPES)})")
    return sum(ADMIN_SCOPES[name] for name in set(names))


def admin_code_command(args: argparse.Namespace) -> None:
    if not args.fleet_id.strip():
        raise FleetError("--fleet-id must not be empty")
    check_definition("base64url32", args.device_id, "device ID")
    if args.device_id in FIXTURE_KEY_IDS:
        raise FleetError("contract fixture keys are refused as device IDs")
    if not 1 <= args.minutes <= ADMIN_MAX_MINUTES:
        raise FleetError(f"--minutes must be 1 to {ADMIN_MAX_MINUTES}")
    scopes = admin_scopes(args.scope)
    path = args.offline_admin_private_key.expanduser().resolve()
    if not path.is_file() or path.is_relative_to(CONTRACT.parents[1]):
        raise FleetError("--offline-admin-private-key must name a PEM file outside the checkout")
    if os.name != "nt" and path.stat().st_mode & 0o077:
        raise FleetError("the offline administrator private key must deny all group and other access")
    passin = publish_update.openssl_passin(args.key_passphrase_env)
    try:
        spki = attestation.openssl(["pkey", "-inform", "PEM", "-in", str(path), "-passin", passin,
                                    "-pubout", "-outform", "DER"])
    except attestation.AttestationError:
        raise FleetError("OpenSSL could not read the private PEM; check the key and passphrase variable") from None
    admin_spki = require_p256(spki)
    x = admin_challenge_x(args.challenge, args.fleet_id, args.device_id)
    code = admin_code(admin_shared_secret(path, passin, x), args.fleet_id, args.device_id, admin_spki,
                      x, scopes, args.minutes)
    names = ", ".join(name for name, bit in ADMIN_SCOPES.items() if scopes & bit)
    print(f"Offline admin code for {args.minutes} minute(s): {names}. Administrator key {key_id(spki)}.",
          file=sys.stderr)
    print(" ".join(code[at:at + 4] for at in range(0, len(code), 4)))


def add_signing_options(parser: argparse.ArgumentParser, *, fleet_policy: bool = False,
                        bundle_output: bool = False) -> None:
    parser.add_argument("--private-key", required=True, type=Path, help="External PEM private key")
    parser.add_argument("--key-passphrase-env", metavar="NAME", help="Environment variable read by OpenSSL")
    parser.add_argument("--fleet-id", required=True)
    if bundle_output:
        parser.add_argument("--output", type=Path, required=True,
                            help="New private output directory outside the checkout")
    else:
        parser.add_argument("--output", type=Path, required=True, help="Output file outside the checkout")
        parser.add_argument("--force", action="store_true", help="Atomically replace an existing output file")
    if fleet_policy:
        parser.add_argument("--keyset", type=Path, required=True, help="Root-signed key set envelope")
        parser.add_argument("--root-public-key", type=Path, required=True, help="Trusted fleet root PEM public key")
        parser.add_argument("--key-set-version", required=True, type=int)
        parser.add_argument("--version", required=True, type=int)


def add_enrolment_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--inventory", action="append", default=[], type=Path, help="Local issuance inventory JSON")
    parser.add_argument("--attestation-roots", type=Path, help="Offline Google hardware attestation roots")
    parser.add_argument("--revocation-list", type=Path, help="Offline Google attestation status JSON")
    parser.add_argument("--revocation-max-age-days", type=int, default=DEFAULT_REVOCATION_MAX_AGE_DAYS,
                        help="Maximum age of the local revocation list by modification time (default: %(default)s)")
    parser.add_argument("--expected-package", help="Expected Maakeh application ID")
    parser.add_argument("--expected-signer-sha256", help="Expected APK signing certificate SHA-256")


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    subcommands = parser.add_subparsers(dest="command", required=True)
    keys = subcommands.add_parser("keyset", help="Build and root-sign a fleet key set")
    add_signing_options(keys)
    keys.add_argument("--key-set-version", required=True, type=int)
    keys.add_argument("--server-url", action="append", required=True,
                      help="Server base URL; repeat for an ordered list (first = primary, at most 3)")
    keys.add_argument("--server-public-key", type=Path, required=True, help="PEM server public key")
    keys.add_argument("--policy-public-key", action="append", type=Path, required=True, help="PEM policy public key")
    keys.add_argument("--offline-admin-public-key", type=Path, help="PEM offline administrator public key")
    keys.add_argument("--successor-root-public-key", type=Path, help="PEM successor root public key")
    keys.set_defaults(run=keyset)

    enrolment = subcommands.add_parser("verify-enrolment", help="Verify a downloaded enrolment record offline")
    enrolment.add_argument("--record", type=Path, required=True)
    enrolment.add_argument("--fleet-id", required=True)
    add_enrolment_options(enrolment)
    enrolment.set_defaults(run=verify_enrolment)

    policies = subcommands.add_parser("policy", help="Validate, review and sign a fleet policy")
    add_signing_options(policies, fleet_policy=True)
    policies.add_argument("--body", type=Path, required=True, help="Policy body JSON")
    policies.add_argument("--device-id", action="append", required=True, help="Target device ID (repeatable)")
    policies.add_argument("--enrolment-record", action="append", default=[], type=Path)
    policies.add_argument("--allow-untrusted", action="store_true", help="Record an exception in the signed audit note")
    policies.add_argument("--previous", type=Path, help="Previous policy envelope for local comparison")
    policies.add_argument("--audit-note")
    policies.add_argument("--drill-evidence", type=Path, help="Recorded offline and on-device passes by firmware family")
    add_enrolment_options(policies)
    policies.set_defaults(run=policy)

    recover = subcommands.add_parser("recovery", help="Write a private recovery code and signed verifier bundle")
    add_signing_options(recover, fleet_policy=True, bundle_output=True)
    recover.add_argument("--device-id", required=True)
    recover.set_defaults(run=recovery)

    for name, help_text in (("tickets", "Issue per-device enrolment tickets"),
                            ("bench-code", "Issue one bench enrolment code")):
        issue = subcommands.add_parser(name, help=help_text)
        issue.add_argument("--fleet-id", required=True)
        issue.add_argument("--devices", required=True, type=Path, help="Local JSON list of device identities and families")
        issue.add_argument("--output", required=True, type=Path, help="New private output directory outside the checkout")
        if name == "tickets":
            issue.add_argument("--valid-for-hours", type=int, default=72, help="Ticket lifetime (default 72, max 168)")
        issue.set_defaults(run=issue_credentials)

    anchor = subcommands.add_parser("reanchor", help="Sign a device's local storage re-anchor challenge")
    add_signing_options(anchor)
    anchor.add_argument("--device-id", required=True)
    anchor.add_argument("--nonce", required=True)
    anchor.add_argument("--root-fingerprint", required=True, help="Current root fingerprint from the device binding")
    for kind in ("keyset", "policy", "recovery", "command"):
        anchor.add_argument(f"--{kind}-floor", type=int, required=True)
    anchor.add_argument("--keyset-envelope", type=Path, help="Issued key set envelope at --keyset-floor")
    anchor.add_argument("--policy-envelope", type=Path,
                        help="Issued policy envelope at --policy-floor (requires --keyset-envelope)")
    anchor.set_defaults(run=reanchor)

    admin = subcommands.add_parser(
        "admin-code", help="Answer a remote tablet's offline admin challenge with a one-use code")
    admin.add_argument("--offline-admin-private-key", "--private-key", required=True, type=Path,
                       help="External PEM private key for offlineAdminKey in the tablet's key set")
    admin.add_argument("--key-passphrase-env", metavar="NAME", help="Environment variable read by OpenSSL")
    admin.add_argument("--fleet-id", required=True)
    admin.add_argument("--device-id", required=True, help="The tablet's device ID (shown under the challenge)")
    admin.add_argument("--challenge", required=True, help="The 56-character challenge on the tablet screen")
    admin.add_argument("--minutes", type=int, default=ADMIN_DEFAULT_MINUTES,
                       help=f"Window length, 1 to {ADMIN_MAX_MINUTES} (default %(default)s)")
    admin.add_argument("--scope", action="append", choices=list(ADMIN_SCOPES),
                       help=f"Window scope (repeatable; default: {OFFLINE_ADMIN['defaultScope']})")
    admin.set_defaults(run=admin_code_command)
    return parser.parse_args(argv)


def main(argv: list[str], *, show_policy_diff: bool = True) -> int:
    args = parse_args(argv)
    try:
        if args.run is policy:
            policy(args, show_diff=show_policy_diff)
        else:
            args.run(args)
    except (FleetError, attestation.AttestationError, publish_update.PublishError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except FileExistsError:
        print("error: output already exists", file=sys.stderr)
        return 2
    except (OSError, ValueError, RecursionError):
        print("error: could not read or write the requested files, or an input is malformed", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
