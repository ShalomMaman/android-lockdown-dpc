#!/usr/bin/env python3
"""Early warning for an update envelope that is about to expire.

Devices stop accepting an envelope once its signed ``expiresAt`` has passed, so
updates silently stop. This check reads the committed envelope and fails (or,
with ``--warn-only``, only annotates) once fewer than ``--min-days`` remain.

The signature is not verified here: the envelope is only read to learn its
lifetime. Renewing it needs the offline metadata key; see
docs/metadata-expiry-runbook.md.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import json
from pathlib import Path
import sys
import time

DEFAULT_MANIFEST = Path(__file__).resolve().parents[1] / "updates" / "pilot" / "latest.json"
DEFAULT_MIN_DAYS = 10
SECONDS_PER_DAY = 24 * 60 * 60


class ExpiryError(Exception):
    pass


def read_expiry(manifest: Path) -> tuple[int, int]:
    """Returns (issuedAt, expiresAt) from the envelope's payload."""
    try:
        envelope = json.loads(manifest.read_text(encoding="utf-8"))
        encoded = envelope["payload"]
        if not isinstance(encoded, str):
            raise TypeError("payload is not a string")
        padded = encoded + "=" * (-len(encoded) % 4)
        payload = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")))
        issued_at = payload["issuedAt"]
        expires_at = payload["expiresAt"]
    except (OSError, ValueError, KeyError, TypeError, binascii.Error) as exc:
        raise ExpiryError(f"cannot read the envelope lifetime from {manifest}: {exc}") from exc
    for name, value in (("issuedAt", issued_at), ("expiresAt", expires_at)):
        if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            raise ExpiryError(f"envelope {name} is not a positive integer")
    if expires_at <= issued_at:
        raise ExpiryError("envelope expiresAt is not after issuedAt")
    return issued_at, expires_at


def evaluate(expires_at: int, now: int, min_days: int) -> tuple[bool, str]:
    remaining = expires_at - now
    expiry = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(expires_at))
    if remaining <= 0:
        return False, f"update metadata EXPIRED at {expiry}; devices are not receiving updates"
    days = remaining / SECONDS_PER_DAY
    if remaining < min_days * SECONDS_PER_DAY:
        return False, (
            f"update metadata expires at {expiry} ({days:.1f} days left, "
            f"threshold {min_days} days); renew it before devices stop updating"
        )
    return True, f"update metadata valid until {expiry} ({days:.1f} days left)"


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--min-days", type=int, default=DEFAULT_MIN_DAYS)
    parser.add_argument(
        "--warn-only",
        action="store_true",
        help="Emit a GitHub warning annotation instead of failing",
    )
    parser.add_argument("--now", type=int, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    if args.min_days < 0:
        parser.error("--min-days must not be negative")
    return args


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    now = int(time.time()) if args.now is None else args.now
    try:
        _, expires_at = read_expiry(args.manifest)
    except ExpiryError as exc:
        print(f"::error::{exc}")
        return 1
    ok, message = evaluate(expires_at, now, args.min_days)
    if ok:
        print(message)
        return 0
    if args.warn_only:
        print(f"::warning::{message}")
        return 0
    print(f"::error::{message}")
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
