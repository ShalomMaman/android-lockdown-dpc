"""Wi-Fi networks in a local policy document, and where their passwords come from.

A policy file never holds a Wi-Fi password. Each protected network in
``wifi.networks`` names where the tool reads it:

* ``"passwordEnv": "NAME"``: an environment variable a secret manager filled;
* ``"passwordPrompt": true``: asked on the terminal, without echo.

The tool replaces that reference with ``password`` in memory, just before the
document goes to the device (``dg.py apply``) or into the QR code
(``provisioning_payload.py --policy``). A protected network with neither is sent
without a password, which the device reads as "keep the saved network unchanged";
it must then already be saved there. A literal ``password`` in a file is refused.
"""

from __future__ import annotations

import copy
import getpass
import os
import re
from typing import Callable, Mapping

SECURITY_TYPES = ("NONE", "WPA", "SAE")
MAX_NETWORKS = 3
ENVIRONMENT_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
PASSPHRASE = re.compile(r"[ -~]{8,63}")
HEX_PSK = re.compile(r"[0-9a-fA-F]{64}")
FILE_KEYS = {"ssid", "security", "hidden", "passwordEnv", "passwordPrompt"}


class WifiSecretError(ValueError):
    """A user-facing failure; the message never contains a password."""


def resolve(
    document: dict,
    *,
    environ: Mapping[str, str] | None = None,
    read_secret: Callable[[str], str] = getpass.getpass,
    require_passwords: bool = False,
) -> tuple[dict, list[str]]:
    """``document`` with every password reference replaced by ``password``.

    Returns the new document (the input is not changed) and the SSIDs that now
    carry a password. ``require_passwords`` (a QR code: nothing is saved on the
    device yet) refuses a protected network without a password source.
    """
    if "wifi" not in document:
        return document, []
    environ = os.environ if environ is None else environ
    wifi = document["wifi"]
    if not isinstance(wifi, dict) or set(wifi) != {"networks"} or not isinstance(wifi["networks"], list):
        raise WifiSecretError('wifi must be {"networks": [...]}')
    networks = wifi["networks"]
    if len(networks) > MAX_NETWORKS:
        raise WifiSecretError(f"wifi.networks lists at most {MAX_NETWORKS} networks")
    resolved = copy.deepcopy(document)
    carried: list[str] = []
    seen: set[str] = set()
    for index, network in enumerate(networks):
        where = f"wifi.networks[{index}]"
        if not isinstance(network, dict):
            raise WifiSecretError(f"{where} must be an object")
        if "password" in network:
            raise WifiSecretError(
                f"{where} holds a password; a policy file never does. Use "
                '"passwordEnv": "NAME" or "passwordPrompt": true'
            )
        unknown = sorted(set(network) - FILE_KEYS)
        if unknown:
            raise WifiSecretError(f"{where} has unknown fields: {', '.join(unknown)}")
        ssid = network.get("ssid")
        if not isinstance(ssid, str) or not ssid or len(ssid.encode("utf-8")) > 32 \
                or any(ord(c) < 0x20 or 0x7F <= ord(c) < 0xA0 for c in ssid):
            raise WifiSecretError(f"{where}.ssid must be 1-32 bytes of printable text")
        if ssid in seen:
            raise WifiSecretError(f"{where} repeats the SSID {ssid}")
        seen.add(ssid)
        security = network.get("security")
        if security not in SECURITY_TYPES:
            raise WifiSecretError(
                f"{where}.security must be one of {', '.join(SECURITY_TYPES)}; WEP and EAP are not supported"
            )
        if "hidden" in network and not isinstance(network["hidden"], bool):
            raise WifiSecretError(f"{where}.hidden must be true or false")
        env = network.get("passwordEnv")
        prompt = network.get("passwordPrompt", False)
        if prompt not in (True, False):
            raise WifiSecretError(f"{where}.passwordPrompt must be true or false")
        if env is not None and prompt:
            raise WifiSecretError(f"{where} names both passwordEnv and passwordPrompt")
        target = resolved["wifi"]["networks"][index]
        target.pop("passwordEnv", None)
        target.pop("passwordPrompt", None)
        if security == "NONE":
            if env is not None or prompt:
                raise WifiSecretError(f"{where} is an open network and takes no password")
            continue
        if env is None and not prompt:
            if require_passwords:
                raise WifiSecretError(
                    f"{where} needs passwordEnv or passwordPrompt: a QR code saves the network new"
                )
            continue
        if env is not None:
            if not isinstance(env, str) or not ENVIRONMENT_NAME.fullmatch(env):
                raise WifiSecretError(f"{where}.passwordEnv must be an environment-variable name")
            secret = environ.get(env)
            if not secret:
                raise WifiSecretError(f"environment variable is not set or empty: {env}")
            source = f"the Wi-Fi password in {env}"
        else:
            try:
                secret = read_secret(f"Wi-Fi password for {ssid}: ")
            except (EOFError, KeyboardInterrupt) as exc:
                raise WifiSecretError(f"no Wi-Fi password was entered for {ssid}") from exc
            source = f"the Wi-Fi password entered for {ssid}"
        valid = PASSPHRASE.fullmatch(secret) or (security == "WPA" and HEX_PSK.fullmatch(secret))
        if not valid:
            raise WifiSecretError(
                f"{source} must be 8-63 printable ASCII characters"
                + (" or a 64-character hexadecimal PSK" if security == "WPA" else "")
            )
        target["password"] = secret
        carried.append(ssid)
    return resolved, carried


def cli_network(value: str) -> dict:
    """One ``--wifi-network`` value as a file entry.

    ``ssid=School,security=WPA,password-env=NAME[,hidden]`` or
    ``ssid=School,security=WPA,password-prompt``. The password itself is never
    accepted here. An SSID with a comma or an equals sign goes in a policy file.
    """
    network: dict = {}
    for part in value.split(","):
        key, _, item = part.partition("=")
        key = key.strip()
        if key == "hidden" and (not _ or item.strip().lower() in ("true", "false")):
            network["hidden"] = not _ or item.strip().lower() == "true"
        elif key == "password-prompt" and not _:
            network["passwordPrompt"] = True
        elif key == "ssid" and _:
            network["ssid"] = item
        elif key == "security" and _:
            network["security"] = item.strip().upper()
        elif key == "password-env" and _:
            network["passwordEnv"] = item.strip()
        elif key in ("password", "psk", "key", "passphrase"):
            raise WifiSecretError(
                "--wifi-network never takes a password; use password-env=NAME or password-prompt"
            )
        else:
            raise WifiSecretError(
                "--wifi-network takes ssid=NAME,security=NONE|WPA|SAE and optionally "
                "password-env=VAR, password-prompt and hidden"
            )
    if "ssid" not in network or "security" not in network:
        raise WifiSecretError("--wifi-network needs ssid= and security=")
    return network


def ssids(document: dict) -> list[str]:
    """The SSIDs a document lists, for summaries."""
    wifi = document.get("wifi")
    if not isinstance(wifi, dict):
        return []
    return [n.get("ssid") for n in wifi.get("networks", []) if isinstance(n, dict)]
