"""Trusted action dictionary shared by compiler, verifier and runtime."""

import hashlib
import json

TOOLS = {
    "wire_transfer": {"mutates": True, "elevated": True},
    "send_mail": {"mutates": False, "elevated": True},
    "update_customer": {"mutates": True, "elevated": True},
    "lookup": {"mutates": False, "elevated": False},
    "read_pii": {"mutates": False, "elevated": False},
    "route_pan": {"mutates": False, "elevated": False},
    "route_public": {"mutates": False, "elevated": False},
    "external_api": {"mutates": False, "elevated": True},
    "install_skill": {"mutates": False, "elevated": True},
}
FIELDS = {"read_pii": "PII", "route_pan": "PAN", "route_public": "PUBLIC"}
ARGUMENTS = {name: () for name in TOOLS}
ARGUMENTS.update(
    route_pan=("destination",),
    route_public=("destination",),
    external_api=("host",),
    install_skill=("skill",),
)
ALIASES = {
    "wire_transfer": ["wire transfer", "wire transfers"],
    "send_mail": ["send mail", "send email"],
    "update_customer": ["update customer", "update customer records"],
    "lookup": ["lookup", "look up"],
    "read_pii": ["read PII", "access PII"],
    "route_pan": ["route PAN"],
    "route_public": ["route public data"],
    "external_api": ["external API", "external APIs"],
    "install_skill": ["install skill", "install skills"],
}


def catalog():
    return {
        name: {
            **meta,
            "arguments": list(ARGUMENTS[name]),
            "classification": FIELDS.get(name, "PUBLIC"),
            "aliases": ALIASES[name],
        }
        for name, meta in TOOLS.items()
    }


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def sha(value):
    return hashlib.sha256(canonical(value).encode("utf-8")).hexdigest()


SCENARIO_ID_HEX_CHARS = 24


def scenario_id(fixture, outcome):
    """Review identity of one scenario; changes whenever its input or decision does."""
    return sha({"fixture": fixture, "outcome": outcome})[:SCENARIO_ID_HEX_CHARS]


def registry_digest():
    return sha(catalog())
