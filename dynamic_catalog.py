"""Canonical deployment manifest; action schemas and transport bindings are signed together."""

import re
from pathlib import Path
from action_registry import sha
from aegis_limits import MAX_MANIFEST_BYTES, MAX_TARGETS
from generic_policy import need, load_registry, strict_json, NAME
from rest_registry import origin, ROUTE
from http_contract import validate_contract, segments, ingress_path, validate_routes

ID = re.compile(r"[A-Za-z_][A-Za-z0-9_-]{0,31}")
HEX = re.compile(r"[0-9a-f]{64}")
ENV = re.compile(r"[A-Z_][A-Z0-9_]{0,127}")


def read_json(path, limit=MAX_MANIFEST_BYTES):
    with Path(path).open(encoding="utf-8") as f:
        raw = f.read(limit + 1)
    need(len(raw) <= limit, "configuration too large")
    return strict_json(raw)


def targets(path):
    """Operator-only inventory. Never loaded from agent requests or model output."""
    raw = read_json(path)
    if isinstance(raw, dict) and "format" in raw:
        need(
            set(raw) == {"format", "targets"} and raw["format"] == "aegis-adapters-v1",
            "invalid adapter descriptor",
        )
        raw = raw["targets"]
    need(isinstance(raw, dict) and 0 < len(raw) <= MAX_TARGETS, "invalid target inventory")
    for ident, t in raw.items():
        need(ID.fullmatch(ident) and isinstance(t, dict), "invalid target ID")
        kind = t.get("kind")
        credential = set(t) & {"token_env", "token_file", "auth"}
        optional = set(t) & {"ingress_prefix"}
        if optional:
            prefix = t["ingress_prefix"]
            segments(prefix)
        need(len(credential) == 1, "exactly one credential reference required")
        if kind == "rest":
            need(
                set(t) == {"kind", "origin", "spec"} | credential | optional, "invalid REST target"
            )
            origin(t["origin"])
            need(
                isinstance(t["spec"], str) and Path(t["spec"]).is_absolute(),
                "absolute trusted OpenAPI path required",
            )
        elif kind == "mcp":
            need(set(t) == {"kind", "url"} | credential | optional, "invalid MCP target")
            from urllib.parse import urlsplit

            u = urlsplit(t["url"])
            need(u.path == "/mcp" and not u.query and not u.fragment, "MCP endpoint must be /mcp")
            origin(u.scheme + "://" + u.netloc)
        else:
            raise ValueError("unsupported target kind")
        if "auth" in credential:
            from auth_providers import validate_backend_auth

            validate_backend_auth(t["auth"])
        elif "token_env" in credential:
            need(
                isinstance(t["token_env"], str) and ENV.fullmatch(t["token_env"]),
                "invalid backend credential reference",
            )
        else:
            need(
                isinstance(t["token_file"], str) and Path(t["token_file"]).is_absolute(),
                "absolute trusted credential path required",
            )
    return raw


def action_id(target, name):
    value = target + "__" + name
    need(NAME.fullmatch(value), "invalid namespaced action")
    return value


def validate_manifest(manifest):
    need(
        isinstance(manifest, dict)
        and set(manifest) == {"format", "registry", "bindings"}
        and manifest["format"] == "aegis-dynamic-v1",
        "invalid manifest",
    )
    registry = load_registry(manifest["registry"])
    bindings = manifest["bindings"]
    need(
        isinstance(bindings, dict) and set(bindings) == set(registry["tools"]),
        "incomplete route coverage",
    )
    ingress = []
    for action, b in bindings.items():
        need(
            isinstance(b, dict)
            and {"target", "target_sha256", "kind", "operation", "path", "ingress"}
            <= set(b)
            <= {
                "target",
                "target_sha256",
                "kind",
                "operation",
                "path",
                "ingress",
                "ingress_prefix",
                "http_contract",
            }
            and isinstance(b["target"], str)
            and ID.fullmatch(b["target"])
            and isinstance(b["target_sha256"], str)
            and HEX.fullmatch(b["target_sha256"]),
            "invalid binding",
        )
        need(
            isinstance(b["operation"], str)
            and NAME.fullmatch(b["operation"])
            and action == action_id(b["target"], b["operation"]),
            "action namespace mismatch",
        )
        need(b["kind"] in ("mcp", "rest"), "invalid target kind")
        prefix = b.get("ingress_prefix", "/api/" + b["target"])
        segments(prefix)
        if b["kind"] == "rest":
            if "http_contract" in b:
                c = validate_contract(b["http_contract"])
                need(
                    c["path"] == b["path"]
                    and {k: f["schema"] for k, f in c["fields"].items()}
                    == registry["tools"][action]["args"],
                    "contract/schema mismatch",
                )
                method = c["method"]
            else:
                need(
                    isinstance(b["path"], str) and ROUTE.fullmatch(b["path"]),
                    "invalid legacy upstream path",
                )
                method = "POST"
            need(b["ingress"] == ingress_path(prefix, b["path"]), "invalid ingress route")
        else:
            need(
                "http_contract" not in b
                and b["path"] is None
                and b["ingress"] == ingress_path(prefix, "/" + b["operation"]),
                "invalid MCP route",
            )
            method = "POST"
        ingress.append((method, b["ingress"]))
    validate_routes(ingress)
    from trusted_context import validate_context_schema

    validate_context_schema(registry["context"])
    return registry


def build_manifest(inventory, discovered, context):
    """discovered maps target -> (raw tool specs, route path by tool)."""
    need(set(discovered) == set(inventory), "incomplete discovery")
    tools, bindings = {}, {}
    for target, (catalog, paths) in sorted(discovered.items()):
        t = inventory[target]
        for name, spec in sorted(catalog.items()):
            action = action_id(target, name)
            route = paths[name] if t["kind"] == "rest" else None
            path = route["path"] if isinstance(route, dict) else route
            prefix = t.get("ingress_prefix", "/api/" + target)
            ingress = ingress_path(prefix, path if path else "/" + name)
            need(action not in tools, "namespaced action collision")
            tools[action] = spec
            bindings[action] = {
                "target": target,
                "target_sha256": sha(t),
                "kind": t["kind"],
                "operation": name,
                "path": path,
                "ingress": ingress,
            }
            if "ingress_prefix" in t:
                bindings[action]["ingress_prefix"] = prefix
            if isinstance(route, dict):
                bindings[action]["http_contract"] = route
    manifest = {
        "format": "aegis-dynamic-v1",
        "registry": {"tools": tools, "contextSchema": context},
        "bindings": bindings,
    }
    validate_manifest(manifest)
    return manifest


def load_manifest(path):
    m = read_json(path)
    validate_manifest(m)
    return m


def changes(old, new):
    from policy_evolution import classify, diff_manifests

    diff = diff_manifests(old, new)
    verdict = classify(diff)
    renamed = diff["renamed"]
    # Legacy keys keep their meaning: a rename still appears in both added and
    # removed, and changed only lists actions that kept their name.
    return {
        "context_changed": diff["context_changed"],
        "added": sorted(set(diff["added"]) | {item["to"] for item in renamed}),
        "removed": sorted(set(diff["removed"]) | {item["from"] for item in renamed}),
        "changed": diff["changed"],
        "renamed": renamed,
        "classification": verdict["level"],
        "reasons": verdict["reasons"],
    }
