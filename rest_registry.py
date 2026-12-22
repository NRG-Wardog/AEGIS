"""Strict OpenAPI JSON adapter for a deliberately bounded HTTP action surface.

Only explicitly declared POST operations with required flat JSON object bodies
are supported. No route guessing, path/query/header parameters, server overrides,
redirects, references or alternative encodings. The trusted operator configures
the actual backend origin; it is part of the signed action catalog identity.
"""

import argparse
import json
import re
from pathlib import Path
from urllib.parse import urlsplit
from generic_policy import need, strict_json, load_registry
from aegis_limits import MAX_ACTIONS, MAX_SPEC_BYTES

ROUTE = re.compile(r"/api(?:/[A-Za-z0-9_-]{1,64}){1,8}")
ACTION = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")


def origin(value):
    need(isinstance(value, str), "invalid upstream origin")
    p = urlsplit(value)
    need(
        p.scheme in ("http", "https")
        and p.hostname
        and not p.username
        and not p.password
        and p.path in ("", "/")
        and not p.query
        and not p.fragment,
        "upstream must be a fixed origin",
    )
    need(
        p.scheme == "https" or p.hostname in ("127.0.0.1", "localhost", "::1"),
        "cleartext upstream must be loopback",
    )
    need(p.port is not None, "explicit upstream port required")
    need(
        not any(ord(c) <= 32 or ord(c) >= 127 for c in p.netloc)
        and "\\" not in p.netloc
        and "%" not in p.netloc,
        "invalid origin authority",
    )
    return p.scheme + "://" + p.netloc


def default_context_schema(subject):
    """Trusted context for one operator-named subject with per-request approval."""
    return {
        "type": "object",
        "properties": {
            "subject": {"type": "string", "enum": [subject]},
            "request_approved": {"type": "boolean"},
        },
        "required": ["subject", "request_approved"],
        "additionalProperties": False,
    }


def compile_openapi(doc, backend, context=None):
    backend = origin(backend)
    need(
        isinstance(doc, dict)
        and set(doc) <= {"openapi", "info", "paths", "servers"}
        and doc.get("openapi") in ("3.0.0", "3.0.1", "3.0.2", "3.0.3", "3.1.0", "3.1.1"),
        "unsupported OpenAPI document",
    )
    if "servers" in doc:
        need(doc["servers"] == [{"url": backend}], "OpenAPI server must match trusted origin")
    paths = doc.get("paths")
    need(isinstance(paths, dict) and 0 < len(paths) <= MAX_ACTIONS, "invalid OpenAPI paths")
    tools, routes = {}, {}
    for path, item in sorted(paths.items()):
        need(
            isinstance(path, str)
            and ROUTE.fullmatch(path)
            and isinstance(item, dict)
            and set(item) == {"post"},
            "only fixed /api/... POST paths supported",
        )
        op = item["post"]
        need(
            isinstance(op, dict)
            and set(op) <= {"operationId", "summary", "description", "requestBody", "responses"},
            "unsupported operation feature",
        )
        name = op.get("operationId")
        need(
            isinstance(name, str) and ACTION.fullmatch(name) and name not in tools,
            "invalid or duplicate operationId",
        )
        request = op.get("requestBody")
        need(
            isinstance(request, dict)
            and set(request) == {"required", "content"}
            and request["required"] is True,
            "required JSON body only",
        )
        content = request["content"]
        need(isinstance(content, dict) and set(content) == {"application/json"}, "JSON only")
        media = content["application/json"]
        need(isinstance(media, dict) and set(media) == {"schema"}, "unsupported request encoding")
        schema = media["schema"]
        need(
            isinstance(schema, dict) and schema.get("additionalProperties") is False,
            "explicit closed request schema required",
        )
        desc = op.get("description", op.get("summary", ""))
        need(isinstance(desc, str) and len(desc) <= 3000, "invalid operation description")
        # Catalog hash includes the transport binding, not merely the operation name.
        tools[name] = {"description": f"HTTP POST {backend}{path}\n" + desc, "inputSchema": schema}
        routes[path] = name
    raw = {
        "tools": tools,
        "contextSchema": context
        or {"type": "object", "properties": {}, "required": [], "additionalProperties": False},
    }
    load_registry(raw)
    return raw, routes


def read_spec(path, backend, context=None):
    with Path(path).open(encoding="utf-8") as f:
        raw = f.read(MAX_SPEC_BYTES + 1)
    need(len(raw) <= MAX_SPEC_BYTES, "OpenAPI size limit")
    return compile_openapi(strict_json(raw), backend, context)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--spec", required=True, type=Path)
    p.add_argument("--backend", required=True)
    p.add_argument("--output", required=True, type=Path)
    p.add_argument("--subject", required=True)
    a = p.parse_args()
    raw, _ = read_spec(a.spec, a.backend, default_context_schema(a.subject))
    with a.output.open("x", encoding="utf-8") as f:
        json.dump(raw, f, indent=2)
    print("Generated", len(raw["tools"]), "HTTP actions")


if __name__ == "__main__":
    main()
