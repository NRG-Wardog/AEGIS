"""Ingress selection and request normalization. No authorization or dispatch."""

from dataclasses import dataclass
from typing import Any
from generic_policy import need, strict_json, validate_values
from http_contract import METHODS, segments, match, decode_arguments


@dataclass(frozen=True)
class MCPRequest:
    action: str
    arguments: dict


@dataclass(frozen=True)
class HTTPRequest:
    method: str
    path: str
    query: bytes
    headers: dict
    body: Any


@dataclass(frozen=True)
class NormalizedRequest:
    action: str
    arguments: dict
    binding: dict
    payload: Any = None


def classify(scope, *, rest=False, all_paths=False):
    path = scope.get("path", "")
    need(
        isinstance(path, str)
        and path.isascii()
        and scope.get("raw_path", b"") == path.encode("ascii"),
        "noncanonical endpoint",
    )
    if path in ("/healthz", "/readyz"):
        return "control"
    if path == "/mcp":
        return "mcp"
    if rest and (all_paths or path.startswith("/api/")):
        return "http"
    return "unknown"


def parse_mcp(name, args):
    need(isinstance(name, str), "invalid MCP action")
    need(args is None or isinstance(args, dict), "invalid MCP arguments")
    return MCPRequest(name, {} if args is None else args)


def legacy_body(raw):
    need(bool(raw), "JSON body required")
    result = strict_json(raw.decode("utf-8"))
    need(isinstance(result, dict), "JSON object required")
    return result


class ClientError(ValueError):
    """Malformed or unmappable caller input, never an authority outage."""


def normalized(request, registry, manifest):
    # Any validation failure while decoding caller input is a client error;
    # only catalog/authority failures may surface as service-unavailable.
    try:
        return _normalized(request, registry, manifest)
    except ClientError:
        raise
    except ValueError as exc:
        raise ClientError(str(exc)) from exc


def _normalized(request, registry, manifest):
    parts = None
    if isinstance(request, MCPRequest):
        action, args = request.action, request.arguments
        need(action in registry["tools"], "unknown action")
        binding = manifest["bindings"][action]
        contract = binding.get("http_contract", {})
        need(
            not contract.get("files") and "xml_mapping" not in contract,
            "HTTP action requires actual staged payload",
        )
    else:
        need(
            isinstance(request, HTTPRequest) and request.method in METHODS,
            "unsupported HTTP method",
        )
        segments(request.path)
        candidates = []
        for action, b in manifest["bindings"].items():
            c = b.get("http_contract")
            if request.method != (c["method"] if c else "POST"):
                continue
            values = match(b["ingress"], request.path)
            if values is not None:
                candidates.append((action, b, c, values))
        need(len(candidates) == 1, "unknown or ambiguous route")
        action, binding, c, values = candidates[0]
        if c:
            from payload_codecs import decode, body_size, body_bytes

            if c["body"]:
                # Existing direct unit fixtures use bytes and omit Content-Type.
                # Actual network ingress always supplies a staged payload.
                if (
                    isinstance(request.body, bytes)
                    and not request.headers.get(b"content-type")
                    and not c.get("media")
                    and not c.get("root")
                ):
                    body = legacy_body(request.body)
                else:
                    body, parts = decode(c, request)
            else:
                need(body_size(request.body) == 0, "unexpected body")
                body = {}
            args = decode_arguments(c, values, request.query, request.headers, body)
        else:
            need(not request.query, "unexpected query")
            from payload_codecs import body_bytes

            args = legacy_body(body_bytes(request.body))
    validate_values(registry["tools"][action]["args"], args)
    return NormalizedRequest(action, args, binding, parts or None)
