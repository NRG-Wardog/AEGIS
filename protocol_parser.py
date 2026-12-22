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


def header_map(scope):
    """ASGI headers grouped by name, keeping repeats visible to framing checks."""
    headers = {}
    for name, value in scope.get("headers", []):
        headers.setdefault(name, []).append(value)
    return headers


def host_matches(value, hosts):
    """Exact allow-list match; a trailing ":*" admits any port."""
    return any(value == h or (h.endswith(":*") and value.startswith(h[:-1])) for h in hosts)


def host_allowed(headers, hosts):
    host = headers.get(b"host", [])
    return len(host) == 1 and host_matches(host[0].decode("ascii", errors="replace"), hosts)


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


def _match_mcp(request, registry, manifest):
    action = request.action
    need(action in registry["tools"], "unknown action")
    binding = manifest["bindings"][action]
    contract = binding.get("http_contract", {})
    need(
        not contract.get("files") and "xml_mapping" not in contract,
        "HTTP action requires actual staged payload",
    )
    return action, request.arguments, binding


def _match_route(request, manifest):
    """The single binding whose method and ingress template match this request."""
    need(
        isinstance(request, HTTPRequest) and request.method in METHODS,
        "unsupported HTTP method",
    )
    segments(request.path)
    candidates = []
    for action, binding in manifest["bindings"].items():
        contract = binding.get("http_contract")
        if request.method != (contract["method"] if contract else "POST"):
            continue
        values = match(binding["ingress"], request.path)
        if values is not None:
            candidates.append((action, binding, contract, values))
    need(len(candidates) == 1, "unknown or ambiguous route")
    return candidates[0]


def _contract_arguments(request, contract, path_values):
    """Decode a contracted request into (arguments, staged payload parts)."""
    from payload_codecs import decode, body_size

    parts = None
    if not contract["body"]:
        need(body_size(request.body) == 0, "unexpected body")
        body = {}
    # Existing direct unit fixtures use bytes and omit Content-Type.
    # Actual network ingress always supplies a staged payload.
    elif (
        isinstance(request.body, bytes)
        and not request.headers.get(b"content-type")
        and not contract.get("media")
        and not contract.get("root")
    ):
        body = legacy_body(request.body)
    else:
        body, parts = decode(contract, request)
    args = decode_arguments(contract, path_values, request.query, request.headers, body)
    return args, parts


def _legacy_arguments(request):
    need(not request.query, "unexpected query")
    from payload_codecs import body_bytes

    return legacy_body(body_bytes(request.body))


def _normalized(request, registry, manifest):
    parts = None
    if isinstance(request, MCPRequest):
        action, args, binding = _match_mcp(request, registry, manifest)
    else:
        action, binding, contract, path_values = _match_route(request, manifest)
        if contract:
            args, parts = _contract_arguments(request, contract, path_values)
        else:
            args = _legacy_arguments(request)
    validate_values(registry["tools"][action]["args"], args)
    return NormalizedRequest(action, args, binding, parts or None)
