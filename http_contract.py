"""Declarative HTTP operation contracts for the dynamic gateway.

The compiler currently models flat required primitive arguments. We reject
unsupported input schemas instead of authorizing a partial representation.
The same signed contract is used to decode and reconstruct requests.
"""

import re
from pathlib import Path
from urllib.parse import unquote_to_bytes
from generic_policy import (
    need,
    strict_json,
    load_registry,
    schema_field,
    FIELD,
    NAME,
    validate_values,
)
from rest_registry import origin
from schema_tree import (
    OPTIONAL,
    strip_optional,
    to_object,
    SCALARS,
    SCALAR_TYPES,
    is_scalar_or_scalar_array,
)
from aegis_limits import MAX_JSON_BYTES, MAX_SCHEMA_FIELDS, MAX_SPEC_BYTES, MAX_QUERY_BYTES

METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
SEGMENT = re.compile(r"[A-Za-z0-9._~-]{1,128}")
PARAM = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]{0,63})\}")

MAX_BODY = MAX_JSON_BYTES
_MAX_PATH_CHARS = 2048
_MAX_PATH_SEGMENTS = 32
_MAX_REFERENCE_DEPTH = 16
_MAX_DESCRIPTION_CHARS = 3000
# At most 19 digits, no leading zeros: one spelling per value.
_INTEGER_TEXT = r"-?(0|[1-9][0-9]{0,18})"
_BINARY_SCHEMA = {"type": "string", "format": "binary"}
_OPENAPI_VERSIONS = ("3.0.0", "3.0.1", "3.0.2", "3.0.3", "3.1.0", "3.1.1")
_DOCUMENT_KEYS = {
    "openapi",
    "info",
    "paths",
    "servers",
    "components",
    "tags",
    "externalDocs",
    "security",
}
_PATH_ITEM_KEYS = {m.lower() for m in METHODS} | {"parameters", "summary", "description"}
_OPERATION_KEYS = {
    "operationId",
    "summary",
    "description",
    "parameters",
    "requestBody",
    "responses",
    "tags",
    "deprecated",
    "security",
}
_PARAMETER_KEYS = {
    "name",
    "in",
    "required",
    "schema",
    "description",
    "style",
    "explode",
    "deprecated",
    "example",
    "examples",
}
RESERVED = {"/mcp", "/healthz", "/readyz", "/ws"}
# Never allow a business header to influence routing, authentication, framing,
# proxies, representation, or the trusted context.
FORBIDDEN_HEADERS = {
    "host",
    "authorization",
    "proxy-authorization",
    "cookie",
    "content-length",
    "transfer-encoding",
    "content-type",
    "content-encoding",
    "accept",
    "connection",
    "upgrade",
    "te",
    "trailer",
    "expect",
    "origin",
    "referer",
    "forwarded",
    "range",
    "if-match",
    "if-none-match",
    "if-modified-since",
    "if-unmodified-since",
    "if-range",
    "x-http-method",
    "x-http-method-override",
    "x-method-override",
    "x-original-url",
    "x-rewrite-url",
    "x-api-key",
    "api-key",
    "x-original-uri",
    "x-real-ip",
    "x-remote-user",
    "x-auth-user",
    "x-user-id",
    "x-accel-redirect",
}


def segments(path, template=False):
    need(
        isinstance(path, str) and path.startswith("/") and len(path) <= _MAX_PATH_CHARS,
        "invalid HTTP path",
    )
    if path == "/":
        return []
    parts = path[1:].split("/")
    need(0 < len(parts) <= _MAX_PATH_SEGMENTS, "path depth limit")
    for part in parts:
        need(
            (SEGMENT.fullmatch(part) and part not in (".", ".."))
            or (template and PARAM.fullmatch(part)),
            "unsupported path segment",
        )
    return parts


def overlaps(a, b):
    a, b = segments(a, True), segments(b, True)
    return len(a) == len(b) and all(
        x == y or PARAM.fullmatch(x) or PARAM.fullmatch(y) for x, y in zip(a, b)
    )


def match(template, path):
    a, b = segments(template, True), segments(path)
    if len(a) != len(b):
        return None
    values = {}
    for x, y in zip(a, b):
        p = PARAM.fullmatch(x)
        if p:
            values[p.group(1)] = y
        elif x != y:
            return None
    return values


def ingress_path(prefix, path):
    # "/" explicitly preserves the entire original path. The historical
    # /api prefix keeps existing deployments and demo paths compatible.
    if prefix == "/":
        return path
    segments(prefix)
    return prefix + (path[4:] if path.startswith("/api/") else path)


def checked_header(name):
    need(
        isinstance(name, str)
        and re.fullmatch(r"[a-z][a-z0-9-]{0,63}", name)
        and name not in FORBIDDEN_HEADERS
        and not name.startswith(("x-forwarded-", "x-aegis-", "proxy-", "sec-")),
        "unsupported or privileged header",
    )
    return name


def contract(method, path, fields, body, *, media=None, files=(), root=False, xml_mapping=None):
    c = {"method": method, "path": path, "fields": fields, "body": body}
    if media is not None and (media != "application/json" or root or files):
        c.update(media=media, files=sorted(files), root=root)
    if xml_mapping is not None:
        c["xml_mapping"] = xml_mapping
    validate_contract(c)
    return c


def validate_contract(c):
    need(
        isinstance(c, dict)
        and {"method", "path", "fields", "body"}
        <= set(c)
        <= {"method", "path", "fields", "body", "media", "files", "root", "xml_mapping"}
        and c["method"] in METHODS,
        "invalid HTTP contract",
    )
    parts = segments(c["path"], True)
    names = [PARAM.fullmatch(x).group(1) for x in parts if PARAM.fullmatch(x)]
    need(len(names) == len(set(names)), "duplicate template parameter")
    _validate_payload(c)
    fields = c["fields"]
    need(
        isinstance(fields, dict) and len(fields) <= MAX_SCHEMA_FIELDS and type(c["body"]) is bool,
        "invalid HTTP fields",
    )
    seen = set()
    for alias, f in fields.items():
        need(
            FIELD.fullmatch(alias) and isinstance(f, dict) and set(f) == {"in", "name", "schema"},
            "invalid field binding",
        )
        loc, name = f["in"], f["name"]
        need(
            loc in ("path", "query", "header", "body", "cookie") and isinstance(name, str),
            "invalid field location",
        )
        need((loc, name) not in seen, "duplicate HTTP field")
        seen.add((loc, name))
        need(schema_field(f["schema"]) == f["schema"], "noncanonical field schema")
        _validate_binding(loc, name, f["schema"])
        if loc == "body":
            need(c["body"], "undeclared request body")
    need({name for loc, name in seen if loc == "path"} == set(names), "path parameter mismatch")
    need(not c["body"] or c["method"] not in ("GET", "HEAD"), "GET/HEAD body unsupported")
    return c


def _is_plain_scalar(s):
    return s["type"] in SCALAR_TYPES and not s.get("nullable")


def _validate_binding(loc, name, schema):
    """What each wire location can carry without ambiguity."""
    if loc == "header":
        checked_header(name)
        need(schema["type"] == "string" and not schema.get("nullable"), "header must be string")
    elif loc == "path":
        need(
            _is_plain_scalar(schema) and not schema.get(OPTIONAL),
            "required scalar path parameter",
        )
    elif loc == "query":
        need(is_scalar_or_scalar_array(schema), "unsupported query schema")
    elif loc == "cookie":
        need(re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]{1,64}", name), "invalid cookie name")
        need(_is_plain_scalar(schema), "unsupported cookie schema")
    if loc != "header":
        need(FIELD.fullmatch(name), "unsupported parameter name")


def _validate_payload(c):
    """The media type, file fields, root body and XML mapping must be consistent."""
    from payload_codecs import media_kind

    fields = c["fields"]
    media = c.get("media", "application/json")
    files = c.get("files", [])
    root = c.get("root", False)
    kind = media_kind(media)
    need(
        type(root) is bool
        and isinstance(files, list)
        and len(set(files)) == len(files)
        and set(files) <= set(fields),
        "invalid payload contract",
    )
    need(not files or kind in ("multipart", "binary"), "invalid file codec")
    if "xml_mapping" in c:
        _validate_xml_contract(c, kind, root, files)
    need(not root or kind in ("json", "binary", "xml"), "invalid root codec")
    need(
        not root or len([f for f in fields.values() if f["in"] == "body"]) == 1,
        "root body field required",
    )
    need(kind != "binary" or root and files == ["file"], "invalid binary contract")
    for name in files:
        _validate_file_field(fields[name], kind)


def _validate_xml_contract(c, kind, root, files):
    from xml_mapping import normalize, META

    need(kind == "xml" and c["body"] and not root and not files, "invalid mapped XML contract")
    mapping = normalize(c["xml_mapping"])
    need(mapping == c["xml_mapping"], "noncanonical XML mapping")
    body_schemas = {k: f["schema"] for k, f in c["fields"].items() if f["in"] == "body"}
    mapped_schemas = {**{k: f["schema"] for k, f in mapping["fields"].items()}, **META}
    need(body_schemas == mapped_schemas, "XML mapping/schema mismatch")


def _validate_file_field(field, kind):
    """A file field carries measured file facts, or in multipart a list of them."""
    from payload_codecs import file_schema

    spec = strip_optional(field["schema"])
    valid = spec == schema_field(file_schema()) or (
        kind == "multipart"
        and spec.get("type") == "array"
        and not spec.get("nullable")
        and spec["items"] == schema_field(file_schema())
        and spec["minItems"] >= 1
    )
    need(valid and field["in"] == "body", "invalid file metadata schema")


def normalize_30(value):
    """Rewrite OpenAPI 3.0 schema spellings into the shared 3.1-style subset."""
    if isinstance(value, list):
        return [normalize_30(x) for x in value]
    if not isinstance(value, dict):
        return value
    out = {k: normalize_30(v) for k, v in value.items()}
    for key, base in (("exclusiveMinimum", "minimum"), ("exclusiveMaximum", "maximum")):
        if type(out.get(key)) is bool:
            flag = out.pop(key)
            if flag:
                need(
                    base in out and type(out[base]) in (int, float),
                    "3.0 exclusive bound requires " + base,
                )
                out[key] = out.pop(base)
    if "example" in out:
        example = out.pop("example")
        if out.get("type") in SCALARS and "examples" not in out:
            out["examples"] = [example]
    if out.get("nullable") is True and ("oneOf" in out or "anyOf" in out):
        key = "oneOf" if "oneOf" in out else "anyOf"
        branches = list(out[key]) + [{"type": "null"}]
        merged = {k: v for k, v in out.items() if k not in ("nullable", key)}
        merged[key] = branches
        return merged
    return out


def compile_contracts(doc, backend, context=None):
    """Turn an OpenAPI document into (tool registry, signed HTTP contracts)."""
    backend = origin(backend)
    doc = _checked_document(doc, backend)
    references = _References(doc)
    paths = doc.get("paths")
    need(isinstance(paths, dict) and paths, "missing paths")
    tools, contracts = {}, {}
    for path, item in sorted(paths.items()):
        _compile_path(references, backend, path, item, tools, contracts)
    raw = {
        "tools": tools,
        "contextSchema": context
        or {"type": "object", "properties": {}, "required": [], "additionalProperties": False},
    }
    load_registry(raw)
    validate_routes([(c["method"], c["path"]) for c in contracts.values()])
    return raw, contracts


def _checked_document(doc, backend):
    need(
        isinstance(doc, dict) and doc.get("openapi") in _OPENAPI_VERSIONS,
        "unsupported OpenAPI",
    )
    if doc["openapi"].startswith("3.0"):
        doc = normalize_30(doc)
    need(set(doc) <= _DOCUMENT_KEYS, "unsupported document feature")
    need(
        not doc.get("security"),
        "per-operation security schemes unsupported; use trusted target credential",
    )
    if "servers" in doc:
        need(doc["servers"] == [{"url": backend}], "server override")
    return doc


# Marks a recursive schema branch cut off at the expansion bound.
_IMPOSSIBLE = object()


class _References:
    """Bounded expansion of local $ref, sharing one node budget per document.

    The per-shape walkers are generators that yield each child to be resolved,
    so a nesting level costs one stack frame: deep documents are still rejected
    by validation (ValueError), not by RecursionError.
    """

    def __init__(self, doc):
        from aegis_limits import MAX_RECURSIVE_EXPANSIONS, MAX_REFERENCE_NODES

        self.doc = doc
        self.visited = 0
        self.max_expansions = MAX_RECURSIVE_EXPANSIONS
        self.max_nodes = MAX_REFERENCE_NODES

    def resolve(self, value, stack=()):
        """Inline every reference in value; _IMPOSSIBLE if nothing finite satisfies it."""
        self.visited += 1
        need(self.visited <= self.max_nodes, "reference expansion budget exceeded")
        if isinstance(value, dict) and "$ref" in value:
            target = self.follow(value, stack)
            return _IMPOSSIBLE if target is _IMPOSSIBLE else self.resolve(*target)
        if not isinstance(value, (dict, list)):
            return value
        walk = _walker(value)
        resolved = None
        try:
            while True:
                resolved = self.resolve(walk.send(resolved), stack)
        except StopIteration as done:
            return done.value

    def follow(self, value, stack):
        """(target, extended stack) of a reference, or _IMPOSSIBLE at the recursion bound."""
        ref = value["$ref"]
        need(
            set(value) == {"$ref"}
            and isinstance(ref, str)
            and ref.startswith("#/components/")
            and len(stack) < _MAX_REFERENCE_DEPTH,
            "unsupported reference",
        )
        if ref in stack:
            need(ref.startswith("#/components/schemas/"), "recursive nonschema reference")
            if stack.count(ref) >= self.max_expansions:
                return _IMPOSSIBLE
        cur = self.doc
        for part in ref[2:].split("/"):
            key = part.replace("~1", "/").replace("~0", "~")
            need(isinstance(cur, dict) and key in cur, "unresolved local reference")
            cur = cur[key]
        return cur, stack + (ref,)


def _walker(value):
    if isinstance(value, list):
        return _walk_list(value)
    if value.get("type") == "object" and isinstance(value.get("properties"), dict):
        return _walk_object_schema(value)
    if value.get("type") == "array" and "items" in value:
        return _walk_array_schema(value)
    return _walk_mapping(value)


def _walk_mapping(value):
    result = {}
    for k, v in value.items():
        r = yield v
        if r is _IMPOSSIBLE:
            return _IMPOSSIBLE
        result[k] = r
    return result


def _walk_list(value):
    out = []
    for v in value:
        out.append((yield v))
    return _IMPOSSIBLE if any(v is _IMPOSSIBLE for v in out) else out


def _walk_object_schema(value):
    # At the bound, only closed optional properties may disappear.
    # Required recursive children make the enclosing branch impossible.
    result = {}
    props = {}
    for k, v in value["properties"].items():
        r = yield v
        if r is not _IMPOSSIBLE:
            props[k] = r
            continue
        need(value.get("additionalProperties") is False, "recursive cutoff requires closed object")
        if k in value.get("required", []):
            return _IMPOSSIBLE
    for k, v in value.items():
        if k == "properties":
            continue
        r = yield v
        if r is _IMPOSSIBLE:
            return _IMPOSSIBLE
        result[k] = r
    result["properties"] = props
    return result


def _walk_array_schema(value):
    item = yield value["items"]
    if item is _IMPOSSIBLE:
        # An array that may be empty survives the cutoff as "always empty".
        if value.get("minItems", 0) > 0:
            return _IMPOSSIBLE
        out = {}
        for k, v in value.items():
            if k != "items":
                out[k] = yield v
        if any(v is _IMPOSSIBLE for v in out.values()):
            return _IMPOSSIBLE
        return {**out, "items": {"type": "string"}, "maxItems": 0}
    result = {}
    for k, v in value.items():
        r = item if k == "items" else (yield v)
        if r is _IMPOSSIBLE:
            return _IMPOSSIBLE
        result[k] = r
    return result


def _compile_path(references, backend, path, item, tools, contracts):
    segments(path, True)
    need(
        isinstance(item, dict) and set(item) <= _PATH_ITEM_KEYS,
        "unsupported path item",
    )
    inherited = references.resolve(item.get("parameters", []))
    need(isinstance(inherited, list), "invalid path parameters")
    for m, op in item.items():
        if m.upper() not in METHODS:
            continue
        need(isinstance(op, dict) and set(op) <= _OPERATION_KEYS, "unsupported operation feature")
        need(not op.get("security"), "per-operation security unsupported")
        method = m.upper()
        name = op.get("operationId")
        need(
            isinstance(name, str) and NAME.fullmatch(name) and name not in tools,
            "invalid or duplicate operationId",
        )
        c = _operation_contract(references, method, path, op, inherited)
        desc = op.get("description", op.get("summary", ""))
        need(isinstance(desc, str) and len(desc) <= _MAX_DESCRIPTION_CHARS, "invalid description")
        tools[name] = {
            "description": f"HTTP {method} {backend}{path}\n" + desc,
            "inputSchema": to_object({k: f["schema"] for k, f in c["fields"].items()}),
        }
        contracts[name] = c


def _operation_contract(references, method, path, op, inherited):
    fields = {}
    own = references.resolve(op.get("parameters", []))
    for (loc, wire), schema in sorted(_parameters((inherited, own)).items()):
        _add_field(fields, loc, wire, schema)
    body = "requestBody" in op
    media_type, files, root, xml_mapping = None, [], False, None
    if body:
        media_type, files, root, xml_mapping = _request_body(references, op["requestBody"], fields)
    if media_type:
        _check_unmapped_xml(media_type, xml_mapping, fields)
    return contract(
        method,
        path,
        fields,
        body,
        media=media_type,
        files=files,
        root=root,
        xml_mapping=xml_mapping,
    )


def _add_field(fields, loc, wire, schema):
    alias = wire.replace("-", "_") if loc == "header" else wire
    need(
        isinstance(alias, str) and FIELD.fullmatch(alias) and alias not in fields,
        "parameter name collision",
    )
    fields[alias] = {"in": loc, "name": wire, "schema": schema_field(schema)}


def _parameters(groups):
    """Merge path-level then operation-level parameters; the latter override."""
    params = {}
    for group in groups:
        need(isinstance(group, list), "invalid parameters")
        local = set()
        for p in group:
            key, schema = _parameter(p, local)
            params[key] = schema
    return params


def _parameter(p, local):
    """((location, wire name), schema) of one parameter object."""
    need(isinstance(p, dict) and set(p) <= _PARAMETER_KEYS, "unsupported parameter")
    loc, wire = p["in"], p["name"]
    need(
        loc in ("path", "query", "header", "cookie")
        and type(p.get("required", False)) is bool
        and (loc != "path" or p.get("required") is True),
        "invalid parameter location",
    )
    need(isinstance(wire, str), "invalid parameter name")
    if loc == "header":
        wire = wire.lower()
    key = (loc, wire)
    need(key not in local, "duplicate parameter")
    local.add(key)
    style = "form" if loc in ("query", "cookie") else "simple"
    need(p.get("style", style) == style, "unsupported serialization style")
    need("explode" not in p or type(p["explode"]) is bool, "invalid explode")
    schema = p["schema"]
    need(
        not (
            loc in ("query", "cookie")
            and schema.get("type") == "array"
            and p.get("explode", True) is not True
        ),
        "query arrays require form explode=true",
    )
    return key, {**schema, **({OPTIONAL: True} if not p.get("required", False) else {})}


def _request_media(references, request_body):
    """The single (media type, media object) of a required request body."""
    r = references.resolve(request_body)
    need(r is not _IMPOSSIBLE, "recursive schema has no feasible bounded body")
    need(
        isinstance(r, dict)
        and set(r) <= {"required", "content", "description"}
        and r.get("required") is True,
        "optional request body unsupported",
    )
    need(
        isinstance(r["content"], dict) and len(r["content"]) == 1,
        "declare one canonical request media type",
    )
    return next(iter(r["content"].items()))


def _request_body(references, request_body, fields):
    """Add the body fields; return (media type, file fields, root flag, XML mapping)."""
    from payload_codecs import media_kind, file_schema

    media_type, media = _request_media(references, request_body)
    kind = media_kind(media_type)
    need(
        set(media) <= {"schema", "example", "examples", "x-aegis-xml"},
        "unsupported request encoding",
    )
    schema = media["schema"]
    if "x-aegis-xml" in media:
        mapping = _add_xml_fields(fields, kind, media["x-aegis-xml"], schema)
        return media_type, [], False, mapping
    if kind == "binary":
        need(schema == _BINARY_SCHEMA, "explicit binary schema required")
        _add_field(fields, "body", "file", file_schema())
        return media_type, ["file"], True, None
    if _is_root_body(kind, schema):
        _add_field(fields, "body", "body", schema)
        return media_type, [], True, None
    return media_type, _add_object_fields(fields, kind, schema), False, None


def _is_root_body(kind, schema):
    """A JSON/XML body that is not a fixed-field object is one "body" argument."""
    if kind == "json":
        return schema.get("type") != "object" or isinstance(
            schema.get("additionalProperties"), dict
        )
    return kind == "xml" and schema.get("type") != "object"


def _add_xml_fields(fields, kind, raw_mapping, schema):
    from xml_mapping import normalize, META

    need(kind == "xml", "XML mapping requires XML media type")
    mapping = normalize(raw_mapping)
    # The OpenAPI media schema describes the projected typed arguments.
    projected = {**{k: f["schema"] for k, f in mapping["fields"].items()}, **META}
    need(
        schema_field(schema) == schema_field(to_object(projected)),
        "XML media schema must declare exact projected fields",
    )
    for name, field_schema in projected.items():
        _add_field(fields, "body", name, field_schema)
    return mapping


def _add_object_fields(fields, kind, schema):
    """Flatten a closed object body into one field per property; return file fields."""
    from generic_policy import object_schema

    need(
        schema.get("type") == "object" and schema.get("additionalProperties") is False,
        "closed body object required",
    )
    files = []
    if kind == "multipart":
        schema, files = _multipart_files(schema)
    for wire, field in object_schema(schema).items():
        if kind in ("form", "multipart") and wire not in files:
            need(
                field["type"] in SCALAR_TYPES
                or kind == "form"
                and field["type"] == "array"
                and field["items"]["type"] in SCALAR_TYPES,
                "unsupported form field",
            )
            need(not field.get("nullable"), "nullable form field unsupported")
        _add_field(fields, "body", wire, field)
    return files


def _multipart_files(schema):
    """Replace binary properties by file-facts schemas; return (schema, file fields)."""
    schema = dict(schema)
    props = dict(schema.get("properties", {}))
    files = []
    for name, spec in props.items():
        replacement = _file_property(spec)
        if replacement is not None:
            props[name] = replacement
            files.append(name)
    schema["properties"] = props
    return schema, files


def _file_property(spec):
    from payload_codecs import file_schema

    if spec == _BINARY_SCHEMA:
        return file_schema()
    if not (
        isinstance(spec, dict)
        and spec.get("type") == "array"
        and spec.get("items") == _BINARY_SCHEMA
    ):
        return None
    need(
        set(spec) <= {"type", "items", "minItems", "maxItems", "description", "title"},
        "unsupported file array schema",
    )
    # Repeated multipart fields cannot represent a present empty array.
    need(spec.get("minItems", 1) >= 1, "file array must have minItems >= 1")
    return {**spec, "minItems": spec.get("minItems", 1), "items": file_schema()}


def _check_unmapped_xml(media_type, xml_mapping, fields):
    from payload_codecs import media_kind, validate_xml_schema

    if media_kind(media_type) == "xml" and xml_mapping is None:
        for f in fields.values():
            if f["in"] == "body":
                validate_xml_schema(f["schema"])


def read_contracts(path, backend, context=None):
    with Path(path).open(encoding="utf-8") as f:
        raw = f.read(MAX_SPEC_BYTES + 1)
    need(len(raw) <= MAX_SPEC_BYTES, "OpenAPI size limit")
    return compile_contracts(strict_json(raw), backend, context)


def validate_routes(routes):
    for i, (method, path) in enumerate(routes):
        segments(path, True)
        need(not any(overlaps(path, r) for r in RESERVED), "route overlaps reserved endpoint")
        for other, other_path in routes[:i]:
            need(method != other or not overlaps(path, other_path), "ambiguous HTTP route")


def scalar(raw, schema):
    kind = schema["type"]
    if kind == "string":
        value = raw
    elif kind == "boolean":
        need(raw in ("true", "false"), "invalid boolean")
        value = raw == "true"
    elif kind == "integer":
        need(re.fullmatch(_INTEGER_TEXT, raw), "invalid integer")
        value = int(raw)
    else:
        need(re.fullmatch(_INTEGER_TEXT + r"(\.[0-9]{1,18})?", raw), "invalid number")
        value = float(raw)
    return value


def decode_pairs(raw):
    from aegis_limits import MAX_JSON_BYTES

    need(len(raw) <= MAX_JSON_BYTES, "encoded parameters too large")
    if not raw:
        return {}
    result = {}
    for pair in raw.split(b"&"):
        need(b"=" in pair, "invalid parameter encoding")
        k, v = pair.split(b"=", 1)

        def decode(s):
            need(not re.search(rb"%(?![0-9A-Fa-f]{2})", s), "invalid percent escape")
            return unquote_to_bytes(s.replace(b"+", b" ")).decode("utf-8", "strict")

        key, value = decode(k), decode(v)
        result.setdefault(key, []).append(value)
    return result


def decode_query(raw):
    result = decode_pairs(raw)
    need(all(len(v) == 1 for v in result.values()), "duplicate query parameter")
    return {k: v[0] for k, v in result.items()}


def parameter_values(values, s):
    if s["type"] == "array":
        return [scalar(v, s["items"]) for v in values]
    need(len(values) == 1, "duplicate scalar parameter")
    return scalar(values[0], s)


COOKIE_VALUE = re.compile(r"[!#$%&'()*+\-./:<=>?@\[\]^_`{|}~0-9A-Za-z]*")


def decode_cookies(raw):
    need(len(raw) <= MAX_QUERY_BYTES, "cookie header too large")
    out = {}
    for part in raw.split(";"):
        part = part.strip()
        if not part:
            continue
        need("=" in part, "invalid cookie")
        key, value = (x.strip() for x in part.split("=", 1))
        need(bool(key) and key not in out, "duplicate cookie name")
        if len(value) >= 2 and value[0] == value[-1] == '"':
            value = value[1:-1]
        need(bool(COOKIE_VALUE.fullmatch(value)), "invalid cookie value")
        out[key] = value
    return out


def _is_printable_ascii(text):
    return all(32 <= ord(ch) < 127 for ch in text)


def _wire_value(f, path_values, query, headers, cookies, body):
    """(present, value) of one bound field; absent is only allowed when optional."""
    loc, name, s = f["in"], f["name"], f["schema"]
    if loc == "body":
        if name not in body and s.get(OPTIONAL):
            return False, None
        need(name in body, "missing body field")
        return True, body[name]
    if loc == "header":
        items = headers.get(name.encode("ascii"), [])
        if not items and s.get(OPTIONAL):
            return False, None
        need(len(items) == 1, "missing or duplicate header")
        value = items[0].decode("ascii", "strict")
        need(_is_printable_ascii(value), "invalid header value")
        return True, value
    if loc == "query":
        if name not in query and s.get(OPTIONAL):
            return False, None
        need(name in query, "missing query parameter")
        return True, parameter_values(query[name], s)
    if loc == "cookie":
        if name not in cookies and s.get(OPTIONAL):
            return False, None
        need(name in cookies, "missing cookie parameter")
        return True, scalar(cookies[name], s)
    return True, scalar(path_values[name], s)


def decode_arguments(c, path_values, query, headers, body):
    validate_contract(c)
    need(len(query) <= MAX_QUERY_BYTES, "query exceeds resource budget")
    query = decode_pairs(query)
    known_query = {f["name"] for f in c["fields"].values() if f["in"] == "query"}
    need(set(query) <= known_query, "unknown query fields")
    known_body = {f["name"] for f in c["fields"].values() if f["in"] == "body"}
    need(isinstance(body, dict) and set(body) <= known_body, "unknown body fields")
    raw_cookies = headers.get(b"cookie", [])
    need(len(raw_cookies) <= 1, "duplicate cookie header")
    cookies = decode_cookies(raw_cookies[0].decode("latin-1")) if raw_cookies else {}
    args = {}
    for alias, f in c["fields"].items():
        present, value = _wire_value(f, path_values, query, headers, cookies, body)
        if present:
            args[alias] = value
    validate_values({k: f["schema"] for k, f in c["fields"].items()}, args)
    return args


def wire_scalar(value):
    if type(value) is bool:
        return "true" if value else "false"
    return str(value)


def encode_arguments(c, args):
    validate_values({k: f["schema"] for k, f in c["fields"].items()}, args)
    path = c["path"]
    query, headers, body, cookies = {}, {}, {}, {}
    for alias, f in c["fields"].items():
        if alias not in args:
            continue
        loc, name = f["in"], f["name"]
        value = args[alias]
        if loc == "path":
            raw = wire_scalar(value)
            need(SEGMENT.fullmatch(raw) and raw not in (".", ".."), "unsafe path argument")
            path = path.replace("{" + name + "}", raw)
        elif loc == "query":
            if isinstance(value, list):
                need(bool(value), "empty query array cannot be serialized")
                query[name] = [wire_scalar(x) for x in value]
            else:
                query[name] = wire_scalar(value)
        elif loc == "header":
            need(isinstance(value, str) and _is_printable_ascii(value), "unsafe header")
            headers[name] = value
        elif loc == "cookie":
            raw = wire_scalar(value)
            need(bool(COOKIE_VALUE.fullmatch(raw)), "unsafe cookie value")
            cookies[name] = raw
        else:
            body[name] = value
    if cookies:
        headers["Cookie"] = "; ".join(k + "=" + v for k, v in sorted(cookies.items()))
    segments(path)
    return path, query, headers, body if c["body"] else None
