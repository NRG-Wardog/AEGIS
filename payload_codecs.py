"""Schema-directed payload decoders. File facts are measured, not caller asserted."""

import re
import zipfile
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from urllib.parse import urlencode
from aegis_limits import MAX_JSON_BYTES, MAX_SCHEMA_FIELDS
from schema_tree import OPTIONAL, SCALAR_TYPES, fields, strip_nullable, strip_optional
from generic_policy import need, strict_json
from action_registry import canonical
from payload_spool import Spool

_SIGNATURES = (
    (b"%PDF-", "pdf"),
    (b"\x89PNG\r\n\x1a\n", "png"),
    (b"\xff\xd8\xff", "jpeg"),
    (b"GIF87a", "gif"),
    (b"GIF89a", "gif"),
    (b"\x1f\x8b", "gzip"),
)
_MAX_FILENAME_CHARS = 255
_MAX_PART_HEADER_NAME = 128
_MAX_PART_HEADER_VALUE = 4096


def media_kind(media):
    need(
        isinstance(media, str) and re.fullmatch(r"[a-z0-9!#$&^_.+-]+/[a-z0-9!#$&^_.+-]+", media),
        "invalid declared media type",
    )
    if media == "application/json" or media.endswith("+json"):
        return "json"
    if media == "application/x-www-form-urlencoded":
        return "form"
    if media == "multipart/form-data":
        return "multipart"
    if media in ("application/xml", "text/xml") or media.endswith("+xml"):
        return "xml"
    return "binary"


def file_schema():
    return {
        "type": "object",
        "properties": {
            "filename": {"type": "string", "maxLength": 255},
            "content_type": {"type": "string", "maxLength": 256},
            "detected_format": {
                "type": "string",
                "enum": ["zip", "pdf", "png", "jpeg", "gif", "gzip", "other"],
            },
            "size_bytes": {"type": "integer", "minimum": 0},
            "sha256": {"type": "string", "minLength": 64, "maxLength": 64},
        },
        "required": ["filename", "content_type", "detected_format", "size_bytes", "sha256"],
        "additionalProperties": False,
    }


def detect(s):
    """Format measured from the staged bytes, never from the declared type."""
    s.file.seek(0)
    head = s.file.read(16)
    # ZIP validation does not extract members; includes self-extracting ZIPs.
    s.file.seek(0)
    iszip = head.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")) or zipfile.is_zipfile(
        s.file
    )
    s.file.seek(0)
    if iszip:
        return "zip"
    for prefix, name in _SIGNATURES:
        if head.startswith(prefix):
            return name
    return "other"


@dataclass(frozen=True)
class FilePart:
    spool: Spool
    filename: str
    content_type: str

    def facts(self):
        return {
            "filename": self.filename,
            "content_type": self.content_type,
            "detected_format": detect(self.spool),
            "size_bytes": self.spool.size,
            "sha256": self.spool.hash.hexdigest(),
        }


def content_header(headers, expected):
    from python_multipart.multipart import parse_options_header

    vals = headers.get(b"content-type", [])
    need(len(vals) == 1, "missing/ambiguous content type")
    media, options = parse_options_header(vals[0])
    need(
        media.decode("ascii").lower() == expected,
        "request media type does not match signed contract",
    )
    if expected == "multipart/form-data":
        need(
            set(options) == {b"boundary"}
            and re.fullmatch(rb"[A-Za-z0-9'()+_,./:=? -]{1,70}", options[b"boundary"])
            and not options[b"boundary"].endswith(b" "),
            "invalid multipart boundary",
        )
    elif options:
        need(
            set(options) == {b"charset"} and options[b"charset"].lower() in (b"utf-8", b"utf8"),
            "unsupported media parameters",
        )
    return options


def body_bytes(payload):
    return payload if isinstance(payload, bytes) else payload.read(MAX_JSON_BYTES)


def body_size(payload):
    return len(payload) if isinstance(payload, bytes) else payload.size


def validate_xml_schema(s):
    need(
        not s.get("nullable") and isinstance(s["type"], str) and s["type"] != "null",
        "XML union/null unsupported",
    )
    if s["type"] == "object":
        for child in fields(strip_nullable(s)).values():
            validate_xml_schema(child)
    elif s["type"] == "array":
        validate_xml_schema(s["items"])


def xml_value(node, s):
    from http_contract import scalar

    need(not node.attrib, "XML attributes not supported")
    kind = s["type"]
    if kind in SCALAR_TYPES:
        need(len(node) == 0, "expected scalar XML field")
        return scalar(node.text or "", s)
    need(
        not (node.text or "").strip() and all(not (child.tail or "").strip() for child in node),
        "mixed XML content unsupported",
    )
    if kind == "array":
        need(all(child.tag == "item" for child in node), "array item tag required")
        return [xml_value(child, s["items"]) for child in node]
    need(kind == "object", "XML null unsupported")
    specs = fields(strip_nullable(s))
    out = {}
    for child in node:
        need(child.tag in specs and child.tag not in out, "unknown or duplicate XML field")
        out[child.tag] = xml_value(child, specs[child.tag])
    return out


def xml_node(name, s, value):
    from http_contract import wire_scalar

    node = ET.Element(name)
    if s["type"] == "object":
        specs = fields(strip_nullable(s))
        for k, v in sorted(value.items()):
            node.append(xml_node(k, specs[k], v))
    elif s["type"] == "array":
        for v in value:
            node.append(xml_node("item", s["items"], v))
    else:
        need(value is not None, "XML null unsupported")
        node.text = wire_scalar(value)
    return node


class _MultipartCollector:
    """MultipartParser callbacks that validate each part before staging it."""

    def __init__(self, payload, specs, file_names):
        self.payload = payload
        self.specs = specs
        self.file_names = file_names
        self.output, self.parts = {}, {}
        self.header_key = bytearray()
        self.header_value = bytearray()
        self.ended = False
        self.part_begin()

    def callbacks(self):
        return {
            "on_part_begin": self.part_begin,
            "on_header_field": self.header_field_data,
            "on_header_value": self.header_value_data,
            "on_header_end": self.header_end,
            "on_headers_finished": self.headers_finished,
            "on_part_data": self.part_data,
            "on_part_end": self.part_end,
            "on_end": self.end,
        }

    def part_begin(self):
        self.headers = {}
        self.current = None
        self.name = None
        self.filename = None
        self.content_type = None

    def header_field_data(self, data, start, end):
        self.header_key.extend(data[start:end])
        need(len(self.header_key) <= _MAX_PART_HEADER_NAME, "multipart header name too large")

    def header_value_data(self, data, start, end):
        self.header_value.extend(data[start:end])
        need(len(self.header_value) <= _MAX_PART_HEADER_VALUE, "multipart header too large")

    def header_end(self):
        k = bytes(self.header_key).lower()
        v = bytes(self.header_value)
        need(
            k in (b"content-disposition", b"content-type") and k not in self.headers,
            "unsupported or duplicate part header",
        )
        need(not any(x in v for x in (b"\r", b"\n", b"\x00")), "invalid part header")
        self.headers[k] = v
        self.header_key.clear()
        self.header_value.clear()

    def headers_finished(self):
        from python_multipart.multipart import parse_options_header

        disposition, opts = parse_options_header(self.headers.get(b"content-disposition", b""))
        need(
            disposition == b"form-data" and set(opts) in ({b"name"}, {b"name", b"filename"}),
            "invalid multipart disposition",
        )
        self.name = opts[b"name"].decode("utf-8", "strict")
        need(self.name in self.specs, "unknown multipart field")
        self._check_occurrence()
        if self.name in self.file_names:
            self._read_file_headers(opts)
        else:
            need(
                b"filename" not in opts
                and self.headers.get(b"content-type", b"text/plain")
                in (b"text/plain", b"text/plain; charset=utf-8"),
                "invalid text part",
            )
        self.current = self.payload.child()

    def _check_occurrence(self):
        """Only file-array fields may repeat, and only up to their bound."""
        name = self.name
        if name in self.file_names and self.specs[name]["type"] == "array":
            need(
                len(self.output.get(name, [])) < self.specs[name]["maxItems"],
                "file array bound exceeded",
            )
        else:
            need(name not in self.output, "duplicate multipart field")
        need(
            name in self.output or len(self.output) < MAX_SCHEMA_FIELDS,
            "multipart field budget exceeded",
        )

    def _read_file_headers(self, opts):
        need(b"filename" in opts, "file part requires filename")
        self.filename = opts[b"filename"].decode("utf-8", "strict")
        need(
            0 < len(self.filename) <= _MAX_FILENAME_CHARS
            and not any(c in self.filename for c in "/\\\r\n\x00")
            and all(ord(c) >= 32 for c in self.filename),
            "unsafe filename",
        )
        declared = self.headers.get(b"content-type", b"application/octet-stream")
        self.content_type = declared.decode("ascii").lower()
        media_kind(self.content_type)

    def part_data(self, data, start, end):
        need(self.current is not None, "part without headers")
        self.current.write(data[start:end])
        if self.name not in self.file_names:
            need(self.current.size <= MAX_JSON_BYTES, "text part too large")

    def part_end(self):
        from http_contract import scalar

        need(self.current is not None and self.name is not None, "invalid part")
        self.current.seal()
        if self.name in self.file_names:
            self._add_file(FilePart(self.current, self.filename, self.content_type))
        else:
            text = self.current.read().decode("utf-8", "strict")
            self.output[self.name] = scalar(text, self.specs[self.name])
            self.current.close()

    def _add_file(self, part):
        if self.specs[self.name]["type"] == "array":
            self.parts.setdefault(self.name, []).append(part)
            self.output.setdefault(self.name, []).append(part.facts())
        else:
            self.parts[self.name] = part
            self.output[self.name] = part.facts()

    def end(self):
        self.ended = True


def multipart(payload, boundary, specs, file_names):
    from python_multipart import MultipartParser

    need(isinstance(payload, Spool), "multipart requires staged request")
    collector = _MultipartCollector(payload, specs, file_names)
    parser = MultipartParser(boundary, collector.callbacks())
    for chunk in payload.chunks():
        parser.write(chunk)
    parser.finalize()
    need(collector.ended, "incomplete multipart")
    return collector.output, collector.parts


def _body_schemas(c):
    """Wire name to schema of the contract's body fields."""
    return {f["name"]: f["schema"] for f in c["fields"].values() if f["in"] == "body"}


def decode(c, request):
    """Decode the request body as the signed contract declares: (values, file parts)."""
    from http_contract import decode_pairs, parameter_values

    specs = _body_schemas(c)
    media = c.get("media", "application/json")
    kind = media_kind(media)
    options = content_header(request.headers, media)
    payload = request.body
    if "xml_mapping" in c:
        from xml_mapping import decode as xml_decode

        return xml_decode(c["xml_mapping"], payload)
    if kind == "binary":
        need(isinstance(payload, Spool), "binary request requires staging")
        part = FilePart(payload, "", media)
        return {"file": part.facts()}, {"file": part}
    if kind == "multipart":
        return multipart(payload, options[b"boundary"], specs, set(c.get("files", [])))
    raw = body_bytes(payload)
    if kind == "json":
        result = strict_json(raw.decode("utf-8"))
        return ({"body": result} if c.get("root") else result), {}
    if kind == "form":
        pairs = decode_pairs(raw)
        need(set(pairs) <= set(specs), "unknown form field")
        return {k: parameter_values(v, specs[k]) for k, v in pairs.items()}, {}
    return _decode_xml(c, specs, raw), {}


def _decode_xml(c, specs, raw):
    from defusedxml.ElementTree import fromstring

    node = fromstring(raw, forbid_dtd=True, forbid_entities=True, forbid_external=True)
    need(node.tag == "body", "XML root must be body")
    if c.get("root"):
        return {"body": xml_value(node, specs["body"])}
    return xml_value(
        node,
        {
            "type": "object",
            "properties": {k: strip_optional(s) for k, s in specs.items()},
            "required": [k for k, s in specs.items() if not s.get(OPTIONAL)],
            "additionalProperties": False,
        },
    )


def encode(c, body, parts):
    """Rebuild the backend request from admitted values; files must still match."""
    from http_contract import wire_scalar

    media = c.get("media", "application/json")
    kind = media_kind(media)
    if "xml_mapping" in c:
        from xml_mapping import encode as xml_encode

        return xml_encode(c["xml_mapping"], body, parts, media)
    if kind == "json":
        return {
            "content": canonical(body["body"] if c.get("root") else body).encode("utf-8"),
            "headers": {"Content-Type": media},
        }
    if kind == "binary":
        p = parts["file"]
        need(p.facts() == body["file"], "file payload identity mismatch")
        return {
            "content": p.spool.aiter(),
            "headers": {"Content-Type": media, "Content-Length": str(p.spool.size)},
        }
    if kind == "multipart":
        return {"files": _multipart_items(c, body, parts)}
    if kind == "form":
        need(
            all(not isinstance(v, list) or bool(v) for v in body.values()),
            "empty form array cannot be serialized",
        )
        data = {
            k: [wire_scalar(x) for x in v] if isinstance(v, list) else wire_scalar(v)
            for k, v in body.items()
        }
        return {"content": urlencode(data, doseq=True).encode(), "headers": {"Content-Type": media}}
    return {"content": _encode_xml(c, body), "headers": {"Content-Type": media}}


def _file_item(name, part):
    part.spool.file.seek(0)
    return name, (part.filename, part.spool.file, part.content_type)


def _multipart_items(c, body, parts):
    from http_contract import wire_scalar

    items = []
    for k, v in sorted(body.items()):
        if k not in c.get("files", []):
            items.append((k, (None, wire_scalar(v))))
            continue
        part = parts[k]
        if isinstance(part, list):
            need(
                isinstance(v, list) and len(v) == len(part) and [p.facts() for p in part] == v,
                "file array identity mismatch",
            )
            items.extend(_file_item(k, p) for p in part)
        else:
            need(part.facts() == v, "file payload identity mismatch")
            items.append(_file_item(k, part))
    return items


def _encode_xml(c, body):
    specs = _body_schemas(c)
    if c.get("root"):
        node = xml_node("body", specs["body"], body["body"])
    else:
        node = ET.Element("body")
        for k, v in sorted(body.items()):
            node.append(xml_node(k, specs[k], v))
    return ET.tostring(node, encoding="utf-8")
