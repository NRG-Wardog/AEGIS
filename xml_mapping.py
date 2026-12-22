"""Signed XSD and field mapping for native XML requests.

Use libxml2/lxml for schema validation and XPath. No external resources,
DTD, XInclude, external schema imports, XPath functions or arbitrary code.
The complete original staged XML is identity-bound to the admitted args.
"""

import re
from dataclasses import dataclass
from functools import lru_cache
from generic_policy import need, schema_field, FIELD
from payload_spool import Spool
from aegis_limits import MAX_JSON_BYTES, MAX_SCHEMA_FIELDS

XS = "http://www.w3.org/2001/XMLSchema"
Q = r"(?:[A-Za-z_][A-Za-z0-9_.-]*:)?[A-Za-z_][A-Za-z0-9_.-]*"
SELECTOR = re.compile(r"/" + Q + r"(?:/" + Q + r")*(?:/@" + Q + r")?")
META = {
    "xml_sha256": {"type": "string", "minLength": 64, "maxLength": 64},
    "xml_size_bytes": {"type": "integer", "minimum": 0},
}
_MAX_XSD_CHARS = 256 * 1024
_MAX_NAMESPACES = 32
_MAX_SELECTOR_CHARS = 1024
_EXTERNAL_XSD_TAGS = frozenset(
    "{" + XS + "}" + name for name in ("include", "import", "redefine", "override")
)


def parser():
    from lxml import etree

    p = etree.XMLParser(
        resolve_entities=False,
        load_dtd=False,
        no_network=True,
        huge_tree=False,
        recover=False,
        remove_comments=False,
        remove_pis=False,
    )

    class Deny(etree.Resolver):
        def resolve(self, url, pubid, context):
            raise ValueError("external XML resource forbidden")

    p.resolvers.add(Deny())
    return p


def tree(raw):
    from lxml import etree

    need(isinstance(raw, bytes) and len(raw) <= MAX_JSON_BYTES, "XML parser budget")
    raw.decode("utf-8", "strict")
    root = etree.fromstring(raw, parser())
    doc = root.getroottree()
    need(
        not doc.docinfo.doctype
        and doc.docinfo.encoding.upper() in ("UTF-8", "UTF8", "ASCII", "US-ASCII"),
        "DTD or non-UTF8 XML forbidden",
    )
    need(not doc.xpath("//processing-instruction()"), "processing instructions forbidden")
    return root


@lru_cache(maxsize=64)
def validator(xsd):
    from lxml import etree

    root = tree(xsd.encode("utf-8"))
    need(root.tag == "{" + XS + "}schema", "invalid XSD root")
    for e in root.iter():
        if isinstance(e.tag, str):
            need(e.tag not in _EXTERNAL_XSD_TAGS, "external XSD reference forbidden")
            need(e.tag != "{http://www.w3.org/2001/XInclude}include", "XInclude forbidden")
    return etree.XMLSchema(root)


def normalize(mapping):
    """Validate a signed XML mapping and return its canonical form."""
    need(
        isinstance(mapping, dict) and set(mapping) == {"xsd", "namespaces", "fields"},
        "invalid XML mapping",
    )
    xsd = mapping["xsd"]
    ns = mapping["namespaces"]
    fs = mapping["fields"]
    need(isinstance(xsd, str) and 0 < len(xsd) <= _MAX_XSD_CHARS, "XSD size budget")
    need(
        isinstance(ns, dict)
        and len(ns) <= _MAX_NAMESPACES
        and all(
            isinstance(k, str)
            and FIELD.fullmatch(k)
            and k not in ("xml", "xmlns")
            and isinstance(v, str)
            and 0 < len(v) <= 1024
            for k, v in ns.items()
        ),
        "invalid namespace mapping",
    )
    # Room is reserved for the META fields added to every mapped request.
    need(
        isinstance(fs, dict) and 0 < len(fs) <= MAX_SCHEMA_FIELDS - len(META), "invalid XML fields"
    )
    validator(xsd)
    out = {name: _normalize_field(name, f, ns) for name, f in sorted(fs.items())}
    return {"xsd": xsd, "namespaces": ns, "fields": out}


def _normalize_field(name, f, namespaces):
    from lxml import etree
    from schema_tree import is_scalar_or_scalar_array

    need(
        isinstance(name, str) and FIELD.fullmatch(name) and name not in META,
        "invalid XML field",
    )
    need(isinstance(f, dict) and set(f) == {"select", "schema"}, "invalid field mapping")
    select = f["select"]
    s = schema_field(f["schema"])
    need(
        isinstance(select, str)
        and len(select) <= _MAX_SELECTOR_CHARS
        and SELECTOR.fullmatch(select),
        "restricted absolute XPath required",
    )
    etree.XPath(select, namespaces=namespaces, smart_strings=False)
    need(is_scalar_or_scalar_array(s), "XML field must be scalar or scalar array")
    return {"select": select, "schema": s}


@dataclass(frozen=True)
class XMLPayload:
    spool: Spool


def _selection_value(x, s):
    """Typed value of one XPath match: a leaf element or an attribute string."""
    from lxml import etree
    from http_contract import scalar

    if isinstance(x, etree._Element):
        need(len(x) == 0, "XML scalar selection contains child nodes")
        x = x.text or ""
    need(isinstance(x, str), "XML selection is not text")
    return scalar(x, s)


def decode(mapping, payload):
    """Validate the sealed payload against the signed XSD and project its fields."""
    from lxml import etree
    from schema_tree import OPTIONAL

    need(isinstance(payload, Spool) and payload.sealed, "sealed XML payload required")
    root = tree(payload.read(MAX_JSON_BYTES))
    try:
        validator(mapping["xsd"]).assertValid(root)
    except etree.DocumentInvalid as exc:
        # lxml raises DocumentInvalid (not ValueError); callers and the HTTP
        # layer must see this as invalid caller input, not a service outage.
        raise ValueError("XML does not satisfy the signed XSD") from exc
    result = {}
    for name, f in mapping["fields"].items():
        s = f["schema"]
        matches = root.xpath(f["select"], namespaces=mapping["namespaces"], smart_strings=False)
        if s["type"] == "array":
            result[name] = [_selection_value(x, s["items"]) for x in matches]
        elif not matches and s.get(OPTIONAL):
            continue
        else:
            need(len(matches) == 1, "missing or ambiguous XML field")
            result[name] = _selection_value(matches[0], s)
    result.update(xml_sha256=payload.hash.hexdigest(), xml_size_bytes=payload.size)
    return result, {"__xml": XMLPayload(payload)}


def encode(mapping, body, parts, media):
    p = parts.get("__xml")
    need(isinstance(p, XMLPayload), "original XML required")
    values, _ = decode(mapping, p.spool)
    need(values == body, "XML payload identity mismatch")
    return {
        "content": p.spool.aiter(),
        "headers": {"Content-Type": media, "Content-Length": str(p.spool.size)},
    }
