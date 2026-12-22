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
            need(
                e.tag
                not in {"{" + XS + "}" + k for k in ("include", "import", "redefine", "override")},
                "external XSD reference forbidden",
            )
            need(e.tag not in ("{http://www.w3.org/2001/XInclude}include",), "XInclude forbidden")
    return etree.XMLSchema(root)


def normalize(mapping):
    need(
        isinstance(mapping, dict) and set(mapping) == {"xsd", "namespaces", "fields"},
        "invalid XML mapping",
    )
    xsd = mapping["xsd"]
    ns = mapping["namespaces"]
    fs = mapping["fields"]
    need(isinstance(xsd, str) and 0 < len(xsd) <= 256 * 1024, "XSD size budget")
    need(
        isinstance(ns, dict)
        and len(ns) <= 32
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
    need(isinstance(fs, dict) and 0 < len(fs) <= MAX_SCHEMA_FIELDS - 2, "invalid XML fields")
    out = {}
    from lxml import etree

    validator(xsd)
    for name, f in sorted(fs.items()):
        need(
            isinstance(name, str) and FIELD.fullmatch(name) and name not in META,
            "invalid XML field",
        )
        need(isinstance(f, dict) and set(f) == {"select", "schema"}, "invalid field mapping")
        select = f["select"]
        s = schema_field(f["schema"])
        need(
            isinstance(select, str) and len(select) <= 1024 and SELECTOR.fullmatch(select),
            "restricted absolute XPath required",
        )
        etree.XPath(select, namespaces=ns, smart_strings=False)
        need(
            not s.get("nullable")
            and (
                s["type"] in ("integer", "number", "boolean", "string")
                or s["type"] == "array"
                and s["items"]["type"] in ("integer", "number", "boolean", "string")
                and not s["items"].get("nullable")
            ),
            "XML field must be scalar or scalar array",
        )
        out[name] = {"select": select, "schema": s}
    return {"xsd": xsd, "namespaces": ns, "fields": out}


@dataclass(frozen=True)
class XMLPayload:
    spool: Spool


def decode(mapping, payload):
    from lxml import etree
    from http_contract import scalar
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

        def value(x, s):
            if isinstance(x, etree._Element):
                need(len(x) == 0, "XML scalar selection contains child nodes")
                x = x.text or ""
            need(isinstance(x, str), "XML selection is not text")
            return scalar(x, s)

        if s["type"] == "array":
            result[name] = [value(x, s["items"]) for x in matches]
        elif not matches and s.get(OPTIONAL):
            continue
        else:
            need(len(matches) == 1, "missing or ambiguous XML field")
            result[name] = value(matches[0], s)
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
