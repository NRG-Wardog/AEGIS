import unittest
from payload_spool import Spool, Quota
from xml_mapping import normalize, decode, encode, META
from schema_tree import to_object
from http_contract import compile_contracts

XSD = """<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema" targetNamespace="urn:order" xmlns:o="urn:order" elementFormDefault="qualified"><xs:element name="order"><xs:complexType><xs:sequence><xs:element name="amount" type="xs:integer" maxOccurs="3"/></xs:sequence><xs:attribute name="account" type="xs:string" use="required"/></xs:complexType></xs:element></xs:schema>"""
MAPPING = {
    "xsd": XSD,
    "namespaces": {"o": "urn:order"},
    "fields": {
        "account": {"select": "/o:order/@account", "schema": {"type": "string"}},
        "amounts": {
            "select": "/o:order/o:amount",
            "schema": {"type": "array", "items": {"type": "integer"}, "maxItems": 3},
        },
    },
}


class XMLMappingTests(unittest.TestCase):
    def stage(self, raw):
        p = Spool(Quota(100000))
        self.addCleanup(p.close)
        p.write(raw)
        return p.seal()

    def test_mapping(self):
        m = normalize(MAPPING)
        p = self.stage(
            b'<o:order xmlns:o="urn:order" account="ABC"><o:amount>5</o:amount><o:amount>7</o:amount></o:order>'
        )
        args, parts = decode(m, p)
        self.assertEqual(args["account"], "ABC")
        self.assertEqual(args["amounts"], [5, 7])
        self.assertEqual(args["xml_sha256"], p.hash.hexdigest())
        self.assertEqual(
            encode(m, args, parts, "application/xml")["headers"]["Content-Length"], str(p.size)
        )
        with self.assertRaises(ValueError):
            encode(m, {**args, "account": "wrong"}, parts, "application/xml")

    def test_contract(self):
        m = normalize(MAPPING)
        schema = to_object({**{k: f["schema"] for k, f in m["fields"].items()}, **META})
        doc = {
            "openapi": "3.1.0",
            "paths": {
                "/order": {
                    "post": {
                        "operationId": "order",
                        "requestBody": {
                            "required": True,
                            "content": {
                                "application/xml": {"schema": schema, "x-aegis-xml": MAPPING}
                            },
                        },
                    }
                }
            },
        }
        _, c = compile_contracts(doc, "http://127.0.0.1:8000")
        self.assertEqual(c["order"]["xml_mapping"], m)

    def test_external_and_xpath(self):
        with self.assertRaises(ValueError):
            normalize(
                {
                    **MAPPING,
                    "xsd": XSD.replace(
                        "<xs:element name=",
                        '<xs:include schemaLocation="file:///etc/passwd"/><xs:element name=',
                        1,
                    ),
                }
            )
        with self.assertRaises(ValueError):
            normalize(
                {
                    **MAPPING,
                    "fields": {"bad": {"select": "//o:amount", "schema": {"type": "integer"}}},
                }
            )
        with self.assertRaises(ValueError):
            decode(
                normalize(MAPPING),
                self.stage(
                    b'<!DOCTYPE a><o:order xmlns:o="urn:order" account="a"><o:amount>1</o:amount></o:order>'
                ),
            )
