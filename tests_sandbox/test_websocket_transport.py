import unittest
from websocket_transport import parse


class WebSocketTests(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(
            parse('{"id":"1","action":"bank__pay","arguments":{"amount":2}}')["action"], "bank__pay"
        )
        for raw in [
            '{"id":"1","action":"a","arguments":{},"approved":true}',
            '{"id":"1","action":"a","action":"b","arguments":{}}',
            '{"id":"1","action":"a","arguments":[]}',
            "[]",
        ]:
            with self.assertRaises(ValueError):
                parse(raw)
