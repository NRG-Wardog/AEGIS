import unittest
from bandwidth import Pacer
from content_inspection import file_parts
from trusted_context import kind


class ExtensionTests(unittest.IsolatedAsyncioTestCase):
    async def test_pacing(self):
        clock = [0.0]

        async def sleep(n):
            clock[0] += n

        p = Pacer(100, lambda: clock[0], sleep)
        await p.charge(40)
        await p.charge(60)
        self.assertAlmostEqual(clock[0], 1)
        await Pacer(0, lambda: clock[0], sleep).charge(1000)
        self.assertEqual(clock[0], 1)

    def test_window_names(self):
        self.assertEqual(kind("calls_last_300s"), "integer")
        self.assertEqual(kind("subject_calls_last_86400s"), "integer")
        self.assertIsNone(kind("calls_last_86401s"))
        self.assertEqual(list(file_parts({"a": [1, 2], "b": 3})), [1, 2, 3])
