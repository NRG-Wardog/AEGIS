"""Real TLS Redis shared-pacing qualification (opt-in, see redis_local.py)."""

import os
import time
import unittest
from bandwidth import TransportLimited


@unittest.skipUnless(
    os.environ.get("AEGIS_TEST_REDIS_URL") and os.environ.get("AEGIS_TEST_REDIS_CA"),
    "requires AEGIS_TEST_REDIS_URL and AEGIS_TEST_REDIS_CA",
)
class SharedRedisPacing(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.saved = {
            k: os.environ.get(k)
            for k in (
                "AEGIS_BANDWIDTH_REDIS_URL",
                "AEGIS_BANDWIDTH_CA_FILE",
                "AEGIS_BANDWIDTH_NAMESPACE",
            )
        }
        os.environ["AEGIS_BANDWIDTH_REDIS_URL"] = os.environ["AEGIS_TEST_REDIS_URL"]
        os.environ["AEGIS_BANDWIDTH_CA_FILE"] = os.environ["AEGIS_TEST_REDIS_CA"]
        os.environ["AEGIS_BANDWIDTH_NAMESPACE"] = "aegis-test-" + str(os.getpid())
        from distributed_bandwidth import configured

        self.client, self.ingress, self.egress = await configured(10000, 10000)
        await self.client.flushdb()

    async def asyncTearDown(self):
        await self.client.flushdb()
        await self.client.aclose()
        for key, value in self.saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value

    async def test_reservation_is_shared_and_fails_closed(self):
        from distributed_bandwidth import RedisPacer

        key = os.environ["AEGIS_BANDWIDTH_NAMESPACE"] + ":ingress"
        await self.ingress.charge(1000)
        # A second replica sees the first reservation through Redis server time.
        second = RedisPacer(self.client, key, 10000)
        started = time.monotonic()
        await second.charge(1000)
        self.assertGreaterEqual(time.monotonic() - started, 0.05)
        with self.assertRaises(ValueError):
            await RedisPacer(self.client, key, 20000).charge(1)  # rate disagreement
        with self.assertRaises(TransportLimited):
            await RedisPacer(self.client, key, 10000, max_wait_seconds=0).charge(10**9)


if __name__ == "__main__":
    unittest.main(verbosity=2)
