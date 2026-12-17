import unittest
from distributed_bandwidth import RedisPacer
class SharedPacing(unittest.IsolatedAsyncioTestCase):
    async def test_atomic_reservation_and_failure(self):
        class Redis:
            result=250000
            async def eval(self,*args):
                self.args=args
                if self.result is None:raise OSError("offline")
                return self.result
        r=Redis();sleeps=[]
        async def sleep(t):sleeps.append(t)
        p=RedisPacer(r,"aegis:ingress",400,sleep=sleep)
        await p.charge(100)
        self.assertEqual(sleeps,[.25])
        self.assertEqual(r.args[1:],(1,"aegis:ingress",400,100,30000000))
        for result in (-1,-2,None):
            r.result=result
            with self.assertRaises(ValueError):await p.charge(1)
