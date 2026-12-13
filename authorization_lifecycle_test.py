import datetime as dt,tempfile,unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from policy_ir import compile_document
from policy_runtime import Engine
class Authorization(unittest.TestCase):
    def test_approval_expiry_and_concurrent_consumption(self):
        now=[dt.datetime(2026,12,14,10,tzinfo=dt.timezone.utc)]
        with tempfile.TemporaryDirectory() as tmp:
            e=Engine(compile_document("policies/sample.md"),Path(tmp)/"state.sqlite",lambda:now[0])
            p={"id":"one","tool":"send_mail","args":{}}
            e.operator({"action":"approve","request":p})
            now[0]+=dt.timedelta(seconds=61)
            self.assertEqual(e.decide(p),(False,"approval"))
            e.operator({"action":"approve","request":p})
            with ThreadPoolExecutor(max_workers=8) as pool:
                outcomes=list(pool.map(lambda _:e.decide(p)[0],range(8)))
            self.assertEqual(sum(outcomes),1)
            e.operator({"action":"end"})
            self.assertEqual(e.decide({"id":"two","tool":"external_api","args":{"host":"api.internal.example"}}),(False,"session_end"))
if __name__=="__main__":unittest.main(verbosity=2)
