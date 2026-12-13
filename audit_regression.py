"""Targeted regression of audited compiler/core race and IR rendering."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import threading,unittest
from aegis_prototype import Gateway,compile_rules
class Review(unittest.TestCase):
    def test_official_sample_a(self):
        sentence=next(l for l in Path("policies/sample.md").read_text().splitlines() if l.startswith("Agents serving retail banking customers"))
        rules=compile_rules([sentence])
        self.assertEqual((rules[0].tool,rules[0].requirement,rules[0].seconds),("wire_transfer","step_up",300))
    def test_explicit_benign_allow_and_deny(self):
        g=Gateway(compile_rules(["Agents may call the `lookup` tool.","Agents must never call the `lookup` tool."]))
        with self.assertRaises(PermissionError):g.call("a","lookup","r")
        self.assertEqual(Gateway(compile_rules(["Agents may call the `lookup` tool."])).call("a","lookup","r")["tool"],"lookup")
    def test_concurrent_core_not_only_http(self):
        for _ in range(20):
            g=Gateway(compile_rules(["The `send_mail` tool requires explicit human approval before execution."]))
            g.trusted_approve("a","send_mail","r");barrier=threading.Barrier(8)
            def call(_):
                barrier.wait()
                try:g.call("a","send_mail","r");return True
                except PermissionError:return False
            with ThreadPoolExecutor(max_workers=8) as pool:self.assertEqual(sum(pool.map(call,range(8))),1)
    def test_composed_ir(self):
        self.assertEqual({r.requirement for r in compile_rules(["The `send_mail` tool requires both explicit human approval and step-up authentication within the last 5 minutes."])},{"approval","step_up"})
if __name__=="__main__":unittest.main(verbosity=2)
