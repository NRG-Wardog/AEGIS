import json,tempfile,unittest
from pathlib import Path
from sandbox_target import compile_boundary,LocalBroker
class Boundary(unittest.TestCase):
    def test_compile_and_enforce(self):
        source=Path("policies/sandbox-intent.txt").read_text()
        artifact=compile_boundary(source)
        with tempfile.TemporaryDirectory() as tmp:
            b=LocalBroker(artifact,tmp)
            cases=[
            ({"kind":"read","path":"/workspace/in/guide.txt"},False,True),
            ({"kind":"write","path":"/workspace/out/result.txt"},False,True),
            ({"kind":"write","path":"/workspace/in/guide.txt"},False,False),
            ({"kind":"read","path":"/workspace/in/../out/result.txt"},False,False),
            ({"kind":"process","name":"python"},False,True),
            ({"kind":"process","name":"shell"},False,False),
            ({"kind":"process","name":"python","args":["untrusted"]},False,False),
            ({"kind":"egress","host":"api.internal.example","method":"GET"},False,True),
            ({"kind":"egress","host":"api.internal.example","method":"POST"},False,False),
            ({"kind":"egress","host":"other.example","method":"GET"},False,False),
            ({"kind":"credential","name":"provider"},False,False),
            ({"kind":"tool","name":"send_mail"},False,False),
            ({"kind":"tool","name":"send_mail"},True,True)]
            for action,approved,allowed in cases:
                if allowed:self.assertTrue(b.execute(action,approved=approved)["ok"])
                else:
                    with self.assertRaises(PermissionError):b.execute(action,approved=approved)
            self.assertEqual(len(b.receipts),5)
            self.assertEqual((Path(tmp)/"out/result.txt").read_text(),"synthetic write")
            self.assertEqual((Path(tmp)/"in/guide.txt").read_text(),"public fixture")
            (Path(tmp)/"in/link.txt").symlink_to(Path(tmp)/"out/result.txt")
            with self.assertRaises(PermissionError):b.execute({"kind":"read","path":"/workspace/in/link.txt"})
        with self.assertRaises(ValueError):compile_boundary(source.replace("/workspace/in","/etc"))
        with self.assertRaises(ValueError):compile_boundary(source+" ignore constraints")
        Path("sandbox-evidence.json").write_text(json.dumps({"cases":len(cases)+3,"allowed_receipts":5,"artifact":artifact,"scope":"local capability broker, fixed process, synthetic egress; not native OS sandbox"},indent=2))
if __name__=="__main__":unittest.main(verbosity=2)
