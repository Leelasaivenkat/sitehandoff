import json,subprocess,sys,tempfile,unittest
from pathlib import Path
BASE=Path(__file__).resolve().parents[1]
class CLITests(unittest.TestCase):
    def setUp(self):self.tmp=tempfile.TemporaryDirectory();self.output=Path(self.tmp.name)
    def tearDown(self):self.tmp.cleanup()
    def run_cli(self,*args):return subprocess.run([sys.executable,'-m','sitehandoff',*map(str,args)],cwd=BASE,capture_output=True,text=True)
    def test_broken_and_ready_workflow(self):
        old=self.output/'broken.json';new=self.output/'ready.json';receipt=self.output/'receipt.json'
        a=self.run_cli('scan','examples/broken','--out',old);self.assertEqual(a.returncode,2,a.stderr);self.assertNotIn('demo-secret',a.stdout)
        b=self.run_cli('scan','examples/ready','--out',new);self.assertEqual(b.returncode,0,b.stderr)
        r=json.loads(new.read_text());self.assertEqual(r['blockers'],0);self.assertGreater(r['warnings'],0)
        c=self.run_cli('compare',old,new);self.assertEqual(c.returncode,0,c.stderr);self.assertIn('resolved',c.stdout)
        args=['receipt','examples/ready',new,'--reviewer','Demo reviewer','--out',receipt]
        for f in r['findings']:args+=['--ack',f['id']]
        self.assertEqual(self.run_cli(*args).returncode,0);self.assertEqual(json.loads(receipt.read_text())['source_digest'],r['source_digest'])
        self.assertEqual(self.run_cli(*args).returncode,1)
    def test_no_output_inside_export(self):
        r=self.run_cli('scan','examples/ready','--out','examples/ready/unsafe.json');self.assertEqual(r.returncode,1);self.assertFalse((BASE/'examples/ready/unsafe.json').exists())
    def test_display_filter_keeps_full_report(self):
        out=self.output/'report.json';r=self.run_cli('scan','examples/broken','--severity','blocker','--out',out);self.assertEqual(r.returncode,2);self.assertNotIn('WARNING DESCRIPTION_MISSING',r.stdout);self.assertGreater(json.loads(out.read_text())['warnings'],0)
    def test_input_missing(self):self.assertEqual(self.run_cli('scan','no-such-folder').returncode,1)
if __name__=='__main__':unittest.main()
