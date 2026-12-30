import datetime, json, pathlib, tempfile, unittest, sys
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from publish import make_bundle
class PublisherTest(unittest.TestCase):
    def test_fresh_pair(self):
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d)
            h={'generated_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),'verified':True,'mode':'live','probe_count_required':3,'published':1,'passed':1}
            (p/'health.json').write_text(json.dumps(h))
            (p/'clash.yaml').write_text('proxies:\n- name: fixture\n')
            (p/'provider.yaml').write_text('proxies:\n- name: fixture\n')
            self.assertEqual(make_bundle(p)['count'],1)
            (p/'provider.yaml').write_text('proxies: []\n')
            with self.assertRaises(ValueError):make_bundle(p)
            h['verified']=False
            (p/'health.json').write_text(json.dumps(h))
            with self.assertRaises(ValueError):make_bundle(p)
