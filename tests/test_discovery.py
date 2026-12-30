import unittest
from discover_sources import path_score,raw_url
class Discover(unittest.TestCase):
    def test_priority(self):
        self.assertGreater(path_score('clash.yaml'),path_score('config.yaml'))
        self.assertGreater(path_score('mihomo.yaml'),path_score('output/mihomo.yaml'))
    def test_excluded(self):
        for p in ['.github/workflows/clash.yaml','docs/example-clash.yml','rules/proxies.yaml','clash-rules.yaml','README.md','tests/clash.yml']:
            self.assertEqual(path_score(p),-1,p)
    def test_raw_path(self):
        self.assertEqual(raw_url('owner/repo','main','output/Clash 节点.yaml'),'https://raw.githubusercontent.com/owner/repo/main/output/Clash%20%E8%8A%82%E7%82%B9.yaml')
if __name__=='__main__':unittest.main()
