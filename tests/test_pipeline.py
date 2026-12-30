import unittest
from pipeline import normalize,parse_yaml
class Cleaning(unittest.TestCase):
    def setUp(self): self.p={'name':'x','type':'ss','server':'8.8.8.8','port':443,'cipher':'aes-128-gcm','password':'test'}
    def test_same_identity(self):
        a,_=normalize(self.p);b,_=normalize(dict(self.p,name='other'));self.assertEqual(a,b)
    def test_distinct_credential(self):
        a,_=normalize(self.p);b,_=normalize(dict(self.p,password='another'));self.assertNotEqual(a['name'],b['name'])
    def test_loopback(self): self.assertIsNone(normalize(dict(self.p,server='127.0.0.1'))[0])
    def test_invalid_cert(self): self.assertIsNone(normalize(dict(self.p,**{'skip-cert-verify':True}))[0])
    def test_dialer(self): self.assertIsNone(normalize(dict(self.p,**{'dialer-proxy':'DIRECT'}))[0])
    def test_invalid_port(self): self.assertIsNone(normalize(dict(self.p,port=65536))[0])
    def test_unsafe_yaml(self):
        with self.assertRaises(ValueError): parse_yaml(b'proxies: &a [*a]')
    def test_only_proxies(self): self.assertEqual(parse_yaml(b'external-controller: 0.0.0.0:9090\nproxies: []'),[])
if __name__=='__main__':unittest.main()
