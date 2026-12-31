import unittest,re
from reference_sync import safe_name,select_names,make_provider,config
from pipeline import normalize
class ReferenceTests(unittest.TestCase):
    def test_select_exact_unique_labels(self):
        a={'name':'US (A)+ 1','type':'ss','server':'8.8.8.8','port':443,'password':'synthetic-private','cipher':'aes-128-gcm'}
        b={**a,'name':'US (A)+ 2','port':444}
        c={**a,'name':'duplicate','port':445}
        d={**a,'name':'duplicate','port':446}
        e={**a,'name':'synthetic-private','port':447}
        nodes=[a,b,c,d,e];wanted={normalize(n)[0]['name'] for n in nodes}
        sel=select_names(nodes,wanted,set())
        self.assertEqual([name for name,_ in sel],['US (A)+ 1','US (A)+ 2'])
        spec,expected=make_provider({'id':'fixture','sha':'a'*40,'cdn':'https://cdn.jsdelivr.net/gh/example/public@'+'a'*40+'/nodes.yaml'},sel)
        self.assertTrue(re.fullmatch(spec['filter'],a['name']))
        self.assertFalse(re.fullmatch(spec['filter'],'US AB 1'))
        self.assertEqual(len(expected),2)
        self.assertNotIn('synthetic-private',str(spec))
        self.assertEqual(config({'fixture':spec})['mixed-port'],7890)
    def test_unsafe_name(self):
        self.assertFalse(safe_name('https://example.test',{}))
        self.assertFalse(safe_name('password:abc',{}))
        self.assertFalse(safe_name('a'*32,{}))
if __name__=='__main__':unittest.main()
