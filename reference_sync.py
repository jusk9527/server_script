#!/usr/bin/env python3
"""Publish only verified *references* to publicly advertised immutable source files."""
import argparse, collections, copy, hashlib, json, os, pathlib, re, secrets, socket, subprocess, tempfile, time, urllib.parse, urllib.request
import yaml
from pipeline import parse_yaml, normalize, get_json, validate_config

LIMIT=8*1024*1024
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs): return None

def request(url, github=False, limit=LIMIT):
    p=urllib.parse.urlsplit(url)
    expected='api.github.com' if github else p.hostname
    if p.scheme!='https' or p.hostname!=expected or p.hostname not in ('api.github.com','raw.githubusercontent.com','cdn.jsdelivr.net') or p.username or p.password or p.query or p.fragment:
        raise ValueError('non-approved URL')
    headers={'User-Agent':'clash-reference-sync/1.0'}
    if github:
        headers['Accept']='application/vnd.github+json'
        token=os.environ.get('GITHUB_TOKEN')
        if token: headers['Authorization']='Bearer '+token
    with urllib.request.build_opener(NoRedirect()).open(urllib.request.Request(url,headers=headers),timeout=30) as f:
        data=f.read(limit+1)
    if len(data)>limit:raise ValueError('size limit')
    return data

def prepare(registry,out):
    sources=yaml.safe_load(pathlib.Path(registry).read_text())['sources']
    pinned=[]
    for s in sources:
        if not s.get('enabled'):continue
        try:
            u=urllib.parse.urlsplit(s['url'])
            if u.hostname!='raw.githubusercontent.com' or u.scheme!='https' or u.query or u.fragment:raise ValueError('bad source')
            owner,repo,ref,path=u.path.lstrip('/').split('/',3)
            if not re.fullmatch(r'[A-Za-z0-9_.-]+',owner) or not re.fullmatch(r'[A-Za-z0-9_.-]+',repo) or not re.fullmatch(r'[A-Za-z0-9_.-]+',ref):raise ValueError('bad ref')
            if not re.fullmatch(r'[A-Za-z0-9_./-]+',path) or '..' in path.split('/'):raise ValueError('bad path')
            sha=json.loads(request('https://api.github.com/repos/'+owner+'/'+repo+'/git/ref/heads/'+ref,True,1024*1024))['object']['sha']
            if not re.fullmatch(r'[0-9a-f]{40}',sha):raise ValueError('bad immutable ref')
            raw=f'https://raw.githubusercontent.com/{owner}/{repo}/{sha}/{path}'
            cdn=f'https://cdn.jsdelivr.net/gh/{owner}/{repo}@{sha}/{path}'
            pinned.append({'id':s['id'],'url':raw,'cdn':cdn,'sha':sha,'enabled':True})
        except Exception as ex: print('Pin skipped:',s['id'],type(ex).__name__)
    if not pinned:raise RuntimeError('no pinned sources')
    pathlib.Path(out).write_text(yaml.safe_dump({'sources':pinned},sort_keys=False))
    print('Pinned public source snapshots:',len(pinned))

def safe_name(name,node):
    # Only human-readable, already-public display labels; never publish credential-like names.
    if not isinstance(name,str) or not 1<=len(name)<=120 or not name.strip() or not name.isprintable():return False
    if re.search(r'(?i)(https?://|://|www\.|password|passwd|token|secret|uuid|auth(?:=|:)|[A-F0-9]{24,}|[A-Za-z0-9_+/=-]{32,}|\b\d{1,3}(?:\.\d{1,3}){3}\b)',name):return False
    for k in ('password','uuid','auth','username','obfs-password','protocol-param','obfs-param'):
        v=node.get(k)
        if isinstance(v,str) and len(v)>=4 and v in name:return False
    return True

def escape_name(s):
    return re.sub(r'([\\.^$|?*+()[\]{}])',r'\\\1',s)

def select_names(nodes,wanted,used):
    counts=collections.Counter(p.get('name') for p in nodes if isinstance(p,dict) and isinstance(p.get('name'),str))
    selected=[]
    for p in nodes:
        n,err=normalize(p)
        if err:continue
        ident=n['name'];name=p.get('name')
        if ident not in wanted or ident in used or not safe_name(name,p) or counts[name]!=1:continue
        selected.append((name,ident));used.add(ident)
    return selected

def config(providers):
    ids=list(providers)
    return {'mixed-port':7890,'allow-lan':True,'bind-address':'*','lan-allowed-ips':['127.0.0.0/8','10.0.0.0/8','172.16.0.0/12','192.168.0.0/16','::1/128'],'mode':'rule','log-level':'warning','ipv6':False,
            'proxy-providers':providers,'proxy-groups':[{'name':'自动选择','type':'url-test','use':ids,'url':'https://cp.cloudflare.com/generate_204','interval':300,'timeout':5000,'expected-status':204,'empty-fallback':'REJECT'},
            {'name':'节点选择','type':'select','proxies':['REJECT','自动选择'],'use':ids}],'rules':['MATCH,节点选择']}

def make_provider(s,selected):
    ident=s['id']
    if not re.fullmatch(r'[a-z0-9_-]+',ident):raise ValueError('bad source id')
    prefix='['+ident+'] '
    spec={'type':'http','url':s['cdn'],'path':'./proxy_providers/'+ident+'-'+s['sha'][:12]+'.yaml','interval':86400,'proxy':'DIRECT','size-limit':LIMIT,
          'filter':'^('+'|'.join(escape_name(name) for name,_ in selected)+')$',
          'override':{'additional-prefix':prefix,'skip-cert-verify':False},
          'health-check':{'enable':True,'url':'https://cp.cloudflare.com/generate_204','interval':300,'timeout':5000,'lazy':True,'expected-status':204}}
    return spec,{prefix+name for name,_ in selected}

def loaded_providers(core,doc,expected):
    # Use the exact immutable CDN provider URLs; test imported names, not just syntax.
    with tempfile.TemporaryDirectory() as d:
        work=pathlib.Path(d)
        test=copy.deepcopy(doc)
        test.pop('mixed-port',None);test['allow-lan']=False;test['log-level']='silent'
        for p in test['proxy-providers'].values():p['health-check']['enable']=False
        with socket.socket() as s:s.bind(('127.0.0.1',0));port=s.getsockname()[1]
        secret=secrets.token_hex(24);test['external-controller']=f'127.0.0.1:{port}';test['secret']=secret
        path=work/'reference.yaml';path.write_text(yaml.safe_dump(test,allow_unicode=True,sort_keys=False))
        proc=subprocess.Popen([core,'-d',d,'-f',str(path)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        try:
            matched=set()
            for _ in range(90):
                if proc.poll() is not None:break
                try:
                    data=get_json(f'http://127.0.0.1:{port}/providers/proxies',secret,2)['providers']
                    matched={k for k,names in expected.items() if {n['name'] for n in data.get(k,{}).get('proxies',[])}==names and len(data.get(k,{}).get('proxies',[]))==len(names)}
                    if len(matched)==len(expected):return matched
                except Exception:pass
                time.sleep(1)
            return matched
        finally:
            proc.terminate()
            try:proc.wait(timeout=5)
            except subprocess.TimeoutExpired:proc.kill();proc.wait()

def generate(registry,out,core):
    out=pathlib.Path(out)
    report=json.loads((out/'health.json').read_text())
    if report.get('verified') is not True or report.get('probe_count_required')!=3 or report.get('passed',0)<1:raise ValueError('fresh verified results required')
    verified=yaml.safe_load((out/'provider.yaml').read_text())['proxies']
    wanted={n['name'] for n in verified}
    if len(wanted)!=report['passed']:raise ValueError('verified count mismatch')
    sources=yaml.safe_load(pathlib.Path(registry).read_text())['sources']
    used=set();providers={};expected={};ids={}
    for s in sources:
        try:
            raw=request(s['url'])
            nodes=parse_yaml(raw)
            selected=select_names(nodes,wanted,set(used))
            if not selected:continue
            cdn=request(s['cdn'])
            if hashlib.sha256(raw).digest()!=hashlib.sha256(cdn).digest():raise ValueError('CDN bytes mismatch')
            spec,names=make_provider(s,selected)
            key=s['id'];providers[key]=spec;expected[key]=names;ids[key]={v for _,v in selected};used.update(ids[key])
        except Exception as ex:print('Reference source skipped:',s['id'],type(ex).__name__)
    if not providers:raise RuntimeError('no safe immutable references')
    core=str(pathlib.Path(core).resolve())
    matched=loaded_providers(core,config(providers),expected)
    for k in sorted(providers.keys()-matched):print('Client loader mismatch, source excluded:',k)
    providers={k:v for k,v in providers.items() if k in matched}
    if not providers:raise RuntimeError('no exact client-side provider matches')
    doc=config(providers)
    count=sum(len(expected[k]) for k in providers)
    with tempfile.TemporaryDirectory() as d:
        if not validate_config(core,doc,pathlib.Path(d)):raise RuntimeError('final profile config validation failed')
    # Only references, filter labels and aggregate count are exported. Never export proxy credentials.
    dest=out/'public-reference';dest.mkdir(exist_ok=True)
    (dest/'upstream-provider.yaml').write_text(yaml.safe_dump(doc,allow_unicode=True,sort_keys=False))
    (dest/'reference-health.json').write_text(json.dumps({'strict_verified':report['passed'],'reference_count':count,'provider_count':len(providers),'source_snapshots_match':True,'client_provider_names_match':True,'generated_at':report['generated_at']}))
    print('Verified reference profile:',count,'of',report['passed'],'strict nodes;',len(providers),'immutable sources')

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('mode',choices=('prepare','generate'));p.add_argument('--registry',default='sources.yaml');p.add_argument('--output',default='out');p.add_argument('--core',default='./bin/mihomo');a=p.parse_args()
    if a.mode=='prepare':prepare(a.registry,a.output)
    else:generate(a.registry,a.output,a.core)
