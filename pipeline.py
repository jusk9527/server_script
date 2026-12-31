#!/usr/bin/env python3
"""Private, fail-closed Clash YAML aggregation and per-node Mihomo check."""
import argparse, collections, concurrent.futures as cf, datetime, hashlib, http.client, ipaddress, json, pathlib, re, secrets, socket, statistics, subprocess, tempfile, time, urllib.parse, urllib.request
import yaml
ALLOWED = set("name type server port udp tls skip-cert-verify cipher password uuid alterId network servername sni client-fingerprint fingerprint flow security reality-opts ws-opts grpc-opts http-opts h2-opts alpn plugin plugin-opts obfs obfs-password up down auth protocol protocol-param obfs-param reduce-rtt congestion-controller udp-relay-mode disable-sni ip-version username smux packet-encoding packet-addr xudp udp-over-tcp version headers".split())
TYPES = {'ss','ssr','vmess','vless','trojan','hysteria2','hysteria','tuic','anytls','http','socks5'}
BLOCKED_KEYS = {'dialer-proxy','interface-name','routing-mark','ca','ca-str','certificate','private-key','client-cert','client-key','path','proxy','url','ip','server-ip','dns','hosts','external-controller'}
# path is a legitimate ws/http path ONLY inside transport config; other arbitrary paths reject.
def is_global_ip(s):
    try: return ipaddress.ip_address(s).is_global
    except ValueError: return False
def valid_host(s):
    if not isinstance(s,str) or not s or len(s)>253: return False
    try: return ipaddress.ip_address(s).is_global
    except ValueError: pass
    s=s.rstrip('.')
    return bool(re.fullmatch(r'(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?',s)) and not s.lower().endswith(('.local','.internal','.localhost','.test','.invalid'))
def safe_tree(value, depth=0, path=()):
    if depth>8: return False
    if value is None or isinstance(value,(bool,int,float)): return True
    if isinstance(value,str): return len(value)<=4096 and '\x00' not in value
    if isinstance(value,list): return len(value)<=100 and all(safe_tree(x,depth+1,path) for x in value)
    if isinstance(value,dict):
        return len(value)<=100 and all(isinstance(k,str) and (k.lower() not in BLOCKED_KEYS or (k=='path' and path and path[-1] in ('ws-opts','http-opts','h2-opts'))) and safe_tree(v,depth+1,path+(k,)) for k,v in value.items())
    return False
def normalize(p):
    if not isinstance(p,dict): return None,'bad_shape'
    if not set(p)<=ALLOWED: return None,'unsupported_or_unsafe_field'
    if p.get('type') not in TYPES: return None,'unsupported_protocol'
    if not valid_host(p.get('server')): return None,'invalid_or_nonpublic_host'
    if not isinstance(p.get('port'),int) or isinstance(p.get('port'),bool) or not 1<=p['port']<=65535: return None,'invalid_port'
    if p.get('skip-cert-verify',False) is not False: return None,'certificate_verification_disabled'
    if not safe_tree(p): return None,'unsafe_structure'
    if p['type'] in ('ss','ssr','trojan','hysteria2','anytls') and not isinstance(p.get('password'),str): return None,'missing_credentials'
    if p['type'] in ('vmess','vless','tuic') and not isinstance(p.get('uuid'),str): return None,'missing_credentials'
    # Only a known parameter schema is kept; names are not identity fields.
    x={k:v for k,v in p.items() if k!='name'}
    x['server']=x['server'].lower().rstrip('.')
    x.pop('skip-cert-verify',None)
    try: raw=json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False)
    except (TypeError,ValueError): return None,'invalid_value'
    x['name']='node-'+hashlib.sha256(raw.encode()).hexdigest()[:20]
    return x,None
def parse_yaml(raw):
    if len(raw)>8*1024*1024: raise ValueError('size')
    # No alias expansion or arbitrary YAML tags.
    for t in yaml.scan(raw):
        if isinstance(t,(yaml.AliasToken,yaml.AnchorToken,yaml.TagToken)): raise ValueError('unsupported YAML alias or tag')
    doc=yaml.safe_load(raw)
    if not isinstance(doc,dict) or not isinstance(doc.get('proxies'),list): raise ValueError('missing proxies')
    if len(doc['proxies'])>20000: raise ValueError('too many nodes')
    return doc['proxies']
def fetch(src):
    u=urllib.parse.urlparse(src['url'])
    if u.scheme!='https' or u.hostname!='raw.githubusercontent.com' or u.username or u.password or u.query: raise ValueError('source must be approved raw github URL')
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self,*a,**k): return None
    op=urllib.request.build_opener(NoRedirect())
    req=urllib.request.Request(src['url'],headers={'User-Agent':'private-node-pool/1.0'})
    with op.open(req,timeout=20) as f: raw=f.read(8*1024*1024+1)
    return parse_yaml(raw)
def collect(sources):
    report={}; nodes={}; counts=collections.Counter()
    def read(s):
        try: return s['id'],fetch(s),None
        except Exception as e: return s['id'],[],type(e).__name__
    with cf.ThreadPoolExecutor(max_workers=8) as e:
        for ident,items,error in e.map(read,[s for s in sources if s.get('enabled') is True]):
            r={'raw':len(items),'valid':0,'new_unique':0,'duplicate':0,'rejected':{},'error':error}
            rr=collections.Counter();unknown=collections.Counter()
            # Only explicit schema-key labels are reported, never arbitrary source values or key text.
            diagnostic_keys={'tfo','mptcp','xhttp-opts','ech-opts','alter-id','realityOpts','server-name','tls-opts','udp-over-tcp-version','fast-open','multiplex','tag','group','id','delay','latency','speed','country','region','source','remark','remarks','test-url','hy2-opts','fingerprint'}
            for p in items:
                x,err=normalize(p)
                if err:
                    rr[err]+=1;counts[err]+=1
                    if err=='unsupported_or_unsafe_field' and isinstance(p,dict):
                        for k in set(p)-ALLOWED:unknown[k if k in diagnostic_keys else 'other_unknown_field']+=1
                    continue
                r['valid']+=1
                if x['name'] in nodes:r['duplicate']+=1;continue
                nodes[x['name']]=x;r['new_unique']+=1
            r['rejected']=dict(rr);r['unsupported_field_counts']=dict(unknown);report[ident]=r
    return list(nodes.values()),report,dict(counts)
def dns_public(n):
    try:
        infos=socket.getaddrinfo(n['server'],n['port'],type=socket.SOCK_STREAM)
        return bool(infos) and all(is_global_ip(x[4][0]) for x in infos)
    except OSError: return False
def write_yaml(p,doc): p.write_text(yaml.safe_dump(doc,allow_unicode=True,sort_keys=False),encoding='utf-8')
def core_config(nodes,port=None,secret=None):
    cfg={'allow-lan':False,'mode':'rule','log-level':'silent','ipv6':False,'proxies':nodes,'rules':['MATCH,REJECT']}
    if port: cfg.update({'external-controller':f'127.0.0.1:{port}','secret':secret})
    return cfg
def validate_config(core,doc,work):
    p=work/'config.yaml';write_yaml(p,doc)
    r=subprocess.run([core,'-d',str(work),'-f',str(p),'-t'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=30)
    return r.returncode==0
def core_valid(core,nodes,work):
    return validate_config(core,core_config(nodes),work)
def valid_batches(core,nodes,work):
    if not nodes:return [],0
    if core_valid(core,nodes,work):return nodes,0
    if len(nodes)==1:return [],1
    mid=len(nodes)//2
    a,x=valid_batches(core,nodes[:mid],work);b,y=valid_batches(core,nodes[mid:],work)
    return a+b,x+y
def get_json(url,secret,timeout=4):
    req=urllib.request.Request(url,headers={'Authorization':'Bearer '+secret})
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req,timeout=timeout) as f:return json.load(f)
def check(core,nodes,work,workers,timeout,max_delay,urls,collect_details=False):
    if not nodes:return [],{},0
    # One local HTTP listener per outbound, no group switching and no DIRECT fallback.
    # Verify status independently: some core delay API versions report latency even on non-204.
    sockets=[]
    try:
        for _ in range(len(nodes)+1):
            s=socket.socket();s.bind(('127.0.0.1',0));sockets.append(s)
        ports=[s.getsockname()[1] for s in sockets]
    finally:
        for s in sockets:s.close()
    port=ports[0];token=secrets.token_hex(24);base=f'http://127.0.0.1:{port}'
    cfg=core_config(nodes,port,token)
    cfg['listeners']=[{'name':f'in-{i}','type':'mixed','listen':'127.0.0.1','port':lp,'udp':False,'proxy':n['name']} for i,(n,lp) in enumerate(zip(nodes,ports[1:]))]
    p=work/'config.yaml';write_yaml(p,cfg)
    proc=subprocess.Popen([core,'-d',str(work),'-f',str(p)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    try:
        for _ in range(100):
            try:get_json(base+'/version',token,1);break
            except Exception:
                if proc.poll() is not None:raise RuntimeError('mihomo exited before startup')
                time.sleep(.1)
        else: raise RuntimeError('controller not ready')
        # API can come up before mixed listeners are bound; do not classify startup races as node failures.
        pending=set(ports[1:])
        deadline=time.monotonic()+5
        while pending and time.monotonic()<deadline:
            for lp in list(pending):
                try:
                    with socket.create_connection(('127.0.0.1',lp),timeout=.1):pass
                    pending.remove(lp)
                except OSError:pass
            if pending:time.sleep(.05)
        if pending:raise RuntimeError(f'{len(pending)} local node listeners not ready')
        def test(pair):
            n,lp=pair;delays=[]
            for url in urls:
                u=urllib.parse.urlparse(url)
                start=time.monotonic()
                conn=None
                try:
                    if u.scheme=='https':
                        conn=http.client.HTTPSConnection('127.0.0.1',lp,timeout=timeout/1000)
                        conn.set_tunnel(u.hostname,u.port or 443)
                        path=u.path or '/'
                        if u.query:path+='?'+u.query
                    elif u.scheme=='http': # only controlled integration fixture calls this
                        conn=http.client.HTTPConnection('127.0.0.1',lp,timeout=timeout/1000)
                        path=url
                    else:return n,None,'bad_test_url'
                    conn.request('GET',path,headers={'Host':u.netloc,'User-Agent':'private-node-pool/1.0','Connection':'close','Cache-Control':'no-cache'})
                    resp=conn.getresponse()
                    d=round((time.monotonic()-start)*1000)
                    if resp.status!=204 or resp.read(1)!=b'':return n,None,'unexpected_http_status_or_body'
                    if d>max_delay:return n,None,'latency_limit'
                    delays.append(d)
                except Exception as ex:return n,None,type(ex).__name__
                finally:
                    if conn:conn.close()
            return n,delays,None
        passed=[];latencies=[];failures=collections.Counter()
        with cf.ThreadPoolExecutor(max_workers=workers) as e:
            for n,ds,err in e.map(test,zip(nodes,ports[1:])):
                if ds:passed.append((statistics.median(ds),n));latencies.extend(ds)
                else:failures[err]+=1
        passed.sort(key=lambda x:x[0])
        stats={'median_ms':statistics.median(latencies) if latencies else None,'max_ms':max(latencies) if latencies else None,'failure_reasons':dict(failures)}
        if collect_details:
            stats['_latencies']=latencies
            stats['_node_medians']=[d for d,_ in passed]
        return [n for _,n in passed],stats,len(nodes)-len(passed)
    finally:
        proc.terminate()
        try:proc.wait(timeout=5)
        except subprocess.TimeoutExpired:proc.kill();proc.wait()
def check_batched(core,nodes,work,workers,timeout,max_delay,urls,batch_size=512):
    """Use bounded batches to avoid thousands of simultaneous local listeners."""
    if batch_size<1 or batch_size>1024:raise ValueError('invalid batch size')
    latencies=[];passed=[];failures=collections.Counter();failed=0
    total=(len(nodes)+batch_size-1)//batch_size
    for i in range(0,len(nodes),batch_size):
        batch=nodes[i:i+batch_size]
        good,stats,bad=check(core,batch,work,workers,timeout,max_delay,urls,collect_details=True)
        passed.extend(zip(stats['_node_medians'],good));latencies.extend(stats['_latencies'])
        failures.update(stats['failure_reasons']);failed+=bad
        print(f'Batch {i//batch_size+1}/{total}: tested={len(batch)} passed={len(good)} cumulative_passed={len(passed)}',flush=True)
    passed.sort(key=lambda x:x[0])
    return [n for _,n in passed],{'median_ms':statistics.median(latencies) if latencies else None,'max_ms':max(latencies) if latencies else None,'failure_reasons':dict(failures)},failed

def export_verified(core,good,work,out):
    if not good:raise ValueError('empty verified node set')
    names=[n['name'] for n in good]
    if len(names)!=len(set(names)):raise ValueError('duplicate node name')
    full={'mixed-port':7890,'allow-lan':True,'bind-address':'*','lan-allowed-ips':['127.0.0.0/8','10.0.0.0/8','172.16.0.0/12','192.168.0.0/16','::1/128'],'mode':'rule','log-level':'warning','proxies':good,'proxy-groups':[{'name':'Validated','type':'select','proxies':names}],'rules':['MATCH,Validated']}
    # Validate the *actual* full subscription, including groups and routing.
    if not validate_config(core,full,work):raise RuntimeError('generated Clash configuration failed core test')
    for name,doc in [('provider.yaml',{'proxies':good}),('clash.yaml',full)]:
        temp=out/(name+'.tmp');write_yaml(temp,doc);temp.replace(out/name)
def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('--sources',default='sources.yaml');ap.add_argument('--output',default='out')
    ap.add_argument('--core',default='mihomo');ap.add_argument('--workers',type=int,default=24);ap.add_argument('--timeout',type=int,default=4500);ap.add_argument('--max-delay',type=int,default=2000)
    ap.add_argument('--max-nodes',type=int,default=0,help='Trial cap; untested nodes never exported')
    ap.add_argument('--batch-size',type=int,default=512)
    ap.add_argument('--static-only',action='store_true',help='Do not contact proxies; report only, no subscription')
    args=ap.parse_args();out=pathlib.Path(args.output);out.mkdir(parents=True,exist_ok=True)
    if not 1<=args.batch_size<=1024:ap.error('batch-size must be 1..1024')
    sources=yaml.safe_load(pathlib.Path(args.sources).read_text())['sources']
    nodes,src,rejected=collect(sources)
    report={'generated_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),'sources':src,'total_raw':sum(x['raw'] for x in src.values()),'static_rejected':rejected,'unique':len(nodes),'duplicate':sum(x['duplicate'] for x in src.values()),'mode':'static_only' if args.static_only else 'live','verified':False,'published':0}
    def save_report(): (out/'health.json').write_text(json.dumps(report,indent=2,ensure_ascii=False));print(json.dumps(report,ensure_ascii=False),flush=True)
    if args.static_only:save_report();return
    if not nodes:save_report();raise SystemExit('No candidates; no subscription published')
    core=str(pathlib.Path(args.core).resolve()) if '/' in args.core else args.core
    with cf.ThreadPoolExecutor(max_workers=32) as e:
        candidates=[n for n,ok in zip(nodes,e.map(dns_public,nodes)) if ok]
    report['dns_rejected']=len(nodes)-len(candidates);report['not_tested_due_to_cap']=max(0,len(candidates)-args.max_nodes) if args.max_nodes else 0
    if args.max_nodes:candidates=candidates[:args.max_nodes]
    with tempfile.TemporaryDirectory() as d:
        work=pathlib.Path(d)
        valid=[];invalid=0
        for i in range(0,len(candidates),args.batch_size):
            v,bad=valid_batches(core,candidates[i:i+args.batch_size],work);valid.extend(v);invalid+=bad
        report['core_invalid']=invalid;report['tested']=len(valid)
        urls=['https://cp.cloudflare.com/generate_204','https://www.gstatic.com/generate_204','https://cp.cloudflare.com/generate_204']
        good,stats,failed=check_batched(core,valid,work,args.workers,args.timeout,args.max_delay,urls,args.batch_size)
        report.update({'health_failed':failed,'passed':len(good),'delay':stats,'probe_count_required':len(urls),'verified':True})
        if good:
            export_verified(core,good,work,out)
            report['published']=len(good)
        save_report()
        if not good:raise SystemExit('No nodes passed validation; no subscription published')
if __name__=='__main__':main()
