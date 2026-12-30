#!/usr/bin/env python3
"""Discover public GitHub repositories that advertise shared Clash/Mihomo YAML.
Only produces candidate metadata and static counts, never publishes credentials or automatically enables sources.
"""
import argparse, collections, concurrent.futures as cf, datetime as dt, json, os, pathlib, re, time, urllib.error, urllib.parse, urllib.request
from pipeline import fetch,normalize
QUERIES=[
 'clash "free nodes" in:description',
 'clash "免费节点" in:description',
 'mihomo "订阅" in:description',
 'clash subscription "auto update" in:description',
 'topic:clash topic:free-nodes',
 'clash 节点订阅 in:name,description',
]
SHARE=re.compile(r'免费|分享|节点|订阅|free.{0,30}(?:node|proxy|subscription)|subscription|proxy.?pool',re.I)
FORMAT=re.compile(r'clash|mihomo|proxy|proxies|provider|sub|node|config|all',re.I)
EXCLUDE=re.compile(r'(^|/)(?:\.github|tests?|examples?|docs?|rules?|rule[-_]?providers?|templates?|assets|src|vendor)(/|$)',re.I)
PREFERRED={'clash.yaml':100,'clash.yml':100,'mihomo.yaml':100,'mihomo.yml':100,'sub.yaml':95,'subscribe.yaml':95,'subscription.yaml':95,'provider.yaml':85,'proxies.yaml':85,'all.yaml':80,'config.yaml':50}
class RateLimit(Exception): pass
def api(path,params=None,token=None):
    url='https://api.github.com'+path
    if params:url+='?'+urllib.parse.urlencode(params)
    headers={'User-Agent':'private-node-pool-discovery/1.0','Accept':'application/vnd.github+json','X-GitHub-Api-Version':'2022-11-28'}
    if token:headers['Authorization']='Bearer '+token
    req=urllib.request.Request(url,headers=headers)
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self,*a,**k):return None
    try:
        with urllib.request.build_opener(NoRedirect()).open(req,timeout=20) as r:
            d=json.load(r);return d
    except urllib.error.HTTPError as e:
        if e.code==429 or (e.code==403 and e.headers.get('X-RateLimit-Remaining')=='0'):raise RateLimit('GitHub API rate limit')
        raise
def path_score(p):
    low=p.lower()
    if EXCLUDE.search(low) or not low.endswith(('.yaml','.yml')):return -1
    base=low.rsplit('/',1)[-1]
    if 'rule' in base or 'example' in base or not FORMAT.search(base):return -1
    return PREFERRED.get(base,60 if 'clash' in base or 'mihomo' in base else 25)-low.count('/')*5
def raw_url(repo,branch,path):
    return 'https://raw.githubusercontent.com/'+ '/'.join(urllib.parse.quote(x,safe='') for x in repo.split('/')+[branch]+path.split('/'))
def inspect_repo(repo,known,token,max_files):
    ident=repo['repo'];branch=repo['default_branch']
    try:
        data=api('/repos/'+ident+'/git/trees/'+urllib.parse.quote(branch,safe=''),{'recursive':1},token)
        ranked=sorted(((path_score(x['path']),x) for x in data.get('tree',[]) if x.get('type')=='blob' and 0<x.get('size',0)<=8*1024*1024),key=lambda x:(-x[0],x[1]['path']))
        choices=[x for score,x in ranked if score>=0][:max_files];results=[]
        for x in choices:
            path=x['path'];u=raw_url(ident,branch,path)
            try:
                nodes=fetch({'url':u})
                fingerprints=set();reject=0;reasons=collections.Counter()
                for p in nodes:
                    n,err=normalize(p)
                    if n:fingerprints.add(n['name'])
                    else:reject+=1;reasons[err]+=1
                if nodes:
                    results.append({'path':path,'url':u,'bytes':x['size'],'git_blob_sha':x['sha'],'raw_nodes':len(nodes),'static_unique':len(fingerprints),'static_rejected':reject,'rejection_reasons':dict(reasons),'already_enabled':u in known,'review_state':'pending_source_review','_fingerprints':sorted(fingerprints)})
            except Exception:continue
        return {**repo,'tree_truncated':bool(data.get('truncated')),'files':results,'inspected':True}
    except RateLimit: return {**repo,'files':[],'inspected':False,'error':'rate_limit'}
    except Exception as ex:return {**repo,'files':[],'inspected':False,'error':type(ex).__name__}
def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('--registry',default='sources.yaml')
    ap.add_argument('--output',default='discovery.json')
    ap.add_argument('--days',type=int,default=90);ap.add_argument('--per-query',type=int,default=30);ap.add_argument('--max-repos',type=int,default=20);ap.add_argument('--max-files',type=int,default=2)
    ap.add_argument('--previous',help='Optional previous output for rotating inspection of unreviewed repos')
    args=ap.parse_args()
    import yaml
    known={s['url'] for s in yaml.safe_load(pathlib.Path(args.registry).read_text())['sources'] if s.get('enabled')}
    prev={}
    if args.previous and pathlib.Path(args.previous).exists():
        prev={x['repo']:x for x in json.loads(pathlib.Path(args.previous).read_text()).get('repositories',[])}
    token=os.environ.get('GITHUB_TOKEN') or os.environ.get('GH_TOKEN')
    cutoff=(dt.datetime.now(dt.timezone.utc)-dt.timedelta(days=args.days)).date().isoformat()
    found={};qstats=[]
    for q in QUERIES:
        query=q+f' archived:false fork:false pushed:>={cutoff}'
        try:
            d=api('/search/repositories',{'q':query,'sort':'updated','order':'desc','per_page':min(args.per_query,100)},token)
        except RateLimit:
            qstats.append({'query':q,'error':'rate_limit'});break
        except Exception as e:qstats.append({'query':q,'error':type(e).__name__});continue
        qstats.append({'query':q,'search_total':d.get('total_count'),'returned':len(d.get('items',[]))})
        for r in d.get('items',[]):
            if r.get('private') or r.get('archived') or r.get('disabled') or r.get('fork'):continue
            if not SHARE.search((r.get('description') or '')+' '+r.get('name','')):continue
            ident=r['full_name']
            if not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+',ident):continue
            if ident not in found:
                found[ident]={'repo':ident,'url':r['html_url'],'pushed_at':r['pushed_at'],'stars':r['stargazers_count'],'default_branch':r['default_branch'],'license':(r.get('license') or {}).get('spdx_id'),'query_hits':[]}
            found[ident]['query_hits'].append(q)
        time.sleep(.7)
    # Rank relevant recent repos, rotate previously inspected ones when repeating discovery.
    ranked=sorted(found.values(),key=lambda r:(bool(prev.get(r['repo'],{}).get('inspected')), -len(r['query_hits']), -r['stars'],r['repo']))
    inspected=[]
    # Sequential tree API requests; stop rather than try to evade rate limits.
    for r in ranked[:max(0,min(args.max_repos,40))]:
        x=inspect_repo(r,known,token,max(1,min(args.max_files,4)));x['inspected_at']=dt.datetime.now(dt.timezone.utc).isoformat();inspected.append(x)
        print(f"inspect {len(inspected)}/{min(args.max_repos,40)}: {r['repo']} files={len(x['files'])}",flush=True)
        if x.get('error')=='rate_limit':break
    inspected_map={x['repo']:x for x in inspected}
    all_fingerprints=set();file_hashes=set();unique_files=0;valid_files=0;raw_total=0
    for r in inspected:
        for f in r['files']:
            valid_files+=1;raw_total+=f['raw_nodes']
            if f['git_blob_sha'] not in file_hashes:unique_files+=1;file_hashes.add(f['git_blob_sha'])
            fps=set(f.pop('_fingerprints'));f['new_unique_in_discovery']=len(fps-all_fingerprints);all_fingerprints|=fps
    repos=[]
    for r in ranked:
        if r['repo'] in inspected_map:repos.append({**inspected_map[r['repo']],'inspected_this_run':True})
        elif prev.get(r['repo'],{}).get('inspected'):
            # Preserve old evidence to rotate discovery, but never count it as a fresh test.
            old=prev[r['repo']]
            repos.append({**r,'files':old.get('files',[]),'inspected':True,'inspected_this_run':False,'inspected_at':old.get('inspected_at'),'stale':True})
        else:repos.append({**r,'files':[],'inspected':False,'inspected_this_run':False})

    totals={'repositories_found':len(found),'repositories_inspected':sum(x['inspected'] for x in inspected),'repositories_with_valid_yaml':sum(bool(x['files']) for x in inspected),'valid_yaml_files':valid_files,'distinct_file_blobs':unique_files,'raw_nodes':raw_total,'static_unique_nodes':len(all_fingerprints),'new_candidate_files_not_enabled':sum(not f['already_enabled'] for r in inspected for f in r['files']),'enabled_new_sources':0}
    files=[f for r in inspected for f in r['files']]
    totals['static_rejected']=sum(f['static_rejected'] for f in files)
    totals['deduplicated_after_static']=totals['raw_nodes']-totals['static_rejected']-totals['static_unique_nodes']
    totals['new_candidate_files_nonempty_after_static']=sum(bool(f['static_unique']) and not f['already_enabled'] for f in files)
    report={'generated_at':dt.datetime.now(dt.timezone.utc).isoformat(),'queries':qstats,'totals':totals,'repositories':repos,'note':'Candidates only; public visibility does not prove authorization, and static parse does not prove reachability.'}
    pathlib.Path(args.output).write_text(json.dumps(report,ensure_ascii=False,indent=2),encoding='utf-8')
    print(json.dumps(totals,ensure_ascii=False))
if __name__=='__main__':main()
