"""Publish only a freshly verified pair to a private HTTPS subscription endpoint."""
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import sys
import time
import urllib.parse
import urllib.request
import urllib.error
import yaml

def make_bundle(out):
    out=Path(out)
    h=json.loads((out/'health.json').read_text())
    t=dt.datetime.fromisoformat(h['generated_at'])
    age=(dt.datetime.now(dt.timezone.utc)-t).total_seconds()
    n=h.get('published')
    if not (h.get('verified') is True and h.get('mode')=='live' and h.get('probe_count_required')==3
            and type(n) is int and n>0 and h.get('passed')==n and -60<=age<=900):
        raise ValueError('health report missing fresh successful verification')
    full=(out/'clash.yaml').read_bytes().decode('utf-8')
    provider=(out/'provider.yaml').read_bytes().decode('utf-8')
    a=yaml.safe_load(full); b=yaml.safe_load(provider)
    if not isinstance(a,dict) or not isinstance(b,dict) or not isinstance(a.get('proxies'),list) or len(a['proxies'])!=n or a['proxies']!=b.get('proxies'):
        raise ValueError('subscription node count or contents mismatch')
    digest=hashlib.sha256((full+'\0'+provider).encode()).hexdigest()
    return {'generated_at':h['generated_at'],'count':n,'clash':full,'provider':provider,'digest':digest}

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):
        return None

def publish(bundle,endpoint,write_token,read_token):
    u=urllib.parse.urlsplit(endpoint)
    if u.scheme!='https' or not u.hostname or u.username or u.password or u.query or u.fragment:
        raise ValueError('endpoint must be a fixed HTTPS URL without credentials or query')
    if min(len(write_token),len(read_token))<32 or write_token==read_token:
        raise ValueError('two distinct strong tokens required')
    payload=json.dumps(bundle,ensure_ascii=False,separators=(',',':')).encode()
    if len(payload)>900000:raise ValueError('bundle exceeds KV size cap')
    opener=urllib.request.build_opener(NoRedirect())
    req=urllib.request.Request(endpoint,data=payload,headers={'Authorization':'Bearer '+write_token,'Content-Type':'application/json'},method='POST')
    with opener.open(req,timeout=20) as f:
        status=json.load(f)
    if status.get('digest')!=bundle['digest'] or status.get('count')!=bundle['count']:
        raise RuntimeError('upload receipt mismatch')
    for fmt in ('clash','provider'):
        url=endpoint+'?'+urllib.parse.urlencode({'token':read_token,'format':fmt})
        for attempt in range(5):
            try:
                with opener.open(urllib.request.Request(url,headers={'Cache-Control':'no-cache'}),timeout=20) as f:
                    if f.headers.get('X-Subscription-Digest')==bundle['digest'] and f.read(900001)==bundle[fmt].encode():
                        break
            except (OSError,urllib.error.URLError):
                pass
            if attempt!=4:time.sleep(18)
        else:raise RuntimeError('download did not match published bytes')
    print('Verified both online YAML responses; nodes='+str(bundle['count']))

if __name__=='__main__':
    try:
        publish(make_bundle(sys.argv[1] if len(sys.argv)>1 else 'out'),os.environ['SUB_ENDPOINT'],os.environ['SUB_WRITE_TOKEN'],os.environ['SUB_READ_TOKEN'])
    except Exception as ex:
        # No URLs, tokens or subscription body in CI logs.
        print('Publication failed: '+type(ex).__name__,file=sys.stderr)
        sys.exit(1)
