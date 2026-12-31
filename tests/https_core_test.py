"""Local controlled HTTPS integration through real Mihomo. No public addresses contacted."""
import http.server,os,pathlib,select,socket,socketserver,ssl,subprocess,sys,tempfile,threading,time
from pipeline import check,check_batched,export_verified
import yaml
class HTTPS204(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        time.sleep(self.server.delay)
        self.send_response(self.server.status)
        self.send_header('Content-Length','0')
        self.end_headers()
    def log_message(self,*a):pass
class Tunnel(socketserver.StreamRequestHandler):
    def handle(self):
        line=self.rfile.readline(8192)
        if not line.startswith(b'CONNECT probe.test:443 '):return
        while True:
            h=self.rfile.readline(8192)
            if h in (b'\r\n',b'\n',b''):break
        try:s=socket.create_connection(('127.0.0.1',self.server.target),timeout=2)
        except OSError:return
        with s:
            self.wfile.write(b'HTTP/1.1 200 Connection established\r\n\r\n')
            self.wfile.flush()
            clients=[self.connection,s]
            while True:
                rs,_,_=select.select(clients,[],[],8)
                if not rs:return
                for ready in rs:
                    data=ready.recv(65536)
                    if not data:return
                    other=s if ready is self.connection else self.connection
                    try:other.sendall(data)
                    except OSError:return
class Proxy(socketserver.ThreadingTCPServer):
    allow_reuse_address=True;daemon_threads=True
def openssl(*args):
    subprocess.run(['openssl',*args],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
def run(core):
    with tempfile.TemporaryDirectory() as td:
        work=pathlib.Path(td)
        ca=work/'ca.pem';cak=work/'ca.key'
        openssl('req','-x509','-newkey','rsa:2048','-nodes','-keyout',str(cak),'-out',str(ca),'-days','1','-subj','/CN=Local Probe Test CA','-addext','basicConstraints=critical,CA:TRUE')
        def cert(host,label):
            key=work/(label+'.key');csr=work/(label+'.csr');crt=work/(label+'.pem');ext=work/(label+'.ext')
            ext.write_text('subjectAltName=DNS:'+host+'\nextendedKeyUsage=serverAuth\n')
            openssl('req','-newkey','rsa:2048','-nodes','-keyout',str(key),'-out',str(csr),'-subj','/CN='+host)
            openssl('x509','-req','-in',str(csr),'-CA',str(ca),'-CAkey',str(cak),'-CAcreateserial','-out',str(crt),'-days','1','-extfile',str(ext))
            return crt,key
        good=cert('probe.test','valid');wrong=cert('wrong.test','wrong')
        servers=[];nodes=[]
        def node(name,certpair,status,delay):
            h=http.server.ThreadingHTTPServer(('127.0.0.1',0),HTTPS204)
            h.status=status;h.delay=delay
            c=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);c.load_cert_chain(*map(str,certpair));h.socket=c.wrap_socket(h.socket,server_side=True)
            pr=Proxy(('127.0.0.1',0),Tunnel);pr.target=h.server_port
            for s in (h,pr):threading.Thread(target=s.serve_forever,daemon=True).start();servers.append(s)
            nodes.append({'name':name,'type':'http','server':'127.0.0.1','port':pr.server_address[1]})
        node('good',good,204,.03)
        node('bad-status',good,403,.03)
        node('bad-cert',wrong,204,.03)
        node('too-slow',good,204,1.2)
        # Keep an unavailable port reserved so the verifier cannot reuse it as a listener.
        dead=socket.socket();dead.bind(('127.0.0.1',0));p=dead.getsockname()[1]
        nodes.append({'name':'closed-port','type':'http','server':'127.0.0.1','port':p})
        old=os.environ.get('SSL_CERT_FILE');os.environ['SSL_CERT_FILE']=str(ca)
        try:
            results=check(core,nodes,work,5,2200,750,['https://probe.test/generate_204']*3)
            passed,stats,failed=results
            print('Actual TLS fixture:', {'passed':[n['name'] for n in passed],'failed':failed,**stats})
            assert [n['name'] for n in passed]==['good'] and failed==4,results
            def assert_rejections(report):
                reasons=dict(report['failure_reasons'])
                for reason in ('SSLCertVerificationError','unexpected_http_status_or_body','latency_limit'):
                    assert reasons.pop(reason,0)==1,report
                # A closed upstream can surface as a timeout, refused connection, or EOF.
                # Require exactly one network failure; never treat these as successful probes.
                network_errors={'TimeoutError','OSError','ConnectionRefusedError','ConnectionResetError','ConnectionAbortedError','BrokenPipeError','RemoteDisconnected','SSLEOFError','BadStatusLine'}
                assert sum(reasons.values())==1 and set(reasons)<=network_errors,report
            assert_rejections(stats)
            batch_good,batch_stats,batch_failed=check_batched(core,nodes,work,5,2200,750,['https://probe.test/generate_204']*3,batch_size=3)
            assert [n['name'] for n in batch_good]==['good'] and batch_failed==4
            print('Batched TLS fixture:', {'passed':[n['name'] for n in batch_good],'failed':batch_failed,**batch_stats})
            assert_rejections(batch_stats)
            assert batch_stats['median_ms'] is not None and batch_stats['max_ms']<=750
            # Production acceptance boundary: a 2.4s HTTPS response qualifies, a 5.6s response does not.
            node('within-5s',good,204,2.4)
            node('beyond-5s',good,204,5.6)
            limit_good,limit_stats,limit_failed=check(core,nodes[-2:],work,2,5200,5000,['https://probe.test/generate_204']*3)
            print('5000ms TLS fixture:', {'passed':[n['name'] for n in limit_good],'failed':limit_failed,**limit_stats})
            assert [n['name'] for n in limit_good]==['within-5s'] and limit_failed==1,limit_stats
            assert 2000<limit_stats['max_ms']<=5000,limit_stats
            assert sum(limit_stats['failure_reasons'].values())==1 and set(limit_stats['failure_reasons'])<= {'TimeoutError','latency_limit'},limit_stats
            out=work/'output';out.mkdir();export_verified(core,passed,work,out)
            for name in ('clash.yaml','provider.yaml'):
                cfg=yaml.safe_load((out/name).read_text())
                assert [n['name'] for n in cfg['proxies']]==['good']
            assert yaml.safe_load((out/'clash.yaml').read_text())['proxy-groups'][0]['proxies']==['good']
            print('PASS: HTTPS, TLS identity, HTTP status, latency, unavailable-node rejection and final exported YAML')
        finally:
            if old is None:os.environ.pop('SSL_CERT_FILE',None)
            else:os.environ['SSL_CERT_FILE']=old
            dead.close()
            for s in servers:s.shutdown();s.server_close()
if __name__=='__main__':run(sys.argv[1] if len(sys.argv)>1 else 'mihomo')
