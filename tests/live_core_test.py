"""Controlled integration test (no public proxy traffic). Run from project root."""
import pathlib,tempfile,threading,time,socketserver,sys
from pipeline import check
class Tunnel(socketserver.StreamRequestHandler):
 def handle(self):
  first=self.rfile.readline()
  if not first.startswith(b'CONNECT '):return
  while self.rfile.readline() not in (b'\r\n',b'\n',b''):pass
  self.wfile.write(b'HTTP/1.1 200 Connection established\r\n\r\n');self.wfile.flush()
  line=self.rfile.readline()
  if not line:return
  while self.rfile.readline() not in (b'\r\n',b'\n',b''):pass
  time.sleep(.07)
  code=self.server.response
  self.wfile.write(f'HTTP/1.1 {code}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n'.encode());self.wfile.flush()
class Server(socketserver.ThreadingTCPServer):allow_reuse_address=True;daemon_threads=True
servers=[Server(('127.0.0.1',0),Tunnel) for _ in range(2)]
for s,status in zip(servers,['204 No Content','403 Forbidden']):
 s.response=status;threading.Thread(target=s.serve_forever,daemon=True).start()
nodes=[{'name':'good' if i==0 else 'bad','type':'http','server':'127.0.0.1','port':s.server_address[1]} for i,s in enumerate(servers)]
try:
 with tempfile.TemporaryDirectory() as d:
  result=check(sys.argv[1] if len(sys.argv)>1 else 'mihomo',nodes,pathlib.Path(d),2,1500,1500,['http://example.com/generate_204']*3)
  print('Controlled Mihomo integration test:',len(result[0]),'passed;',result[2],'failed;',result[1])
  assert [n['name'] for n in result[0]]==['good'] and result[2]==1,result
finally:
 for s in servers:s.shutdown();s.server_close()
