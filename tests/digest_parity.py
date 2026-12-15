import os
import http.server, threading, subprocess, json, hashlib, urllib.parse, re, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
PY = Path(os.environ.get('SHELLY_FLEET_PY', ROOT.parent / 'shelly-fleet')).resolve()
RS = Path(os.environ.get('SHELLY_FLEET_RUST_BIN', ROOT / 'target/debug')).resolve()
# Synthetic loopback fixture credential, not a device password.
FIXTURE_PASSWORD = 'mock-digest-password'
ALG=sys.argv[1] if len(sys.argv)>1 else 'SHA-256'
def H(v): return (hashlib.sha256 if ALG=='SHA-256' else hashlib.md5)(v.encode()).hexdigest()
class Handler(http.server.BaseHTTPRequestHandler):
 def log_message(self,*a): pass
 def reply(self,obj,status=200,headers={}):
  raw=json.dumps(obj,separators=(',',':')).encode(); self.send_response(status)
  for k,v in headers.items(): self.send_header(k,v)
  self.send_header('Content-Type','application/json'); self.send_header('Content-Length',str(len(raw))); self.end_headers(); self.wfile.write(raw)
 def do_GET(self):
  auth=self.headers.get('Authorization')
  if not auth:
   return self.reply({'message':'auth required'},401,{'WWW-Authenticate':f'Digest realm="mock-realm", qop="auth", nonce="abc123", opaque="xyz", algorithm={ALG}'})
  fields={k:a or b for k,a,b in re.findall(r'(\w+)=(?:"([^"]*)"|([^, ]+))',auth)}
  assert fields['username']=='admin',fields
  uri=fields['uri']; ha1=H(f'admin:mock-realm:{FIXTURE_PASSWORD}'); ha2=H('GET:'+uri)
  expected=H(f"{ha1}:{fields['nonce']}:{fields['nc']}:{fields['cnonce']}:auth:{ha2}")
  if fields['response']!=expected: return self.reply({'message':'bad digest','expected':expected,'fields':fields},403)
  path=urllib.parse.urlsplit(self.path).path
  if path=='/shelly': return self.reply({'name':'Secure Mock','id':'shellysecure-123','model':'MOCK','gen':2,'ver':'2.0.0','app':'MockApp','auth_en':True})
  if path=='/rpc/Shelly.ListMethods': return self.reply({'methods':['Shelly.ListMethods','WiFi.GetConfig']})
  if path=='/rpc/WiFi.GetConfig': return self.reply({'ap':{'enable':True},'sta':{'enable':True,'ssid':'SecureNet'},'sta1':{'enable':False,'ssid':''}})
  return self.reply({},404)
server=http.server.ThreadingHTTPServer(('127.0.0.1',0),Handler); t=threading.Thread(target=server.serve_forever,daemon=True);t.start()
target=f'127.0.0.1:{server.server_port}'
a=subprocess.run([str(PY/'.venv/bin/python'),str(PY/'wifi-report.py'),target,'--password',FIXTURE_PASSWORD],capture_output=True)
if ALG=='MD5':
 rejected=subprocess.run([str(RS/'wifi-report'),target,'--password',FIXTURE_PASSWORD],capture_output=True)
 assert rejected.returncode!=0 and b'weak MD5' in rejected.stderr,rejected
rs_extra=['--allow-legacy-md5-digest'] if ALG=='MD5' else []
b=subprocess.run([str(RS/'wifi-report'),target,'--password',FIXTURE_PASSWORD,*rs_extra],capture_output=True)
print('ALG',ALG,'PY',a.returncode,a.stdout.decode(),a.stderr.decode(),'RS',b.returncode,b.stdout.decode(),b.stderr.decode(),sep='\n')
server.shutdown();server.server_close();t.join()
if a.stdout!=b.stdout or a.stderr!=b.stderr or a.returncode!=b.returncode: sys.exit(1)
