import os
import http.server,threading,subprocess,json,urllib.parse,pathlib,sys
ROOT=pathlib.Path(__file__).resolve().parents[1]
PY=pathlib.Path(os.environ.get('SHELLY_FLEET_PY', ROOT.parent/'shelly-fleet')).resolve();RS=pathlib.Path(os.environ.get('SHELLY_FLEET_RUST_BIN', ROOT/'target/debug')).resolve()
class State:
 def __init__(self):self.updated=False
class Handler(http.server.BaseHTTPRequestHandler):
 def log_message(self,*a):pass
 def reply(self,o):
  raw=json.dumps(o,separators=(',',':')).encode();self.send_response(200);self.send_header('Content-Length',str(len(raw)));self.end_headers();self.wfile.write(raw)
 def do_GET(self):
  p=urllib.parse.urlsplit(self.path).path;s=self.server.state
  if p=='/shelly':return self.reply({'name':'Mock','id':'mock','model':'M','gen':2,'ver':'2.0.1' if s.updated else '2.0.0','app':'A','auth_en':False})
  if p=='/rpc/Shelly.CheckForUpdate':return self.reply({'has_update':False} if s.updated else {'stable':{'version':'2.0.1'}})
  if p=='/rpc/Shelly.Update':s.updated=True;return self.reply({})
  return self.reply({},404)
server=http.server.ThreadingHTTPServer(('127.0.0.1',0),Handler);server.state=State();t=threading.Thread(target=server.serve_forever,daemon=True);t.start();target=f'127.0.0.1:{server.server_port}'
args=[target,'--apply-update','--update-initial-wait','0','--update-poll-interval','.01','--update-wait-timeout','2']
a=subprocess.run([str(PY/'.venv/bin/python'),str(PY/'check-for-update.py'),*args],capture_output=True);server.state=State();b=subprocess.run([str(RS/'check-for-update'),*args],capture_output=True)
if (a.returncode,a.stdout,a.stderr)!=(b.returncode,b.stdout,b.stderr):
 print('PY',a.returncode,a.stdout.decode(),a.stderr.decode(),'RS',b.returncode,b.stdout.decode(),b.stderr.decode());sys.exit(1)
print('OK check-for-update apply, verification, and live firmware refresh')
server.shutdown();server.server_close();t.join()
