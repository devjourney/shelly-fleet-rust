import os
import http.server,threading,subprocess,json,urllib.parse,pathlib,sys
ROOT=pathlib.Path(__file__).resolve().parents[1]
PY=pathlib.Path(os.environ.get('SHELLY_FLEET_PY', ROOT.parent/'shelly-fleet')).resolve();RS=pathlib.Path(os.environ.get('SHELLY_FLEET_RUST_BIN', ROOT/'target/debug')).resolve()
class State:
 def __init__(self):self.enabled=True;self.rebooted=False
class Handler(http.server.BaseHTTPRequestHandler):
 def log_message(self,*a):pass
 def reply(self,o):
  raw=json.dumps(o,separators=(',',':')).encode();self.send_response(200);self.send_header('Content-Length',str(len(raw)));self.end_headers();self.wfile.write(raw)
 def do_GET(self):
  p=urllib.parse.urlsplit(self.path).path;s=self.server.state;comp=self.server.comp
  if p=='/shelly':return self.reply({'name':'Mock','id':'mock','model':'M','gen':2,'ver':'2.0.0','app':'A','auth_en':False})
  if p=='/rpc/Shelly.ListMethods':return self.reply({'methods':['Shelly.ListMethods',comp+'.GetConfig',comp+'.SetConfig','Sys.GetStatus','Shelly.Reboot']})
  if p==f'/rpc/{comp}.GetConfig':return self.reply({'enable':s.enabled})
  if p==f'/rpc/{comp}.SetConfig':s.enabled=False;return self.reply({'restart_required':True})
  if p=='/rpc/Sys.GetStatus':return self.reply({'uptime':1 if s.rebooted else 100,'restart_required':False})
  if p=='/rpc/Shelly.Reboot':s.rebooted=True;return self.reply({})
  return self.reply({},404)
for comp,script in [('Cloud','disable-cloud'),('Modbus','disable-modbus')]:
 server=http.server.ThreadingHTTPServer(('127.0.0.1',0),Handler);server.state=State();server.comp=comp;t=threading.Thread(target=server.serve_forever,daemon=True);t.start();target=f'127.0.0.1:{server.server_port}'
 args=[target,'--reboot-initial-wait','0','--reboot-poll-interval','.01','--reboot-wait-timeout','2']
 a=subprocess.run([str(PY/'.venv/bin/python'),str(PY/(script+'.py')),*args],capture_output=True)
 server.state=State()
 b=subprocess.run([str(RS/script),*args],capture_output=True)
 if (a.returncode,a.stdout,a.stderr)!=(b.returncode,b.stdout,b.stderr):
  print('MISMATCH',script,'PY',a.returncode,a.stdout.decode(),a.stderr.decode(),'RS',b.returncode,b.stdout.decode(),b.stderr.decode());sys.exit(1)
 print('OK',script,'reboot and uptime polling')
 server.shutdown();server.server_close();t.join()
