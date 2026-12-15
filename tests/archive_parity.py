import os
import http.server, threading, subprocess, json, urllib.parse, base64, io, zipfile, tempfile, pathlib, sys
ROOT=pathlib.Path(__file__).resolve().parents[1]
PY=pathlib.Path(os.environ.get('SHELLY_FLEET_PY', ROOT.parent/'shelly-fleet')).resolve(); RS=pathlib.Path(os.environ.get('SHELLY_FLEET_RUST_BIN', ROOT/'target/debug')).resolve()
buf=io.BytesIO()
with zipfile.ZipFile(buf,'w',zipfile.ZIP_DEFLATED) as z:
 z.writestr('manifest.json',json.dumps({'device_name':'Mock Device','model':'MOCK','app_name':'MockApp','fw_ver':'2.0.0','encrypt':False}))
 z.writestr('config.json','{}')
ZIP=buf.getvalue()
class State:
 def __init__(self): self.rebooted=False; self.restored=False; self.created=False; self.uploaded=b''
class Handler(http.server.BaseHTTPRequestHandler):
 def log_message(self,*a): pass
 def reply(self,obj,status=200):
  raw=json.dumps(obj,separators=(',',':')).encode();self.send_response(status);self.send_header('Content-Type','application/json');self.send_header('Content-Length',str(len(raw)));self.end_headers();self.wfile.write(raw)
 def do_GET(self):
  u=urllib.parse.urlsplit(self.path);p=u.path;q=urllib.parse.parse_qs(u.query);s=self.server.state
  if p=='/shelly': return self.reply({'name':'Mock Device','id':'shellymock-123','model':'MOCK','gen':2,'ver':'2.0.0','app':'MockApp','auth_en':False,'provision':'complete'})
  if p=='/rpc/Shelly.ListMethods': return self.reply({'methods':['Shelly.ListMethods','Sys.CreateBackup','Sys.DownloadBackup','Sys.UploadBackup','Sys.RestoreBackup','Shelly.Reboot','Sys.GetStatus','Sys.GetConfig']})
  if p=='/rpc/Sys.GetStatus': return self.reply({'uptime':1 if s.rebooted or s.restored else 100,'restart_required':False,'backup':{'created':123,'href':'/backup'} if s.rebooted else {}})
  if p=='/rpc/Sys.CreateBackup': s.created=True; return self.reply({'key':'archive-key'} if q.get('encrypt')==['true'] else {})
  if p=='/rpc/Shelly.Reboot': s.rebooted=True; return self.reply({})
  if p=='/rpc/Sys.DownloadBackup':
   off=int(q['offset'][0]);n=int(q['len'][0]);chunk=ZIP[off:off+n];return self.reply({'data':base64.b64encode(chunk).decode(),'left':len(ZIP)-off-len(chunk)})
  if p=='/rpc/Sys.GetConfig': return self.reply({'device':{'name':'Mock Device'}})
  return self.reply({'message':'not found'},404)
 def do_POST(self):
  n=int(self.headers.get('Content-Length','0'));body=json.loads(self.rfile.read(n));p=urllib.parse.urlsplit(self.path).path;s=self.server.state
  if p=='/rpc/Sys.UploadBackup':
   off=body['offset'];raw=base64.b64decode(body['data']);assert off==len(s.uploaded),(off,len(s.uploaded));s.uploaded+=raw
   return self.reply({'manifest':{'device_name':'Mock Device','model':'MOCK','app_name':'MockApp','fw_ver':'2.0.0','encrypt':False}} if body['final'] else {})
  if p=='/rpc/Sys.RestoreBackup': assert s.uploaded==ZIP;s.restored=True;return self.reply({})
  return self.reply({},404)
class Server(http.server.ThreadingHTTPServer):pass

def run_backup():
 server=Server(('127.0.0.1',0),Handler);server.state=State();t=threading.Thread(target=server.serve_forever,daemon=True);t.start();target=f'127.0.0.1:{server.server_port}'
 with tempfile.TemporaryDirectory() as a,tempfile.TemporaryDirectory() as b:
  args=[target,'--encrypt','--reboot-initial-wait','0','--reboot-poll-interval','.01','--chunk-size','17']
  pa=subprocess.run([str(PY/'.venv/bin/python'),str(PY/'backup-device.py'),args[0],a,*args[1:]],capture_output=True)
  server.state=State()
  pb=subprocess.run([str(RS/'backup-device'),args[0],b,*args[1:]],capture_output=True)
  za=list(pathlib.Path(a).glob('*.zip'));zb=list(pathlib.Path(b).glob('*.zip'))
  assert pa.returncode==0,(pa.stdout,pa.stderr);assert pb.returncode==0,(pb.stdout,pb.stderr)
  assert za[0].read_bytes()==zb[0].read_bytes()==ZIP
  assert za[0].with_name(za[0].name+'.key').read_text()==zb[0].with_name(zb[0].name+'.key').read_text()=='archive-key\n'
  assert za[0].name.split('_',1)[1]==zb[0].name.split('_',1)[1],(za,zb)
  print('OK backup-device encrypted chunked archive and key')
 server.shutdown();server.server_close();t.join()

def run_restore():
 server=Server(('127.0.0.1',0),Handler);server.state=State();t=threading.Thread(target=server.serve_forever,daemon=True);t.start();target=f'127.0.0.1:{server.server_port}'
 with tempfile.TemporaryDirectory() as d:
  z=pathlib.Path(d)/'backup.zip';z.write_bytes(ZIP)
  args=[target,str(z),'--reboot-initial-wait','0','--reboot-poll-interval','.01','--chunk-size','17']
  a=subprocess.run([str(PY/'.venv/bin/python'),str(PY/'restore-device.py'),*args],capture_output=True)
  server.state=State()
  b=subprocess.run([str(RS/'restore-device'),*args],capture_output=True)
  if (a.returncode,a.stdout,a.stderr)!=(b.returncode,b.stdout,b.stderr):
   print('PY',a.returncode,a.stdout.decode(),a.stderr.decode());print('RS',b.returncode,b.stdout.decode(),b.stderr.decode());raise AssertionError('restore mismatch')
  print('OK restore-device chunked upload, manifest verification, and polling')
 server.shutdown();server.server_close();t.join()
run_backup();run_restore()
