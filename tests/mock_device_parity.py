import os
import http.server, threading, subprocess, json, urllib.parse, sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
PY=Path(os.environ.get('SHELLY_FLEET_PY', ROOT.parent/'shelly-fleet')).resolve()
RUST=Path(os.environ.get('SHELLY_FLEET_RUST_BIN', ROOT/'target/debug')).resolve()
class State:
    def __init__(self):
        self.cloud=True; self.matter=True; self.modbus=True
        self.tz='America/New_York'; self.lat=40.0; self.lon=-74.0; self.sntp='pool.ntp.org'
class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self,*a): pass
    def reply(self,obj,status=200):
        raw=json.dumps(obj,separators=(',',':')).encode()
        self.send_response(status); self.send_header('Content-Type','application/json'); self.send_header('Content-Length',str(len(raw))); self.end_headers(); self.wfile.write(raw)
    def do_GET(self):
        u=urllib.parse.urlsplit(self.path); path=u.path; q=urllib.parse.parse_qs(u.query); s=self.server.state
        if path=='/shelly': return self.reply({'name':'Mock Device','id':'shellymock-123','model':'MOCK','gen':2,'ver':'2.0.0','app':'MockApp','auth_en':False})
        if path=='/rpc/Shelly.ListMethods': return self.reply({'methods':['Shelly.ListMethods','Shelly.ListTimezones','Shelly.GetStatus','Shelly.CheckForUpdate','WiFi.GetConfig','Cloud.GetConfig','Cloud.GetStatus','Cloud.SetConfig','Matter.GetConfig','Matter.GetStatus','Matter.SetConfig','Modbus.GetConfig','Modbus.GetStatus','Modbus.SetConfig','MQTT.GetConfig','MQTT.GetStatus','BLE.GetConfig','BLE.GetStatus','Script.List','Script.GetStatus','KVS.Get','Sys.GetConfig','Sys.SetConfig','Sys.GetStatus','Shelly.Reboot']})
        if path=='/rpc/Shelly.GetStatus': return self.reply({'sys':{'uptime':123},'wifi':{'sta_ip':'127.0.0.1'},'empty':{},'arr':[1,True]})
        if path=='/rpc/Shelly.CheckForUpdate': return self.reply({'stable':{'version':'2.0.1'}})
        if path=='/rpc/WiFi.GetConfig': return self.reply({'ap':{'enable':False},'sta':{'enable':True,'ssid':'Main, Net'},'sta1':{'enable':False,'ssid':''}})
        if path=='/rpc/Cloud.GetConfig': return self.reply({'enable':s.cloud,'server':'cloud.example:6022'})
        if path=='/rpc/Cloud.GetStatus': return self.reply({'enabled':s.cloud,'connected':s.cloud})
        if path=='/rpc/Cloud.SetConfig': s.cloud=False; return self.reply({'restart_required':False})
        if path=='/rpc/Matter.GetConfig': return self.reply({'enable':s.matter})
        if path=='/rpc/Matter.GetStatus': return self.reply({'enabled':s.matter,'commissionable':s.matter,'num_fabrics':1})
        if path=='/rpc/Matter.SetConfig': s.matter=False; return self.reply({'restart_required':False})
        if path=='/rpc/Modbus.GetConfig': return self.reply({'enable':s.modbus})
        if path=='/rpc/Modbus.GetStatus': return self.reply({'enabled':s.modbus})
        if path=='/rpc/Modbus.SetConfig': s.modbus=False; return self.reply({'restart_required':False})
        if path=='/rpc/MQTT.GetConfig': return self.reply({'enable':False,'server':None,'client_id':'mock','user':'u','topic_prefix':'prefix','ssl_ca':None,'use_client_cert':False,'rpc_ntf':True,'status_ntf':True,'enable_rpc':True,'enable_control':True})
        if path=='/rpc/MQTT.GetStatus': return self.reply({'connected':False})
        if path=='/rpc/BLE.GetConfig': return self.reply({'enable':True,'rpc':{'enable':True},'observer':{'enable':False}})
        if path=='/rpc/BLE.GetStatus': return self.reply({'addr':'AA:BB','flags':['scanning','advertising']})
        if path=='/rpc/Script.List': return self.reply({'scripts':[{'id':1,'name':'aioshelly_ble_integration','running':True}]})
        if path=='/rpc/KVS.Get': return self.reply({'value':True})
        if path=='/rpc/Sys.GetConfig': return self.reply({'location':{'tz':s.tz,'lat':s.lat,'lon':s.lon},'sntp':{'server':s.sntp}})
        if path=='/rpc/Sys.SetConfig':
            cfg=json.loads(q['config'][0]); loc=cfg.get('location',{})
            s.tz=loc.get('tz',s.tz); s.lat=loc.get('lat',s.lat); s.lon=loc.get('lon',s.lon); s.sntp=cfg.get('sntp',{}).get('server',s.sntp)
            return self.reply({'restart_required':False})
        if path=='/rpc/Sys.GetStatus': return self.reply({'uptime':123,'restart_required':False})
        if path=='/rpc/Shelly.ListTimezones':
            off=int(q.get('offset',['0'])[0]); vals=['America/New_York','Europe/London','UTC']
            return self.reply({'timezones':vals[off:off+2],'offset':off,'total':len(vals)})
        return self.reply({'message':'not found','code':-404},404)
class Server(http.server.ThreadingHTTPServer): pass

def run_one(script,extra):
    server=Server(('127.0.0.1',0),Handler); server.state=State(); thread=threading.Thread(target=server.serve_forever,daemon=True); thread.start()
    target=f'127.0.0.1:{server.server_port}'
    try:
        a=subprocess.run([str(PY/'.venv/bin/python'),str(PY/(script+'.py')),target,*extra],capture_output=True)
        server.state=State()
        b=subprocess.run([str(RUST/script),target,*extra],capture_output=True)
        if a.stdout!=b.stdout or a.stderr!=b.stderr or a.returncode!=b.returncode:
            print('\nMISMATCH',script,extra)
            print('PY rc',a.returncode,'OUT',a.stdout.decode(),'ERR',a.stderr.decode())
            print('RS rc',b.returncode,'OUT',b.stdout.decode(),'ERR',b.stderr.decode())
            return False
        print('OK',script,extra)
        return True
    finally:
        server.shutdown(); server.server_close(); thread.join()

cases=[
 ('get-status',[]),('check-for-update',[]),('wifi-report',[]),('cloud-report',[]),('cloud-report',['--status-enabled-only']),
 ('disable-cloud',[]),('matter-report',[]),('matter-report',['--status-enabled-only']),('disable-matter',[]),
 ('modbus-report',[]),('modbus-report',['--status-enabled-only']),('disable-modbus',[]),('mqtt-report',[]),('mqtt-report',['--status-disabled-only']),
 ('ble-report',[]),('ble-report',['--proxy-exception-key','is_ble_proxy']),('ble-report',['--non-compliant-only']),
 ('survey-methods',[]),('devices-by-methods-report',['Switch.Set']),('devices-by-methods-report',['wifi.getconfig']),
 ('update-time-settings',[]),('update-time-settings',['--tz','Europe/London','--lat','41','--sntp-server','time.example']),
 ('update-time-settings',['--list-timezones'])]
cases += [(name,['--verbose']) for name in (
 'get-status','wifi-report','cloud-report','matter-report','modbus-report',
 'mqtt-report','ble-report','update-time-settings')]
ok=True
for script,extra in cases:
    if not run_one(script,extra): ok=False
print('ALL MATCH' if ok else 'DIFFERENCES FOUND')
sys.exit(0 if ok else 1)
