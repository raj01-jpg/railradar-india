import os,re,time,secrets,hashlib,base64
from datetime import timedelta
from datetime import datetime,timezone
from flask import Flask,request,jsonify,session,Response
from werkzeug.security import generate_password_hash,check_password_hash
from cryptography.fernet import Fernet
import requests
from sqlalchemy import create_engine,text

app=Flask(__name__)
secret=os.getenv('SECRET_KEY','')
if len(secret)<32: raise RuntimeError('Set SECRET_KEY to a random string of at least 32 characters.')
app.secret_key=secret
app.config.update(SESSION_COOKIE_HTTPONLY=True,SESSION_COOKIE_SAMESITE='Lax',SESSION_COOKIE_SECURE=os.getenv('PUBLIC_HTTPS')=='1',PERMANENT_SESSION_LIFETIME=timedelta(hours=8),MAX_CONTENT_LENGTH=8192)
url=os.getenv('DATABASE_URL','sqlite:///railradar.db').replace('postgres://','postgresql+psycopg://',1).replace('postgresql://','postgresql+psycopg://',1)
engine=create_engine(url,pool_pre_ping=True)
fernet=Fernet(base64.urlsafe_b64encode(hashlib.sha256(secret.encode()+b'rail-key').digest()))
with engine.begin() as db:
 db.execute(text('CREATE TABLE IF NOT EXISTS users (mobile VARCHAR(20) PRIMARY KEY, name VARCHAR(100) NOT NULL, city VARCHAR(100), email VARCHAR(150), password_hash TEXT NOT NULL, verified INTEGER NOT NULL DEFAULT 0, api_key TEXT, created_at VARCHAR(40))'))
 db.execute(text('CREATE TABLE IF NOT EXISTS login_limits (identity VARCHAR(180) PRIMARY KEY, attempts INTEGER NOT NULL, window_start BIGINT NOT NULL)'))

def rate(identity,limit=8,window=900):
 now=int(time.time())
 with engine.begin() as db:
  row=db.execute(text('SELECT attempts,window_start FROM login_limits WHERE identity=:i'),{'i':identity}).first()
  if row and now-row[1]<window:
   if row[0]>=limit:return False
   db.execute(text('UPDATE login_limits SET attempts=attempts+1 WHERE identity=:i'),{'i':identity})
  elif row:
   db.execute(text('UPDATE login_limits SET attempts=1,window_start=:t WHERE identity=:i'),{'i':identity,'t':now})
  else:
   db.execute(text('INSERT INTO login_limits(identity,attempts,window_start) VALUES(:i,1,:t)'),{'i':identity,'t':now})
 return True

def err(msg,status=400):return jsonify(error=msg),status
def mobile(v):
 v=str(v or '').strip();return '+91'+v if re.fullmatch(r'[6-9]\d{9}',v) else None
def csrf():return session.get('csrf') and secrets.compare_digest(request.headers.get('X-CSRF-Token',''),session['csrf'])
def body():return request.get_json(silent=True) or {}
def user():
 m=session.get('mobile')
 if not m:return None
 with engine.connect() as db:
  row=db.execute(text('SELECT mobile,name,city,email,api_key FROM users WHERE mobile=:m AND verified=1'),{'m':m}).mappings().first()
 return dict(row) if row else None

@app.get('/api/me')
def me():
 session.setdefault('csrf',secrets.token_urlsafe(32));u=user()
 return jsonify(csrf=session['csrf'],user={k:v for k,v in u.items() if k!='api_key'} if u else None,has_key=bool(u and u['api_key']))
@app.post('/api/register')
def register():
 if not csrf():return err('Refresh the page and retry.',403)
 d=body();m=mobile(d.get('mobile'));name=str(d.get('name','')).strip();pwd=str(d.get('password',''));city=str(d.get('city','')).strip();email=str(d.get('email','')).strip()
 if not m or not 2<=len(name)<=100 or not 12<=len(pwd)<=128 or len(city)>100 or len(email)>150:return err('Check your name, mobile and password (12+ characters).')
 if email and not re.fullmatch(r'[^@\s]+@[^@\s]+\.[^@\s]+',email):return err('Invalid email.')
 if not rate('register:'+str(request.remote_addr),8,3600):return err('Too many registrations. Try later.',429)
 try:
  with engine.begin() as db:
   db.execute(text('INSERT INTO users(mobile,name,city,email,password_hash,verified,created_at) VALUES(:m,:n,:c,:e,:p,1,:t)'),{'m':m,'n':name,'c':city,'e':email,'p':generate_password_hash(pwd),'t':datetime.now(timezone.utc).isoformat()})
 except Exception:return err('Unable to create account. The mobile number may already be registered.',409)
 session.clear();session['mobile']=m;session['csrf']=secrets.token_urlsafe(32);session.permanent=True
 return jsonify(ok=True,csrf=session['csrf'],message='Account created successfully. Mobile ownership has not been verified.')
@app.post('/api/login')
def login():
 if not csrf():return err('Refresh and retry.',403)
 d=body();m=mobile(d.get('mobile'))
 if not m:return err('Invalid mobile number.')
 if not rate('login:'+m+':'+str(request.remote_addr),8,900):return err('Too many login attempts.',429)
 with engine.connect() as db:r=db.execute(text('SELECT password_hash FROM users WHERE mobile=:m AND verified=1'),{'m':m}).first()
 if not r or not check_password_hash(r[0],str(d.get('password',''))):return err('Incorrect mobile or password.',401)
 session.clear();session['mobile']=m;session['csrf']=secrets.token_urlsafe(32);session.permanent=True
 return jsonify(ok=True,csrf=session['csrf'])
@app.post('/api/logout')
def logout():
 if not csrf():return err('Refresh and retry.',403)
 session.clear();return jsonify(ok=True)
@app.post('/api/key')
def key():
 if not csrf() or not user():return err('Log in and refresh.',403)
 k=str(body().get('key','')).strip()
 if not re.fullmatch(r'[A-Za-z0-9_-]{24,180}',k):return err('Invalid API key format.')
 with engine.begin() as db:db.execute(text('UPDATE users SET api_key=:k WHERE mobile=:m'),{'k':fernet.encrypt(k.encode()).decode(),'m':session['mobile']})
 return jsonify(ok=True)
@app.get('/api/stations')
def stations():
 q=request.args.get('q','').strip()
 if not 1<=len(q)<=80:return err('Enter a station name.')
 return railway('/stations/search',{'q':q,'limit':8})
@app.get('/api/board')
def board():
 c=request.args.get('station','').upper()
 if not re.fullmatch(r'[A-Z0-9]{1,6}',c):return err('Invalid station code.')
 return railway(f'/stations/{c}/live',{'window_hours':8})
@app.get('/api/train')
def train():
 n=request.args.get('number','').upper();d=request.args.get('date','')
 if not re.fullmatch(r'[A-Z0-9]{4,6}',n):return err('Invalid train number.')
 try:datetime.strptime(d,'%Y-%m-%d')
 except ValueError:return err('Invalid date.')
 return railway(f'/trains/{n}/live',{'date':d})
def railway(path,params):
 u=user();k=os.getenv('RAILCORE_KEY','')
 if u and u['api_key']:
  try:k=fernet.decrypt(u['api_key'].encode()).decode()
  except Exception:return err('Saved API key cannot be decrypted.',500)
 if not k:return err('Add a RailCore key under Settings.',503)
 try:
  r=requests.get('https://ir.railcore.tech/v1'+path,params=params,headers={'X-RailCore-Key':k},timeout=20);j=r.json()
  if not r.ok:return err('RailCore request failed: '+str((j.get('error') or {}).get('message','Check API permissions.')),502)
  return jsonify(data=j.get('data',{}))
 except Exception:return err('Railway API unavailable.',502)

HTML='''<!doctype html><html><head><meta name="viewport" content="width=device-width,initial-scale=1"><title>RailRadar India</title><style>body{font:16px system-ui;background:#edf3fb;color:#182d4a;margin:0}header{background:#1648a6;color:white;padding:22px}main{max-width:900px;margin:auto;padding:18px}.card{background:white;border-radius:16px;padding:20px;margin:14px 0;box-shadow:0 4px 20px #183c6920}input,button{padding:12px;border-radius:9px;border:1px solid #a9bedb;font:inherit;margin:5px 0;max-width:100%;box-sizing:border-box}button{background:#215bd4;color:white;cursor:pointer}input{width:100%}label{display:block;margin-top:8px}nav{display:flex;gap:8px;flex-wrap:wrap}.hide{display:none}#msg{white-space:pre-wrap;color:#a9233c}table{border-collapse:collapse;width:100%;min-width:500px}td,th{padding:10px;border-bottom:1px solid #dbe4f0;text-align:left}.scroll{overflow:auto}small{color:#63738d}.metrics{display:grid;grid-template-columns:repeat(auto-fit,minmax(175px,1fr));gap:10px;margin:14px 0}.metric{background:#f1f6ff;border:1px solid #d6e3f7;padding:13px;border-radius:11px}.metric strong{display:block;margin-top:6px;overflow-wrap:anywhere}a{color:#1653c0}</style></head><body><header><h1>🚆 RailRadar India</h1><p>Live train location, source, destination, route and account settings</p></header><main><nav><button onclick="show('search')">Train search</button><button onclick="show('settings')">⚙ Settings</button></nav><p id="msg" role="status"></p><section id="search" class="card"><h2>Search trains</h2><label>Station name or code</label><input id="station" placeholder="Barddhaman"><button onclick="lookup()">Find station</button><div id="suggest"></div><button onclick="board()">Show live station board</button><h3>Track a train</h3><label>Train number</label><input id="number" placeholder="12301"><label>Train origin date</label><input id="date" type="date"><button onclick="track()">Track train</button><div id="results" class="scroll" aria-live="polite"></div></section><section id="settings" class="card hide"><h2>Settings</h2><div id="guest"><h3>Register (no SMS verification)</h3><label>Full name</label><input id="name"><label>Mobile (10 digits)</label><input id="mobile" type="tel"><label>City</label><input id="city"><label>Email (optional)</label><input id="email" type="email"><label>Password (12+ characters)</label><input id="password" type="password"><button onclick="register()">Create account</button><small>Mobile number is a login identifier, not verified ownership.</small><h3>Login</h3><label>Mobile</label><input id="lm" type="tel"><label>Password</label><input id="lp" type="password"><button onclick="login()">Log in</button></div><div id="member" class="hide"><p id="who"></p><h3>RailCore API key</h3><input id="apikey" type="password" placeholder="Enter your API key"><button onclick="saveKey()">Save encrypted key</button><button onclick="logout()">Log out</button></div></section><small>No SMS verification. Protect your password. This service uses RailCore, not official Indian Railways data.</small></main><script>
let csrf='',chosen='';const $=x=>document.getElementById(x);const safe=x=>String(x??'—').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));function show(s){$('search').classList.toggle('hide',s!=='search');$('settings').classList.toggle('hide',s!=='settings')}function msg(s){$('msg').textContent=s}async function api(path,body){const opt=body===undefined?{}:{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},body:JSON.stringify(body)};const r=await fetch(path,opt),j=await r.json();if(!r.ok)throw Error(j.error||'Request failed');return j}async function go(fn){try{msg('');await fn()}catch(e){msg(e.message)}}async function refresh(){const d=await api('/api/me');csrf=d.csrf;$('guest').classList.toggle('hide',!!d.user);$('member').classList.toggle('hide',!d.user);$('who').textContent=d.user?'Logged in: '+d.user.name+' ('+d.user.mobile+')':''}function register(){go(async()=>{const d=await api('/api/register',{name:$('name').value,mobile:$('mobile').value,city:$('city').value,email:$('email').value,password:$('password').value});await refresh();msg(d.message)})}function login(){go(async()=>{await api('/api/login',{mobile:$('lm').value,password:$('lp').value});await refresh();msg('Logged in successfully.')})}function logout(){go(async()=>{await api('/api/logout',{});await refresh();msg('Logged out.')})}function saveKey(){go(async()=>{await api('/api/key',{key:$('apikey').value});$('apikey').value='';msg('API key saved.')})}function lookup(){go(async()=>{const d=await api('/api/stations?q='+encodeURIComponent($('station').value));$('suggest').replaceChildren();for(const x of d.data.results||[]){const b=document.createElement('button');b.textContent=(x.display_name||x.station_name)+' ('+x.station_code+')';b.onclick=()=>{chosen=x.station_code;$('station').value=b.textContent;$('suggest').replaceChildren()};$('suggest').appendChild(b)}})}function board(){go(async()=>{const code=chosen||$('station').value.trim().toUpperCase();const d=await api('/api/board?station='+encodeURIComponent(code));render(d.data.trains||[])})}function fmt(v){if(!v)return'Not reported';const d=new Date(v);return isNaN(d.getTime())?String(v):new Intl.DateTimeFormat('en-IN',{timeZone:'Asia/Kolkata',day:'2-digit',month:'short',hour:'2-digit',minute:'2-digit'}).format(d)+' IST'}
function card(k,v){return '<div class="metric"><small>'+safe(k)+'</small><strong>'+safe(v??'Not reported')+'</strong></div>'}
function renderTrain(t){const stops=Array.isArray(t.stations)?t.stations:[];const origin=stops.find(x=>x.stop_type==='ORIGIN')||stops[0]||{};const destination=stops.find(x=>x.stop_type==='DESTINATION')||stops[stops.length-1]||{};const current=t.current_station_name||t.current_station_code||'Not reported';const next=t.next_stop?.station_name||t.next_station_code||t.approaching_station_name||'Not reported';const pct=typeof t.progress_percent==='number'&&Number.isFinite(t.progress_percent)?Math.max(0,Math.min(100,t.progress_percent)):null;const delay=t.delay_minutes==null?'Not reported':t.delay_minutes+' minutes';const pos=(typeof t.latitude==='number'&&typeof t.longitude==='number'&&Math.abs(t.latitude)<=90&&Math.abs(t.longitude)<=180)?'<p><a target="_blank" rel="noopener noreferrer" href="https://www.google.com/maps?q='+encodeURIComponent(t.latitude+','+t.longitude)+'">📍 View reported position on Google Maps</a></p>':'';const cells=[['Starting station',(origin.station_name||t.source_station_name||t.source_station_code||'Not reported')],['Destination',(destination.station_name||t.destination_station_name||t.destination_station_code||'Not reported')],['Current / last reported station',current],['Previous station',t.previous_station_name||t.previous_station_code],['Next station',next],['Train status',t.status_text||t.status],['Delay',delay],['Next stop ETA',fmt(t.next_stop?.eta)],['Destination ETA',fmt(t.eta_destination_at)],['Started at',fmt(t.started_at)],['Last location update',fmt(t.last_reported_at)],['Cancellation',t.cancellation?.message||t.cancellation?.status]];let html='<h2>🚆 '+safe(t.train_number)+' · '+safe(t.train_name)+'</h2><div class="metrics">'+cells.map(x=>card(x[0],x[1])).join('')+'</div>';
if(pct!==null)html+='<p><strong>Route completed: '+pct.toFixed(1)+'%</strong></p><progress max="100" value="'+pct+'" style="width:100%"></progress><p>'+safe(t.distance_covered_km??'—')+' km covered of '+safe(t.total_distance_km??'—')+' km</p>';
html+=pos+'<p><small>Location and ETA depend on the provider. A last reported station is not necessarily the exact current GPS position. Refresh to fetch new data.</small></p>';
if(stops.length){html+='<h3>Full route and station timings</h3><table><thead><tr><th>Station</th><th>Scheduled</th><th>Expected / actual</th><th>Platform</th><th>Progress</th></tr></thead><tbody>'+stops.map(x=>'<tr><td>'+safe(x.station_name||x.station_code)+'</td><td>'+safe(fmt(x.scheduled_arrival||x.scheduled_departure))+'</td><td>'+safe(fmt(x.actual_arrival||x.actual_departure||x.eta||x.etd))+'</td><td>'+safe(x.platform_number)+'</td><td>'+safe(x.has_departed?'Departed':x.has_arrived?'Arrived':x.travelled?'Passed':'Upcoming')+'</td></tr>').join('')+'</tbody></table>'}
$('results').innerHTML=html;
}
function track(){go(async()=>{const n=$('number').value.trim(),d=$('date').value;if(!n||!d)throw Error('Enter train number and origin start date.');$('results').textContent='Fetching live train status…';const j=await api('/api/train?number='+encodeURIComponent(n)+'&date='+encodeURIComponent(d));renderTrain(j.data||{})})}
function render(rows){$('results').innerHTML='<table><tr><th>Train</th><th>From → To</th><th>Scheduled</th><th>Status</th><th>Platform</th><th>Details</th></tr>'+rows.map(x=>'<tr><td>'+safe(x.train_number)+' '+safe(x.train_name)+'</td><td>'+safe(x.source_station_name||x.source_station_code)+' → '+safe(x.destination_station_name||x.destination_station_code)+'</td><td>'+safe(fmt(x.scheduled_arrival||x.scheduled_departure))+'</td><td>'+safe(x.cancellation?.fully_cancelled?'CANCELLED':x.status)+'</td><td>'+safe(x.platform_number)+'</td><td><button type="button" class="details" data-number="'+safe(x.train_number)+'" data-date="'+safe(x.start_date||$('date').value)+'">Live location</button></td></tr>').join('')+'</table>';document.querySelectorAll('.details').forEach(b=>b.addEventListener('click',()=>{$('number').value=b.dataset.number;$('date').value=b.dataset.date;track()}))}
const p=Object.fromEntries(new Intl.DateTimeFormat('en-GB',{timeZone:'Asia/Kolkata',year:'numeric',month:'2-digit',day:'2-digit'}).formatToParts(new Date()).map(x=>[x.type,x.value]));$('date').value=p.year+'-'+p.month+'-'+p.day;refresh().catch(e=>msg(e.message));
</script></body></html>'''
@app.get('/')
def home():return Response(HTML,mimetype='text/html')
@app.get('/health')
def health():return jsonify(ok=True)
if __name__=='__main__':app.run(host='127.0.0.1',port=5055,debug=False)
