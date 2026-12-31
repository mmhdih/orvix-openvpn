# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mahdi Habibi and ORVIX contributors
import os,socketserver,socket,subprocess as sp,json,time,re,secrets,urllib.parse as url,html
from pathlib import Path as P
from http.server import BaseHTTPRequestHandler
from datetime import datetime
from zoneinfo import ZoneInfo
os.umask(0o077)
def run(*args,data=None):return sp.run(args,input=data,text=True,capture_output=True,check=True,timeout=12).stdout
def nft(cmd):run('/usr/sbin/nft','-f','-',data=cmd+'\n')
def save(p,s):
 t=P(str(p)+'.tmp');t.write_text(s);t.chmod(0o600);t.replace(p)
db=P('accounts.json');users=json.loads(db.read_text()) if db.exists() else {};csrf=secrets.token_hex(24)
def counts():
 out={}
 for r in json.loads(run('/usr/sbin/nft','-j','list','quotas'))['nftables']:
  q=r.get('quota',{})
  if q.get('table')=='orvix':out[q['name']]=q.get('used',0)
 for r in json.loads(run('/usr/sbin/nft','-j','list','counters'))['nftables']:
  c=r.get('counter',{})
  if c.get('table')=='orvix':out[c['name']]=c['bytes']
 return out
def tick():
 q=counts();old=json.dumps(users)
 for n,u in users.items():
  ac.activate_state(n,u)
  u['used']=max(u['used'],q.get(('u' if u['limit'] else 'c')+str(u['id']),0))
  if u['limit'] and u['used']>=u['limit'] or u['end']<=time.time() or not u['on']:P('ccd',n).unlink(missing_ok=True)
 if old!=json.dumps(users):save(db,json.dumps(users))
 meter()
def slots(u):return u.get('slots',[u['id']])
def free(count):
 taken={i for u in users.values() for i in [u['id']]}
 taken.update(int(x[0].split('.')[-1]) for x in ac.db.execute('select ip from leases'))
 avail=sorted(set(range(2,255))-taken)
 if count<1 or count>len(avail):raise ValueError()
 return avail[:count]
def sync(replace=None):
 q=counts();cmd=ac.rules(users)
 if replace:
  for typ,key in [('quota','u'),('counter','c')]:
   if key+str(replace) in q:cmd.append(f'delete {typ} inet orvix {key}{replace}');q.pop(key+str(replace))
 for n,u in users.items():
  i=u['id'];p=P('ccd',n)
  if not ac.enabled(u):p.unlink(missing_ok=True);continue
  if u['limit']:
   if 'u'+str(i) not in q:cmd.insert(2,f"add quota inet orvix u{i} {{ over {u['limit']} bytes used {u['used']} bytes }}")
  elif 'c'+str(i) not in q:cmd.insert(2,f"add counter inet orvix c{i} {{ packets 0 bytes {u['used']} }}")
  save(p,'# assigned during client-connect\n')
 if replace:
  cmd=cmd[:2]+[x for x in cmd if x.startswith('delete ')]+[x for x in cmd if x.startswith(('add quota','add counter'))]+[x for x in cmd if x.startswith(('add element','add rule','flush chain inet orvix predns','flush chain inet orvix dnschoices'))]
 nft('\n'.join(cmd));save(db,json.dumps(users))
def dnsroute():
 dc.commit(ac,users,lambda c:None)
def renew(n,end):
 f='users/'+n
 if sp.run(['openssl','x509','-in',f+'.pem','-noout','-checkend',str(max(0,int(end-time.time())))],capture_output=True).returncode:
  run('openssl','x509','-req','-in',f+'.req','-CA','ca.pem','-CAkey','ca.key','-days','740','-out',f+'.new','-extfile','ext');run('openssl','verify','-purpose','sslclient','-CAfile','ca.pem',f+'.new');P(f+'.new').replace(f+'.pem');ac.audit(n,'renew');return True
 return False
NEVER=253402214400
def period(n,u):
 if 'days' in u:return u['days']
 return max(1,min(730,round((u['end']-P('users/'+n+'.req').stat().st_mtime)/86400)))
import jdatetime
tehran=ZoneInfo('Asia/Tehran')
def jal(t):return jdatetime.datetime.fromgregorian(datetime=datetime.fromtimestamp(t,tehran)).strftime('%Y/%m/%d %H:%M')
def deadline(d):
 if not d.get('until'):return None
 try:
  y,m,a=map(int,d['until'].split('/'));hh,mm=map(int,d.get('clock','00:00').split(':'))
  val=int(jdatetime.datetime(y,m,a,hh,mm).togregorian().replace(tzinfo=tehran).timestamp())
  if not time.time()<val<=time.time()+730*86400:raise ValueError()
  return val
 except (ValueError,OverflowError):raise PanelError('تاریخ و ساعت شمسی باید در آینده و حداکثر تا ۷۳۰ روز دیگر باشد.')
def months():
 today=jal(time.time())[:10];y,m,_=map(int,today.split('/'));rows=[]
 for _ in range(25):
  first=jdatetime.date(y,m,1);rows.append([y,m,first.weekday(),31 if m<=6 else 30 if m<12 or first.isleap() else 29]);m+=1
  if m>12:y+=1;m=1
 return json.dumps([today,rows,jal(time.time()+730*86400)[:10]])
calendar='<details class=cal><summary>انتخاب تاریخ قطع دسترسی (شمسی)</summary><div class=chooser><button type=button aria-label="ماه قبل">‹</button><strong></strong><button type=button aria-label="ماه بعد">›</button></div><div class=dates></div><input type=hidden name=until><label>ساعت قطع به وقت تهران<input type=time name=clock value="00:00" required></label><button type=button class=unset>پاک کردن تاریخ</button><p>۰۰:۰۰ یعنی ابتدای روز انتخابی. تاریخ انتخابی بر تعداد روز اولویت دارد.</p></details>'
def change(n,op,d):
 u=users[n];now=int(time.time());fresh=False
 with ac.db:
  ac.db.execute('BEGIN IMMEDIATE');active=[int(x[0].split('.')[-1]) for x in ac.db.execute('select ip from leases where n=?',(n,))];v=dict(u);v['days']=period(n,u)
  if op=='edit':
   gb=float(d.get('gb') or 0);k=int(d.get('slots') or 0);days=int(d.get('days') or 0);extend=int(d.get('extend') or 0)
   if not (gb==0 or 0.001<=gb<=100000) or not 0<=k<=253 or not 0<=days<=730 or not 0<=extend<=730:raise ValueError()
   if k and k<len(active):raise OverflowError()
   v.pop('slots',None);v['cap']=k
   v.update(limit=round(gb*10**9),days=days)
   if extend and u.get('waiting'):raise PanelError('این اشتراک هنوز شروع نشده؛ طول دوره را تغییر بده.')
   if extend:v['end']=(now if u['end']==NEVER else max(u['end'],now))+extend*86400
   elif not days and not d.get('until'):v.update(end=NEVER,waiting=False)
   elif u['end']==NEVER and days:v.update(end=now+days*86400,waiting=False)
   if d.get('until'):
    if extend:raise ValueError()
    v['end']=deadline(d);v['waiting']=False
   if not days and v['end']!=NEVER:v['days']=max(1,(v['end']-now+86399)//86400)
   if (v['end']!=NEVER and v['end']>now+730*86400) or (v['end']!=u['end'] and v['end']<=now):raise ValueError()
  elif op=='redate':v['waiting']=False;v['end']=now+v['days']*86400 if v['days'] else NEVER
  elif op in ('off','on'):v['on']=op=='on'
  elif op!='reset':raise ValueError()
  if v['end']!=NEVER and (v['end']>u['end'] or u['end']==NEVER):fresh=renew(n,v['end'])
  replace=op=='reset' or v['limit']!=u['limit']
  if replace:
   if ac.enabled(u):nft('\n'.join(ac.rules({z:y for z,y in users.items() if z!=n})))
   tick();v['used']=u['used']
  if op=='reset':v.update(history=u.get('history',0)+u['used'],used=0)
  users[n]=v
  try:sync(u['id'] if replace else None)
  except Exception:users[n]=u;sync();raise
 if op=='reset':ac.audit(n,'archive',rx=u['used'])
 return fresh
def add(n,gb,days,password,k=1,end=None,waiting=False):
 if not re.fullmatch('[a-zA-Z][a-zA-Z0-9_-]{1,30}',n) or n in users or n in ('DEFAULT','orvix-server') or len(users)>=253 or not ((gb==0 or 0.001<=gb<=100000) and 0<=days<=730):raise ValueError()
 if P('auth',n+'.retired').exists():raise PanelError('این نام قبلاً حذف شده. برای جلوگیری از استفادهٔ گواهی قدیمی، نام دیگری انتخاب کن.')
 if not 0<=k<=253:raise ValueError()
 if end and not days:days=max(1,(end-int(time.time())+86399)//86400)
 if not days:waiting=False;end=NEVER
 ids=free(1);ac.store(n,password)
 f='users/'+n;run('openssl','req','-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1','-nodes','-subj','/CN='+n,'-keyout',f+'.key','-out',f+'.req');run('openssl','x509','-req','-in',f+'.req','-CA','ca.pem','-CAkey','ca.key','-days','740','-out',f+'.pem','-extfile','ext');run('openssl','verify','-purpose','sslclient','-CAfile','ca.pem',f+'.pem');users[n]=dict(id=ids[0],cap=k,days=days,waiting=waiting,end=end or int(time.time())+(730 if waiting else days)*86400,limit=int(gb*10**9),on=True,used=0);portal.stable(n,new=True);sync()
import ipaddress
from functools import lru_cache
def smart_routes():
 return ''.join(f'route {net.network_address} {net.netmask} net_gateway\n' for net in paths())

def profile(n,smart=False):
 if n not in users or not P('ccd',n).exists():raise ValueError()
 if not P('endpoint').is_file():raise ValueError()
 host=P('endpoint').read_text().strip()
 a='client\ndev tun\nproto tcp-client\nremote '+host+'\nnobind\nremote-cert-tls server\nverify-x509-name orvix-server name\ntls-version-min 1.2\nallow-compression no\nauth-user-pass\nauth-nocache\n'
 for tag,path in [('ca','ca.pem'),('cert','users/'+n+'.pem'),('key','users/'+n+'.key'),('tls-crypt','control.key')]:a+=f'<{tag}>\n'+P(path).read_text()+f'</{tag}>\n'
 if smart and not direct(n):raise ValueError()
 return a+smart_routes() if smart else a
import bcrypt,base64
manfile=P('auth/managers.json')
man=json.loads(manfile.read_text()) if manfile.exists() else {'owner':'admin','ops':{}}
pending={};notice={}
def persist(new):
 save(manfile,json.dumps(new));man.update(new)
def owner(n):return n==man['owner']
def version(n):
 if owner(n):return admin_version()
 return man['ops'].get(n,{}).get('ver')
def validname(n):return bool(re.fullmatch('[A-Za-z][A-Za-z0-9_-]{1,30}',n))
def unique(n):return validname(n) and n.lower() not in {x.lower() for x in [man['owner'],*man['ops']]}
def hashed(p):
 if not 14<=len(p)<=64 or not p.isascii() or not p.isprintable() or p.strip()!=p:raise ValueError()
 return bcrypt.hashpw(p.encode(),bcrypt.gensalt(12)).decode()
def authpw(n,p):
 if owner(n):return ac.check(n,p,True)
 if n not in man['ops'] or not 0<len(p.encode())<=72:return False
 if ac.db.execute("select count(*) from events where n=? and op='loginfail' and t>?",(n,time.time()-120)).fetchone()[0]>=6:return False
 return bcrypt.checkpw(p.encode(),man['ops'][n]['hash'].encode())
def verify_manager(n,raw):
 if owner(n):return verify_code(raw)
 row=man['ops'][n];slot=otp_slot(row,raw)
 if not slot:return False
 persist({**man,'ops':{**man['ops'],n:{**row,'last':slot}}});return True
def otp_slot(row,raw):
 v=raw.strip().translate(str.maketrans('۰۱۲۳۴۵۶۷۸۹٠١٢٣٤٥٦٧٨٩','01234567890123456789'))
 if not re.fullmatch('[0-9]{6}',v):return None
 f=TOTP(base64.b32decode(row['key']),6,SHA1(),30);t=int(time.time())//30
 for slot in (t,t-1,t+1):
  if slot<=row.get('last',-1):continue
  try:f.verify(v.encode(),slot*30);return slot
  except InvalidToken:pass
class PanelError(Exception):pass
def manage(me,sid,op,d):
 target=d.get('target','').strip();ops=man['ops'].copy()
 if op!='adminpw' and not owner(me):raise PanelError('این کار فقط در اختیار مالک پنل است.')
 if op=='activate':
  row=pending.get(sid)
  if not row or row['expires']<time.time() or row['attempts']>=6 or not unique(row['name']):
   pending.pop(sid,None);raise PanelError('درخواست معتبر نیست. دوباره مدیر بساز.')
  row['attempts']+=1;slot=otp_slot(row,d.get('otp',''))
  if not slot:raise PanelError('کد درست نیست. کد تازه را وارد کن.')
  target=row['name'];ops[target]=dict(hash=row['hash'],key=row['key'],last=slot,ver=secrets.token_hex(16));persist({**man,'ops':ops});pending.pop(sid,None)
 elif op=='cancel':pending.pop(sid,None);return False
 else:
  if not authpw(me,d.get('old','')):
   ac.audit(me,'loginfail');raise PanelError('رمز فعلی درست نیست یا تعداد تلاش‌ها زیاد بوده.')
  if op=='adminpw':
   if owner(me):ac.store('admin',d['pw'],True)
   else:
    ops[me]={**ops[me],'hash':hashed(d['pw']),'ver':secrets.token_hex(16)};persist({**man,'ops':ops})
   target=me
  elif op=='revoke':
   if target not in ops:raise PanelError('مدیر پیدا نشد.')
   del ops[target];persist({**man,'ops':ops})
  elif not unique(target):raise PanelError('نام مدیر تکراری یا نامعتبر است.')
  elif op=='rename':persist({**man,'owner':target})
  elif op=='invite':pending[sid]=dict(name=target,hash=hashed(d['pw']),key=base64.b32encode(secrets.token_bytes(20)).decode(),expires=time.time()+600,attempts=0)
 ac.audit(target,op,peer='مدیر: '+me);return op in ('rename','adminpw')
def remove_user(n,d):
 if n not in users or not validname(n) or d.get('confirm')!=n:raise PanelError('نام کاربر برای حذف مطابقت ندارد.')
 u=users[n];marker=P('auth',n+'.retired')
 with ac.db:
  ac.db.execute('BEGIN IMMEDIATE')
  marker.touch(mode=0o600,exist_ok=True);del users[n]
  try:sync(u['id'])
  except Exception:
   users[n]=u;sync();marker.unlink(missing_ok=True);raise
  ac.db.execute('delete from last where n=?',(n,))
 sample.pop(n,None);rates.pop(n,None)
 clean_user(n)
def clean_user(n):
 for path in [P('auth',n+'.subid'),P('auth',n+'.no-direct'),P('ccd',n),ac.credential(n),*[P('users',n+e) for e in ('.key','.req','.pem','.new')]]:path.unlink(missing_ok=True)
def page(csrf,me,sid):
 from base64 import b64encode
 font=b64encode(P('/opt/orvix/app/font.woff2').read_bytes()).decode();r=report();c=shield.config();esc=html.escape
 def form(op,n=''):return f'<form method=post><input type=hidden name=csrf value="{csrf}"><input type=hidden name=n value="{n}"><input type=hidden name=op value="{op}">'
 def btn(op,text,n=''):return form(op,n)+f'<button class="{op}">{text}</button></form>'
 def num(key,title,val,maxv,low=1,step=1):return f'<label>{title}<input type=number name={key} min={low} max={maxv} step={step} value="{val}" required></label>'
 def mod(key,title,body):return f'<dialog id="{key}"><div class=row><h2>{title}</h2><button class=close type=button aria-label="بستن">×</button></div>{body}</dialog>'
 def fields(g,d,k):return '<p class=soft>برای تعداد اتصال، حجم و طول دوره، صفر یا خالی یعنی نامحدود.</p>'+num('slots','سقف اتصال هم‌زمان',k,253,0).replace(' required','')+num('gb','حجم مشترک (گیگابایت)',g,100000,0,'any').replace(' required','')+num('days','طول دوره (روز)',d,730,0).replace(' required','').replace('type=number','type=number placeholder=نامحدود')
 h=('''<!doctype html><html lang=fa dir=rtl><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><title>ORVIX Panel | مدیریت شبکه</title><style>@font-face{font-family:v;src:url(data:font/woff2;base64,FONT) format('woff2');font-display:swap}*{box-sizing:border-box}body{--bg:#f2f5fa;--card:white;--line:#dae3ed;--text:#13203b;--sub:#53667f;--a:#006858;--tint:#dff6ee;--warn:#ad293e;--btn:#6335de;--soft:#f0edff;--ink:#5228b8;background:var(--bg);color:var(--text);font:15px/1.8 v,Tahoma;margin:0}body.night{color-scheme:dark;--bg:#090e21;--card:#141a32;--text:#edf3ff;--sub:#acbbd4;--line:#2b3950;--a:#59e7c4;--tint:#103c37;--warn:#ff998a;--soft:#20304a;--ink:#afc7ff;--btn:#3358de}main{max-width:1210px;margin:auto;padding:24px clamp(12px,3vw,40px) 60px}header,.row,nav,.tools{display:flex;align-items:center;flex-wrap:wrap;gap:9px}header,.row{justify-content:space-between}h1,h2,h3,p,pre{margin:0}h1{font-size:23px}h2{font-size:18px}h3{font-size:17px}small,p,.meta,label{color:var(--sub)}small,.meta{font-size:13px}nav{padding:18px 0}button,a,input,textarea{font:inherit;color:inherit;border:1px solid var(--line);padding:9px 14px;min-height:44px;background:var(--card);border-radius:11px}button,a{display:inline-flex;align-items:center;justify-content:center;text-decoration:none;cursor:pointer;line-height:1.4}nav button,nav a{background:transparent;border-color:transparent;color:var(--sub)}nav .active,.edit{color:var(--ink);background:var(--soft)}button:active,a:active{transform:scale(.98)}button:hover,a:hover{border-color:var(--ink)}.primary{background:var(--btn);color:white;border:0}.off,.bad,.reset{color:var(--warn)}:focus-visible{outline:3px solid #ecaa41}input,textarea{display:block;direction:ltr;width:100%;min-width:0;color:var(--text);margin:4px 0 12px;background:var(--bg);font-size:16px}input[type=checkbox]{display:inline;width:22px;min-height:22px;vertical-align:middle;margin:0 0 0 9px;accent-color:var(--btn)}.grid,.stats,.pair{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:15px}.stats{grid-template-columns:repeat(4,minmax(0,1fr));margin:0 0 24px}article,aside,dialog,.box{border-radius:19px;padding:20px;border:1px solid var(--line);background:var(--card);box-shadow:0 5px 14px #111d3a04;overflow-wrap:anywhere;min-width:0}aside strong{display:block;font-size:23px;direction:ltr;text-align:right;font-weight:600}aside:first-child{color:white;background:linear-gradient(120deg,#173db5,#3866f5);border:0}aside:first-child small{color:#edf4ff}dialog{color:inherit;width:min(480px,94%);max-height:92dvh}dialog::backdrop{background:#040e22a8;backdrop-filter:blur(4px)}dialog form{margin:14px 0}.pill{font-size:13px;color:var(--a);background:var(--tint);border-radius:30px;padding:4px 12px}progress{border:none;appearance:none;border-radius:8px;overflow:hidden;background:var(--soft);width:100%;height:8px;accent-color:var(--btn);margin:10px 0}progress::-webkit-progress-bar{background:var(--soft)}progress::-webkit-progress-value{background:var(--btn)}.detail{border-top:1px solid var(--line);margin-top:15px;padding-top:14px}.tools{margin-top:15px;gap:7px}.tools>*{flex:auto}.tools form button{width:100%}pre{white-space:pre-wrap;font:inherit;unicode-bidi:plaintext}summary{cursor:pointer;padding:10px 0}#search{width:min(100%,340px);direction:rtl;margin:0}section>.row{margin-bottom:15px}.box label.switch{display:block;border-bottom:1px solid var(--line);padding:14px 0;color:var(--text)}.box h2,p{margin-bottom:12px}.brand{background:none;color:white;padding:0;border-radius:12px;display:grid;place-items:center}bdi{unicode-bidi:isolate}.soft{color:var(--sub);font-size:14px}.grid[hidden],[hidden]{display:none!important}@media(max-width:850px){.grid,.pair{grid-template-columns:1fr}.stats{grid-template-columns:repeat(2,minmax(0,1fr));gap:9px}aside,article,.box{padding:14px}aside strong{font-size:19px}main{padding-top:15px}h1{font-size:19px}nav{gap:3px;flex-wrap:nowrap;overflow:auto}nav>*{flex:auto;padding:7px 4px;font-size:12px;white-space:nowrap}.row#filter>*{flex:auto}#search{width:100%}}@media(max-width:430px){.tools>*{flex:1 0 39%}.stats{margin-bottom:15px}h1{font-size:17px}button,a{padding:9px 10px}body{font-size:14px}}main{max-width:1260px}header{padding:0 0 18px;border-bottom:1px solid var(--line)}header .row{gap:12px}nav{gap:6px;margin:12px 0 22px;padding:5px;background:var(--card);border:1px solid var(--line);border-radius:14px}nav>*{flex:1;font-weight:600}nav .active{background:var(--soft);box-shadow:inset 0 0 0 1px var(--line)}.stats{gap:0;border:1px solid var(--line);border-radius:16px;overflow:hidden;background:var(--card)}aside,aside:first-child{border:none;background:none;color:var(--text);padding:14px 20px;border-radius:0}aside:first-child small{color:var(--sub)}aside:first-child strong{color:var(--a)}.grid{grid-template-columns:1fr;gap:12px}article,.box,dialog{border-radius:16px}article[data-user]{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr) minmax(0,1.15fr);gap:8px 28px;align-items:center}article[data-user]>.tools{grid-column:1/-1;border-top:1px solid var(--line);padding-top:12px;margin:4px 0 0;justify-content:flex-end}article[data-user]>.tools>*{flex:0 1 auto}.detail{border:0;padding:0;margin:6px 0}article details{grid-column:1/-1}summary{color:var(--ink);min-height:44px}.bad{font-weight:600}.danger{background:#b02039;color:white}progress{margin:6px 0}.lifetime{font-size:13px;margin:0}.tools button{font-size:14px}.erase{color:var(--warn);margin-inline-start:auto}.meta,pre,bdi,h3{overflow-wrap:anywhere}select{font:inherit;color:var(--text);background:var(--card);border:1px solid var(--line);border-radius:10px;padding:8px;min-height:46px;max-width:100%}.flash,#empty,.none{padding:14px;border-radius:12px;background:var(--tint);color:var(--a);margin-bottom:16px}.event{border-top:1px solid var(--line);padding:14px 0;display:grid;grid-template-columns:180px 1fr 1.5fr;gap:6px 16px;align-items:center}.event p{grid-column:2/-1;margin:0;font-size:14px}time{direction:ltr;text-align:right;color:var(--sub);font-size:14px}.box+.box{margin-top:14px}.pair>.box{margin:0}.pair{align-items:start}.box .row+.row{border-top:1px solid var(--line);padding-top:12px;margin-top:12px}code{display:block;direction:ltr;overflow-wrap:anywhere;user-select:all;background:var(--soft);padding:10px}img{display:block;max-width:100%;margin:auto}input::placeholder,textarea::placeholder{color:var(--sub)}button:disabled{opacity:.55}.tools .erase{order:9}#filter{justify-content:flex-start}#filter h2{margin-inline-end:auto}#filter .primary{margin-inline-start:auto}.amount{color:var(--ink);font-weight:bold}dialog{overflow:auto}dialog .row{position:sticky;top:-20px;background:var(--card);padding:8px 0;z-index:1}dialog h2{max-width:80%}#health{line-height:2.4}label{display:block}input[type=datetime-local]{max-width:100%}@media(max-width:850px){nav{display:grid;grid-template-columns:repeat(3,1fr);gap:2px;overflow:visible}nav>*{font-size:14px;padding:6px}article[data-user]{grid-template-columns:1fr;gap:3px}article[data-user]>.tools>*{flex:1 1 28%;margin:0}.event{grid-template-columns:1fr 1fr}.event p,.event time{grid-column:1/-1}.stats{gap:0}aside,aside:first-child{padding:10px 14px}header>.row:last-child{gap:5px}#filter h2{width:100%}#filter select{flex:1;min-width:0}#filter .primary{margin:0}.row#filter>*{flex:auto}#search{width:100%}dialog .row{top:-14px}}@media(max-width:480px){header>.row:last-child{width:100%;justify-content:flex-end}header>.row:last-child small{margin-inline-end:auto}nav>*{font-size:13px}article[data-user]>.tools>*{flex-basis:40%}.box{padding:13px}}.chooser{display:flex;align-items:center;justify-content:space-between}.dates{display:grid;grid-template-columns:repeat(7,minmax(0,1fr));text-align:center;gap:3px;margin:12px 0}.dates button{min-width:0;min-height:40px;padding:2px}.dates .today{border-color:var(--btn)}.cal{margin:12px 0;border-block:1px solid var(--line)}.cal p{font-size:13px;margin-top:8px}.cal summary{font-weight:600}#logFilters{display:grid;grid-template-columns:minmax(0,2fr) minmax(0,1fr) minmax(0,1fr) auto;gap:9px;margin-bottom:12px}#logFilters>*{min-width:0;width:100%}#logSearch{direction:rtl;margin:0}.usage{border-top:1px solid var(--line);margin-top:12px;padding-top:8px}.events .event{column-gap:16px}.events .event strong{min-width:0;overflow-wrap:anywhere}.events .event p{font-size:14px}.events .event:hover{background:var(--soft)}#logRows[aria-busy=true]{opacity:.65}@media(max-width:850px){#logFilters{grid-template-columns:repeat(2,minmax(0,1fr))}#logFilters select{font-size:14px}#logSearch,#logClear{grid-column:1/-1}#logs .event{grid-template-columns:minmax(0,1fr) minmax(0,1fr)}#logs .event time{grid-column:1/-1}}main{max-width:1320px}nav{display:grid;grid-template-columns:repeat(auto-fit,minmax(108px,1fr))}nav button{padding:7px 5px;line-height:1.6}nav .active{background:var(--btn);color:white}#summary2,.flex2{display:grid;grid-template-columns:1.45fr 1fr;gap:18px}#summary2{padding:18px;border:1px solid var(--line);border-radius:16px;background:var(--card);margin-bottom:18px}#summary2>div{min-width:0}#summary2 .row{margin-bottom:4px}#bars{display:flex;align-items:end;height:72px;direction:ltr;gap:3px;margin:10px 0}#bars i{flex:1;border-radius:4px;background:var(--btn);min-height:4px}#bars i.gap{background:var(--line)}#attention{font-size:14px;color:var(--warn);overflow-wrap:anywhere}.choice{padding-block:10px;color:var(--text)}label select{display:block;width:100%;margin:4px 0 12px}.pair>div,.flex2>*{min-width:0}.grid{gap:10px}#batch{margin-bottom:12px;padding:4px 14px}.grid article[data-user]{padding:15px}.grid article[data-user]>.tools{justify-content:flex-start;gap:8px}.tools .erase{margin-inline-start:auto}article[data-user] .extra{grid-column:1/-1}article[data-user] .extra .tools{margin:0}#users.dense article[data-user]{grid-template-columns:minmax(0,1fr) minmax(0,1fr) minmax(0,1fr);gap:5px 12px;padding:10px 14px}#users.dense article[data-user]>:nth-child(3),#users.dense article[data-user] .lifetime,#users.dense article[data-user] .detail,#users.dense progress{display:none}#users.dense article[data-user]>.tools{grid-column:auto;border:0;padding:0;margin:0}#users.dense article[data-user]>.tools>*:not(.edit):not([data-more]){display:none}#users.dense article[data-user].expanded>:nth-child(3),#users.dense article[data-user].expanded .detail{display:block}#users.dense article[data-user].expanded>.tools{grid-column:1/-1}#users.dense article[data-user].expanded>.tools>*{display:inline-flex!important}#users.dense article:not(.expanded) .extra{display:none}.extra summary{padding:8px 0}form .inlineErr{background:var(--soft);color:var(--warn);border-radius:10px;padding:10px;overflow-wrap:anywhere}#liveRows article{margin:12px 0}.box form{margin-block:10px}#logDates{display:flex;gap:8px;flex-wrap:wrap}#logDates label{flex:1;min-width:120px}#batchResult{white-space:pre}#logPager{display:flex;justify-content:space-between;align-items:center}#receipt textarea{height:150px}dialog{max-height:90dvh}#logFilters select{width:100%}#users .pick{display:none}#users:has(#batch[open]) .pick{display:inline}#quick .choice input{margin-block:10px}#receipt .tools{margin-bottom:10px}#summary2 small{overflow-wrap:anywhere}#summary2{margin-top:-4px}#summary2:empty{display:none}#users.dense #summary2{display:none}#batch .flex2{grid-template-columns:repeat(auto-fit,minmax(145px,1fr))}@media(max-width:520px){main>header{display:flex;flex-wrap:nowrap;gap:4px}main>header>.row:last-child{width:auto}main>header>.row:last-child small{display:none}header h1{font-size:15px}#now{font-size:11px}header .brand svg{width:30px;height:30px}header .row{gap:6px}nav button{min-height:41px;padding:3px 0;font-size:13px}nav{margin-bottom:10px}#summary2 small{font-size:12px}#summary2 h2{font-size:15px}#users .stats{margin-bottom:12px}#summary2{padding:8px 12px}#users #filter{gap:6px}#users #filter h2{order:-1;width:auto}#users #filter #density{flex:0 1 auto}}@media(max-width:850px){nav{grid-template-columns:repeat(3,minmax(0,1fr))}#summary2,.flex2{grid-template-columns:1fr;gap:8px}#summary2{padding:12px}#bars{height:38px}#summary2 .row{font-size:13px}#users.dense article[data-user]{grid-template-columns:minmax(0,1fr) minmax(0,1fr)}#users.dense article[data-user]>.tools{grid-column:1/-1}#users.dense article[data-user]>.tools>*{flex:1}#users.dense article[data-user].expanded>:nth-child(3){grid-column:1/-1}#users .tools>*{flex:1 1 40%}#users .tools button{width:100%}#users .tools{gap:6px}#users .tools .erase{margin:0}#users #filter>*{min-width:0}#users #filter button{font-size:14px}#users .extra{overflow-wrap:anywhere}#users .extra .tools{display:grid;grid-template-columns:1fr 1fr}#users .extra .tools>*{min-width:0}#logPager button{font-size:13px}#logPager small{font-size:12px}}</style><main><header><div class=row><span class=brand><svg xmlns="http://www.w3.org/2000/svg" width="40" height="40" viewBox="0 0 64 64" aria-hidden="true" style="stroke:none;display:block"><rect width="64" height="64" rx="16" style="fill:#0b1028"/><path style="fill:#9566ff" d="M53 17 32 5 9 18v28l10 6V24l13-7 11 6Z"/><path style="fill:#29e4d2" d="M11 47 32 59 55 46V18l-10-6v28l-13 7-11-6Z"/><path style="fill:#cec0ff;fill-rule:evenodd" d="m32 21 10 6v11l-10 6-10-6V27Zm0 6-5 3v5l5 3 5-3v-5Z"/></svg></span><div><h1 dir=ltr>ORVIX Panel</h1><small id=now>OpenVPN</small></div></div><div class=row><small><bdi>'''+me+'''</bdi></small><button id=theme>تغییر پوسته</button>''').replace('FONT',font)+btn('logout','خروج')+'</div></header>'
 options=''.join(f'<option value="{esc(k)}" data-spec="{g},{days},{cap}">{esc(k)} · {g or "∞"} گیگ · {str(days)+" روز" if days else "نامحدود"} · {cap or "∞"} اتصال</option>' for k,(g,days,cap) in plans.items())
 choose='<label>پلن آماده<select class=planpick name=plan><option value="">تنظیم دلخواه</option>'+options+'</select></label>'
 startopt='<label class=choice><input type=checkbox name=waiting>شروع اعتبار از اولین اتصال موفق</label>'
 summary='<div id=summary2><div><div class=row><h2>مصرف ۲۴ ساعت اخیر</h2><small id=netSummary></small></div><div id=bars aria-label="مصرف ساعتی"></div><small id=since></small></div><div><div class=row><span>امروز</span><b id=todayBytes>—</b></div><div class=row><span>ماه شمسی جاری</span><b id=monthBytes>—</b></div><div class=row><span>نرخ مصرف کاربران</span><b id=speed>—</b></div><div id=attention></div></div></div>'
 bulkbox='<details id=batch class=box><summary>مدیریت گروهی و خروجی اکسل · <b id=selected>۰</b> انتخاب</summary><label><input id=checkAll type=checkbox>انتخاب همهٔ نتایج فعلی</label>'+form('bulk')+'<input name=names type=hidden><div class=flex2><label>عملیات<select name=action><option value=extend>تمدید (روز)</option><option value=extra>افزایش حجم (گیگابایت)</option><option value=applyplan>تغییر پلن</option><option value=off>تعلیق</option><option value=on>فعال‌سازی</option></select></label><label>مقدار<input type=number name=amount value=30 min=0.001 step=any></label>'+choose+'</div><p>تغییر پلن سقف‌ها و طول دوره را تغییر می‌دهد، نه مصرف و تاریخ فعلی.</p><button>اعمال روی انتخاب‌ها</button></form><div id=bulkReceipt role=status style="overflow-wrap:anywhere" data-actor="'+hashlib.sha256(me.encode()).hexdigest()+'"></div><div class=tools><button hidden type=button id=bulkReplay>پیگیری همان درخواست</button><button hidden type=button id=bulkRetry>تکرار فقط ناموفق‌ها</button><button hidden type=button id=bulkNew>درخواست مستقل جدید</button></div>'+form('export')+'<input name=names type=hidden><button>دریافت اکسل انتخاب‌ها</button></form></details>'
 tab,msg=notice.pop(sid,('admins' if sid in pending else 'users',''))
 h+='<nav><button data-tab=users class=active>کاربران</button><button data-tab=logs>گزارش‌ها</button><button data-tab=monitor>وضعیت شبکه</button><button data-tab=admins>'+('مدیران' if owner(me) else 'حساب من')+'</button>'
 h+='<button data-tab=connections>نشست‌ها</button><button data-tab=packages>پلن‌ها</button><button data-tab=portal>پرتال کاربران</button>'
 if owner(me):h+='<button data-tab=shield>فیلترهای DNS</button><button data-tab=prefs>تنظیمات</button><button data-tab=routing>مسیریابی</button><button data-tab=security>امنیت</button><button data-tab=endpoint>آدرس اتصال</button>'
 h+='</nav><div id=flash data-tabname="'+tab+'" role=status>'+esc(msg)+'</div><section id=users><div class=stats>'
 for k,t,v in [('live','اتصال فعال','—'),('people','کاربر آنلاین','—'),('total','تعداد پروفایل',len(users)),('traffic','مصرف کل کاربران فعلی','—')]:h+=f'<aside><small>{t}</small><strong id={k}>{v}</strong></aside>'
 h+='</div>'+summary+'<p class=sessionAge>در حال دریافت نمونهٔ نشست‌ها…</p><div class=row id=filter><button id=density>نمای فشرده</button><h2>اشتراک‌ها</h2><input id=search type=search aria-label="جست‌وجوی کاربر" placeholder="جست‌وجوی کاربر…"><select id=state aria-label="وضعیت کاربر"><option value="">همه وضعیت‌ها</option><option>فعال</option><option>تعلیق</option><option>منقضی</option><option>اتمام حجم</option><option>آنلاین</option><option>آفلاین</option><option value=unknown>نشست نامشخص</option></select><button data-open=new>ساخت دستی</button><button class=primary data-open=quick>＋ ساخت سریع</button></div>'+bulkbox+'<div class=grid data-rev="'+rev()+'">'
 for n,u in users.items():
  k=ac.cap(u);g=u['limit']/1e9;days=period(n,u);state='تعلیق' if not u['on'] else 'منقضی' if u['end']<=time.time() else 'اتمام حجم' if u['limit'] and u['used']>=u['limit'] else 'فعال'
  h+=f'''<article data-state="{state}" data-user="{n}" data-limit="{k}"><div><div class=row><input type=checkbox class=pick aria-label="انتخاب {n}"><h3 dir=ltr>{n}</h3><span class="{'pill' if state=='فعال' else 'bad'}">{state}</span></div><div class="row detail"><span class=count>{r[n][2]} از {k or 'نامحدود'} اتصال</span><span class=soft><bdi>{endlabel(u)}</bdi></span></div></div><div><progress max={u['limit'] or 1} value={u['used']} {'' if g else 'hidden'}></progress><div class=row><span class=amount>مصرف دوره</span><small>{('سقف %g گیگابایت'%g) if g else 'حجم نامحدود'}</small></div><p class=lifetime></p></div><div class=connPanel id="conn-{n}">{r[n][5]}</div><div class=tools><button class=edit data-open="edit-{n}">ویرایش</button><button type=button data-stable="{portal.stable(n)}">کپی لینک ثابت</button><button type=button data-more aria-expanded=false aria-controls="conn-{n}">جزئیات اتصال</button>'''
  if state=='فعال':h+=btn('get','دانلود فایل',n)
  h+=f'<button data-logs="{n}">سوابق</button>'+btn('off' if u['on'] else 'on','تعلیق' if u['on'] else 'فعال‌سازی',n)+f'</div>'
  h+='<details class=extra><summary>عیب‌یابی، مسیر، گواهی و حذف</summary><div class=tools>'+btn('diagnose','عیب‌یابی اتصال',n)+form('direct',n)+('<input name=enable type=hidden value=no><button>غیرفعال کردن مسیر مستقیم · فایل جدید لازم است</button>' if direct(n) else '<input name=enable type=hidden value=yes><button>فعال کردن مسیر مستقیم · فایل جدید لازم است</button>')+f'</form><button data-open="cert-{n}">تعویض گواهی</button><button class=erase data-open="delete-{n}">حذف کاربر</button></div></details>'
  h+=mod('cert-'+n,'صدور مجدد · '+n,form('reissue',n)+f'<p>ابتدا اشتراک معلق می‌شود. تنها پس از تأیید قطع همهٔ نشست‌ها، فایل قبلی باطل و فایل تازه صادر می‌شود. اگر قطع تأیید نشود، اشتراک معلق می‌ماند.</p><label>نام کاربر را برای تأیید وارد کن<input name=confirm required pattern="{n}"></label><button class=danger>ابطال و صدور مجدد</button></form>')
  h+=mod('delete-'+n,'حذف دائمی · '+n,form('delete',n)+'<p>دسترسی، رمز و فایل‌های اتصال حذف می‌شوند. گزارش‌ها می‌مانند و این نام دوباره قابل استفاده نیست. برای توقف موقت، تعلیق را انتخاب کن.</p><label>برای تأیید، <bdi>'+n+'</bdi> را بنویس<input required name=confirm spellcheck=false pattern="'+n+'" autocomplete=off autocapitalize=none></label><div class=tools><button type=button class=close>انصراف</button><button class=danger>حذف دائمی</button></div></form>')
  content=form('edit',n)+choose+fields(g,days,k)+num('extend','تمدید از پایان اعتبار (روز)',0,730,0).replace(' required','')+calendar+'<p class=soft>برای حذف انقضا، طول دوره را خالی یا صفر بگذار و تاریخ و تمدید انتخاب نکن. برای محدود کردن اشتراک نامحدود، تعداد روز از امروز محاسبه می‌شود. در اشتراک مدت‌دار، تغییر عدد مثبت دوره فقط برای ریست تاریخ است.</p><button class=primary>ذخیره تغییرات</button></form>'
  content+=f'<div class=detail>دورهٔ فعلی · {str(days)+" روز" if days else "نامحدود"}</div><div class=tools>'+btn('reset','ریست حجم',n)+btn('redate','ریست تاریخ',n)+'</div><details><summary>تغییر رمز اشتراک</summary>'+form('password',n)+pw+'<button>ثبت رمز</button></form></details>'
  h+=mod('edit-'+n,'ویرایش · '+n,content)+'</article>'
 h+='</div><p id=empty hidden>کاربری با این نام پیدا نشد.</p></section>'+mod('new','ساخت پروفایل','<form method=post><input type=hidden name=op value=add><input type=hidden name=csrf value="'+csrf+'"><label>نام کاربر (انگلیسی)<input name=n required pattern="[A-Za-z][A-Za-z0-9_\\-]{1,30}" autocomplete=off></label>'+pw+'<p class=soft>۱۴ تا ۶۴ نویسهٔ انگلیسی</p>'+choose+fields(0,0,0)+startopt+calendar+'<button class=primary>ایجاد اشتراک</button></form>')
 h+=mod('quick','ساخت سریع کاربر',form('quick')+'<p>نام کاربری و رمز امن به‌صورت خودکار ساخته می‌شوند.</p>'+choose+fields(0,0,0)+startopt+calendar+'<p role=alert class=bad></p><button class=primary type=submit>ساخت و نمایش مشخصات</button></form><div id=receipt hidden><p>این رمز فقط همین‌جا نمایش داده می‌شود. قبل از بستن، آن را در جای امن کپی کن.</p><textarea readonly dir=auto rows=4 aria-label=مشخصات></textarea><div class=tools><button type=button class=primary id=copyQuick>کپی مشخصات</button><button type=button id=copyName>کپی نام کاربری</button><button type=button id=copyPass>کپی رمز</button><button type=button id=sendInfo>اشتراک‌گذاری</button></div><p role=status></p>'+btn('get','دانلود فایل اتصال')+'</div>')
 h+='<section id=logs hidden><div class=row><div><h2>گزارش فعالیت</h2><small>هر صفحه ۱۵۰ رویداد · به وقت تهران · نگهداری تا ۳۰ روز یا ۱۰٬۰۰۰ رویداد</small></div><button id=logReload>به‌روزرسانی</button></div><div class=box><div id=logDates><label>از تاریخ شمسی<input id=fromDate placeholder="۱۴۰۵/۰۱/۰۱"></label><label>تا تاریخ شمسی<input id=toDate placeholder="۱۴۰۵/۱۲/۲۹"></label></div><div id=logFilters><input type=search aria-label="جست‌وجوی گزارش‌ها" id=logSearch placeholder="نام، آی‌پی یا رویداد…"><select id=logUser aria-label="انتخاب کاربر"><option value="">همهٔ کاربران</option>'+''.join(f'<option value="{esc(n)}">{esc(n)}</option>' for n in sorted(users))+'</select><select id=kind aria-label="نوع رویداد"><option value="">همهٔ رویدادها</option></select><button id=logClear>پاک کردن فیلتر</button></div><div class=row><small id=logResult role=status></small><small id=logStatus role=status></small></div><div id=logPager><button id=later>جدیدتر</button><small id=pageInfo></small><button id=earlier>قدیمی‌تر</button></div><div id=logRows></div></div></section>'
 h+='''<style>#monitor{--neutral:#935300;--mist:#fff1d6;--redbg:#ffe8eb}body.night #monitor{--neutral:#ffd488;--mist:#413423;--redbg:#472331}
#monitor .nh,#monitor .nl,#monitor .nt{display:flex;align-items:center;gap:10px}#monitor .nh,#monitor .nl{justify-content:space-between;flex-wrap:wrap}#monitor .nh{margin:18px 0 14px}#monitor h2,#monitor h3{margin:0}#monitor h3{font-size:16px}#monitor .ni{display:inline-grid;place-items:center;flex:none;width:36px;height:36px;background:var(--soft);color:var(--ink);border-radius:12px}#monitor svg{width:21px;height:21px;vertical-align:middle}#monitor small{color:var(--sub);font-size:13px}#monitor .nb{padding:4px 11px;display:inline-flex;align-items:center;gap:7px;font-size:13px;font-weight:700;border-radius:24px}#monitor .nb:before{content:'';width:7px;height:7px;background:currentColor;border-radius:50%}#monitor .yes{background:var(--tint);color:var(--a)}#monitor .no{background:var(--redbg);color:var(--warn)}#monitor .maybe{background:var(--mist);color:var(--neutral)}#monitor .nc{padding:clamp(14px,2vw,22px);background:var(--card);border:1px solid var(--line);border-radius:18px;min-width:0}#monitor .ng{display:grid;grid-template-columns:1fr 1.35fr;gap:14px;margin:14px 0}#monitor .nl{padding:13px 0;border-bottom:1px solid var(--line)}#monitor .nl:last-child{border:0;padding-bottom:0}#monitor .route{display:grid;align-items:center;grid-template-columns:auto 1fr auto;gap:12px;margin:18px 0}#monitor .end{text-align:center;display:grid;justify-items:center;gap:4px}#monitor .wire{display:flex;align-items:center;gap:10px;color:var(--a);text-align:center;font-weight:700}#monitor .wire:before,#monitor .wire:after{content:'';height:2px;background:currentColor;opacity:.45;flex:1}#monitor .wire.dim{color:var(--neutral)}#monitor .wire.fail{color:var(--warn)}#monitor .metrics{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));background:var(--bg);border-radius:13px;padding:12px 6px;gap:5px;text-align:center}#monitor .metrics b{display:block;font-size:19px}#monitor .meter{display:flex;overflow:hidden;border-radius:12px;height:10px;background:var(--line);margin:16px 0 10px}#monitor .rx{color:var(--ink)}#monitor .tx{color:var(--a)}#monitor .meter span{background:currentColor}#monitor .subline{display:block;margin-top:6px}#monitor bdi{font-variant-numeric:tabular-nums;overflow-wrap:anywhere}#monitor summary{cursor:pointer}#monitor details{margin-top:6px}#monitor #refresh{gap:6px}#monitor .np{margin:10px 0 0;padding:10px 12px;border-radius:10px}#monitor #netError:empty{display:none}#monitor #netError:not(:empty)~#health .yes{color:var(--sub);background:var(--bg)}@media(max-width:710px){#monitor .ng{grid-template-columns:1fr}#monitor .route{gap:6px}#monitor .wire{gap:4px;font-size:14px}#monitor .metrics small{font-size:12px}#monitor .metrics b{font-size:17px}#monitor .nh h2{font-size:19px}}#users article[data-user]{grid-template-columns:minmax(0,1fr) minmax(0,1fr)}#users .connPanel{display:none;grid-column:1/-1;min-width:0;margin:10px 0 4px}#users article.expanded .connPanel{display:block}#users .connectionSummary,#users .linkStats{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:10px}#users .connectionSummary{padding:14px;background:var(--soft);border-radius:13px}#users .connPanel small{color:var(--sub);font-size:13px}#users .connPanel div> bdi{display:block;font-weight:600;font-variant-numeric:tabular-nums;unicode-bidi:isolate;overflow-wrap:anywhere}#users .linkRow{margin-top:10px;border-radius:13px;border:1px solid var(--line);padding:14px}#users .linkStats{grid-template-columns:repeat(4,minmax(0,1fr));margin-top:10px}#users .linkStats>div:nth-child(-n+2) bdi{direction:ltr;text-align:right}#users .linkTag,#users .linkStats>div:nth-child(3) bdi{color:var(--a)}#users .linkStats>div:nth-child(4) bdi,#users [data-more]{color:var(--ink)}#users [data-more]{gap:6px;background:var(--soft)}#users [data-more]:after{content:'';width:7px;height:7px;transform:rotate(45deg);border:solid currentColor;border-width:0 1.8px 1.8px 0;margin-bottom:4px}#users [data-more][aria-expanded=true]:after{transform:rotate(225deg);margin-bottom:-3px}#users.dense article.expanded .connPanel{grid-column:1/-1}#users.dense article[data-user].expanded{grid-template-columns:1fr 1fr}@media(max-width:760px){#users:not(.dense) article[data-user]{grid-template-columns:minmax(0,1fr)}#users .connectionSummary,#users .linkStats{grid-template-columns:repeat(2,minmax(0,1fr));font-size:14px}#users .connectionSummary>div:first-child{grid-column:1/-1}#users .linkRow{padding:10px}#users [data-more]{white-space:nowrap}#users .linkRow>.row{flex-wrap:wrap}}</style><section hidden id=monitor><div class=nh><h2>وضعیت شبکه</h2><button type=button id=refresh><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M20 10a8 8 0 1 0 0 5M20 4v6h-6"/></svg>تازه‌سازی</button></div><div id=netError role=status class="maybe"></div><div id=health>'''+r['_meta']['network']+'</div></section>'
 try:
  applied=json.loads((shield.root/'applied.json').read_text());status='در انتظار اعمال تغییرات' if c!=applied['config'] else f"{applied['count']:,} دامنه · {stamp(applied['ts'])} تهران"
  if sp.call(['systemctl','is-active','--quiet','orvix-dns@15.service']):status='سرویس در دسترس نیست'
 except Exception:status='نامشخص'
 shieldstart=len(h)
 h+='<section id=shield hidden class=box>'+dc.policy_ui(form)+'<h2>فهرست تبلیغات و ردیاب‌ها</h2><p>فهرست محلی · '+status+'</p>'+form('ads')+'<div class=pair><div>'
 for key,title in [('enabled','فعال بودن سرویس مسدودسازی تبلیغات'),('sc','دامنه‌های تبلیغاتی ساندکلاود'),('yt','دامنه‌های تبلیغاتی یوتیوب'),('ig','دامنه‌های تبلیغاتی اینستاگرام')]:h+=f'<label class=switch><input type=checkbox name={key} {"checked" if c[key] else ""}>{title}</label>'
 h+='</div><div>'
 for key,title in [('allow','همیشه مجاز'),('deny','مسدود دستی')]:h+=f'<label>{title}<textarea name={key} rows=3 maxlength=700 placeholder="example.org">{esc(chr(10).join(c[key]))}</textarea></label>'
 h+='</div></div><p>استثناها و مسدودی‌های دستی این بخش فقط برای مشترکانی اعمال می‌شوند که فیلتر تبلیغاتشان روشن است. هر خط یک دامنه، بدون آدرس کامل. استثناهای هر سرویس فقط دامنه‌های اختصاصی را تغییر می‌دهند. تبلیغی که از آدرس خود محتوا پخش شود یا از DNS رمزگذاری‌شده بگذرد ممکن است باقی بماند.</p><button class=primary>ذخیره فیلترها</button></form></section>'
 if not owner(me):h=h[:shieldstart]
 old='<label>رمز فعلی خودت<input type=password name=old autocomplete=current-password required></label>'
 namefield='<label>نام کاربری جدید<input name=target required minlength=2 maxlength=31 autocomplete=off autocapitalize=none></label><p class=soft>۲ تا ۳۱ نویسه، شروع با حرف انگلیسی؛ عدد، خط تیره و زیرخط مجازند.</p>'
 h+='<section id=admins hidden><div class=pair><div><div class=box><h2>حساب من · <bdi>'+me+'</bdi></h2><p>'+('مالک پنل' if owner(me) else 'مدیر کاربران')+'</p>'+form('adminpw')+old+pw+'<button>تغییر رمز و خروج</button></form></div>'
 if owner(me):
  h+='<div class=box><h2>تغییر نام کاربری مالک</h2>'+form('rename')+namefield+old+'<p>بعد از تغییر، با نام جدید و همان رمز و رمزساز وارد شو.</p><button>تغییر نام و خروج</button></form></div>'
 h+='</div><div>'
 if owner(me):
  h+='<div class=box><h2>مدیران کاربران</h2><p>مدیر می‌تواند اشتراک‌ها را ایجاد، ویرایش و حذف کند و گزارش‌ها را ببیند. تنظیمات شبکه و مدیریت مدیران فقط در اختیار مالک است.</p>'
  if not man['ops']:h+='<small>هنوز مدیر دیگری اضافه نکردی.</small>'
  for a in sorted(man['ops']):
   h+='<div class=row><bdi>'+a+'</bdi><button class=off data-open="drop-'+a+'">لغو دسترسی</button></div>'+mod('drop-'+a,'لغو دسترسی · '+a,form('revoke')+'<input type=hidden name=target value="'+a+'">'+old+'<button class=danger>لغو دسترسی مدیر</button></form>')
  h+='</div><div class=box>'
  if sid in pending:
   row=pending[sid];uri='otpauth://totp/ORVIX:'+row['name']+'?secret='+row['key']+'&issuer=ORVIX'
   png=sp.run(['/usr/bin/qrencode','-o','-','-s','4'],input=uri.encode(),capture_output=True,check=True,timeout=4).stdout
   h+='<h2>اتصال رمزساز · '+row['name']+'</h2><p>مدیر جدید تا ۱۰ دقیقه فرصت دارد با برنامهٔ رمزساز خودش تصویر را اسکن کند. کلید را خصوصی نگه دار.</p><img alt="رمزساز مدیر جدید" src="data:image/png;base64,'+b64encode(png).decode()+'"><details><summary>کلید ورود دستی</summary><code>'+row['key']+'</code></details>'+form('activate')+'<label>کد شش‌رقمی مدیر جدید<input name=otp inputmode=numeric required maxlength=6></label><button class=primary>فعال‌سازی مدیر</button></form>'+btn('cancel','لغو درخواست')
  else:h+='<h2>افزودن مدیر</h2>'+form('invite')+namefield+pw+'<p class=soft>رمز مدیر جدید: ۱۴ تا ۶۴ نویسهٔ انگلیسی</p>'+old+'<button class=primary>ادامه و اتصال رمزساز</button></form>'
  h+='</div>'
 else:h+='<div class=box>برای تغییر نام یا سطح دسترسی با مالک پنل هماهنگ کن.</div>'
 h+='</div></div></section>'
 if owner(me):h+='<section id=prefs hidden><div class=box><h2>نشانی پنل</h2>'+form('route')+f'<label>مسیر بعد از ‎/vpn<input name=path value="{esc(prefix)}" required></label><p>با تغییر مسیر، دوباره وارد شو.</p><button>تغییر مسیر</button></form></div></section>'
 h+='<section id=packages hidden><div class=pair><div class=box><h2>پلن‌های اشتراک</h2>'
 for name,(g,days,cap) in plans.items():
  h+=f'<div class=row><div><b>{esc(name)}</b><p>{g or "نامحدود"} گیگ · {str(days)+" روز" if days else "نامحدود"} · {cap or "نامحدود"} اتصال</p></div>'
  if owner(me):h+=form('delplan')+f'<input name=title type=hidden value="{esc(name)}"><button class=off>حذف پلن</button></form>'
  h+='</div>'
 if owner(me):h+='</div><div class=box><h2>افزودن یا ویرایش پلن</h2>'+form('plan')+choose+'<label>نام پلن<input name=title dir=auto maxlength=32 required></label>'+fields(0,0,0)+'<button class=primary>ذخیره پلن</button></form>'
 h+='</div></div><div class=box><h2>ساخت گروهی</h2>'+form('bulkcreate')+num('count','تعداد حساب',2,253)+choose+fields(0,0,0)+startopt+'<button>ساخت و نمایش مشخصات</button><p role=status></p></form><textarea id=batchResult hidden readonly rows=7></textarea><small>رمزها فقط همین‌جا نمایش داده می‌شوند. قبل از خروج آن‌ها را بردار.</small></div></section>'
 h+='<section hidden id=connections class=box><div class=row><h2>نشست‌های آنلاین</h2><button id=renewLive>تازه‌سازی</button></div><p>قطع نشست، دسترسی اشتراک را لغو نمی‌کند. آی‌پی ورودی از HTTPS است؛ حجم ارسال و دریافت مربوط به همین نشست است.</p><p class=sessionAge></p><p id=kickStatus role=status></p><div id=liveRows></div></section>'
 if owner(me):
  nets=paths();updated=jal(P('direct.push').stat().st_mtime) if P('direct.push').exists() else '—'
  h+=f'<section hidden id=routing><div class=pair><div class=box><h2>مسیرهای مستقیم · {len(nets)}</h2><p>آخرین تغییر: {updated} تهران. تغییر از اتصال بعدی اعمال می‌شود. مقصد مستقیم آی‌پی واقعی را می‌بیند.</p>'+form('routedel')+'<label>محدوده‌های فعلی<select name=cidr size=7 required dir=ltr>'+''.join(f'<option>{nw}</option>' for nw in nets)+'</select></label><button class=off>حذف مسیر انتخابی</button></form></div><div class=box><h2>بررسی مسیر</h2>'+form('routecheck')+'<label>آی‌پی مقصد<input name=cidr required placeholder="IPv4"></label><button>بررسی سیاست پیش‌فرض</button><p role=status></p></form><p>نتیجه بر اساس فهرست سرور است، نه تست مسیر روی گوشی.</p>'+form('routeadd')+'<label>محدودهٔ جدید<input name=cidr required placeholder="IPv4/CIDR"></label><p>افزودن مسیر زیاد می‌تواند مانع اتصال شود.</p><button>افزودن مسیر</button></form></div></div></section>'
  h+='<section hidden id=security class=box><h2>نشست‌های مدیریت</h2>'
  for key,row in list(sessions.items()):
   if row[0]>time.time() and version(row[4])==row[3]:h+=f'<div class=row><bdi>{esc(row[4])}</bdi><small>تا {jal(row[0])} تهران · {"وب" if row[2] else "محلی"}</small>'+('نشست فعلی' if key==sid else form('webout')+f'<input type=hidden name=tag value="{sessiontag(key)}"><button>خروج از نشست</button></form>')+'</div>'
  h+='</section>'
 h+=mod('results','بررسی اتصال','<pre id=diagnosis></pre>')
 if owner(me):
  addr=P('endpoint').read_text().strip();host,port=addr.split();seen=hashlib.sha256(addr.encode()).hexdigest();prior=P('endpoint.previous.txt');secret='<label>رمز فعلی مالک<input name=old type=password autocomplete=current-password required></label><input type=hidden name=seen value="'+seen+'">'
  h+='<section id=endpoint hidden><div class=pair><div class=box><h2>آدرس اتصال پروفایل‌ها</h2><p>مقصد فعلی (TCP)</p><code>'+esc(host)+':'+esc(port)+'</code><p>آخرین تغییر: '+jal(P('endpoint').stat().st_mtime)+' تهران</p><p>این گزینه فقط مقصد داخل فایل‌های جدید را تغییر می‌دهد. آدرس داخلی HTTPS، سرویس ورودی و فایل نصب‌شده روی دستگاه‌ها تغییر نمی‌کنند.</p><p>ابتدا مطمئن شو مقصد جدید به سرویس ورودی وصل است. سپس از تب «پرتال کاربران» نشانی ورود را بفرست تا کاربران فایل تازه را دانلود و وارد کنند.</p>'
  if prior.exists():h+=form('undoendpoint')+'<h3>بازگشت به مقصد قبلی</h3><code>'+esc(prior.read_text())+'</code>'+secret+'<button>بازگردانی آدرس قبلی</button></form>'
  h+='</div><div class=box><h2>تغییر مقصد</h2>'+form('setendpoint')+'<label>آی‌پی عمومی IPv4 یا دامنه<input name=host dir=ltr autocapitalize=none spellcheck=false required maxlength=253 value="'+esc(host)+'"></label><label>پورت ورودی<input name=port type=number required min=1 max=65535 value="'+esc(port)+'"></label>'+secret+'<button class=primary>ذخیره برای پروفایل‌های جدید</button></form></div></div></section>'
 h+='<section hidden id=portal>'+portal.ui(globals(),csrf,me)+'</section></main>'
 return h+'<script nonce="'+nonce+'">'+'''const $=s=>document.querySelector(s),all=s=>Array.from(document.querySelectorAll(s));let cards=all('[data-user]'),fmt=x=>x.toLocaleString('fa-IR',{maximumFractionDigits:2}),bytes=x=>x>=1e9?fmt(x/1e9)+' گیگابایت':x>=1e6?fmt(x/1e6)+' مگابایت':fmt(x)+' بایت';
 document.body.classList.toggle('night',(localStorage.getItem('mvtheme')|| (matchMedia('(prefers-color-scheme:dark)').matches?'night':'day'))==='night');$('#theme').onclick=()=>localStorage.setItem('mvtheme',document.body.classList.toggle('night')?'night':'day');
 const lu=$('#logUser'),lq=$('#logSearch'),lr=$('#logRows'),ls=$('#logStatus'),lt=$('[data-tab=logs]');let seq=0,priorY=0;
 let offset2=0,timer2;function logParams(){return new URLSearchParams({offset:offset2,term:lq.value.trim(),kind:$('#kind').value,from:$('#fromDate').value,to:$('#toDate').value})}
 function queryLogs(){offset2=0;clearTimeout(timer2);timer2=setTimeout(readLogs,240)}
 function filterLogs(){const count=Number($('#kind').dataset.count||0);const empty=lr.querySelector('.none');if(empty)empty.hidden=count!==0;$('#logResult').textContent=fmt(count)+' رویداد';$('#pageInfo').textContent=fmt(count?offset2+1:0)+' تا '+fmt(Math.min(offset2+150,count));$('#earlier').disabled=offset2+150>=count;$('#later').disabled=offset2===0}
 $('#earlier').onclick=()=>{offset2+=150;readLogs()};$('#later').onclick=()=>{offset2=Math.max(0,offset2-150);readLogs()};$('#fromDate').onchange=$('#toDate').onchange=queryLogs;

 async function readLogs(){const req=++seq,old=$('#kind').value,opened=!!lr.querySelector('details[open]');ls.textContent='در حال دریافت…';lr.setAttribute('aria-busy','true');try{const response=await fetch(location.pathname+'/events'+(lu.value?'/'+encodeURIComponent(lu.value):'')+'?'+logParams(),{cache:'no-store'});if(req!==seq)return;if(response.status===401)return location.reload();if(!response.ok)throw Error();const temp=document.createElement('template');temp.innerHTML=await response.text();if(req!==seq)return;let k=temp.content.querySelector('#kind');if(!k)throw Error();$('#kind').replaceWith(k);if([...k.options].some(o=>o.value===old))k.value=old;k.onchange=queryLogs;lr.replaceChildren(temp.content);lr.querySelector('details').open=opened;filterLogs();ls.textContent='به‌روز شده در '+new Date().toLocaleTimeString('fa-IR',{timeZone:'Asia/Tehran'})}catch{if(req===seq)ls.textContent='دریافت گزارش‌ها ناموفق بود. تاریخ شمسی و اتصال را بررسی کن.'}finally{if(req===seq)lr.removeAttribute('aria-busy')}}
 function scopeLogs(n){offset2=0;$('#fromDate').value=$('#toDate').value='';lu.value=n;lr.replaceChildren();$('#logResult').textContent='';$('#kind').value='';lq.value=''}
 function logHash(){return '#logs'+(lu.value?'/'+lu.value:'')}
 function logRoute(){let m=location.hash.match(/^#logs(?:[/]([a-zA-Z][a-zA-Z0-9_-]{1,30}))?$/);if(!m)return false;let n=m[1]||'';if(n!==lu.value)scopeLogs(n);return true}
 lu.onchange=()=>{offset2=0;lr.replaceChildren();$('#logResult').textContent='';history.replaceState(null,'',logHash());readLogs()};lq.oninput=queryLogs;$('#logReload').onclick=readLogs;$('#logClear').onclick=()=>{scopeLogs('');history.replaceState(null,'',logHash());readLogs();lq.focus()};
 let byUser=false; let traversing=false;all('[data-tab]').forEach(b=>b.onclick=()=>{let was=!$('#logs').hidden,logs=b===lt;if(logs&&!was){priorY=scrollY;if(!byUser&&!traversing&&!location.hash)scopeLogs('')}byUser=false;all('section').forEach(s=>s.hidden=s.id!==b.dataset.tab);all('[data-tab]').forEach(t=>{t.classList.toggle('active',t===b);t.setAttribute('aria-pressed',String(t===b))});if(logs){if(!traversing&&location.hash!==logHash())history.pushState(null,'',logHash());readLogs();scrollTo(0,0)}else if(was){if(!traversing)history.replaceState(null,'',location.pathname);scrollTo(0,b.dataset.tab==='users'?priorY:0)}});
 all('[data-logs]').forEach(b=>b.onclick=()=>{byUser=true;scopeLogs(b.dataset.logs);lt.click()});window.addEventListener('popstate',()=>{traversing=true;(logRoute()?lt:$('[data-tab=users]')).click();traversing=false});
function wireCards(){all('[data-open]').forEach(b=>b.onclick=()=>document.getElementById(b.dataset.open).showModal());all('.close:not(#quick .close)').forEach(b=>b.onclick=()=>b.closest('dialog').close()); all('[data-logs]').forEach(b=>b.onclick=()=>{byUser=true;scopeLogs(b.dataset.logs);lt.click()});}wireCards();
 const note=$('#flash');if(note.textContent)note.className='flash';let chosen=note.textContent?note.dataset.tabname:(sessionStorage.getItem('mvtab')||note.dataset.tabname);if(note.dataset.tabname==='admins')chosen='admins';else if(logRoute())chosen='logs';all('[data-tab]').forEach(b=>{b.addEventListener('click',()=>{sessionStorage.setItem('mvtab',b.dataset.tab);if(note.dataset.tabname!==b.dataset.tab)note.hidden=true});if(b.dataset.tab===chosen)queueMicrotask(()=>b.click())});
 const sessionFilters={'آنلاین':'yes','آفلاین':'no',unknown:'unknown'};
 function apply(){let v=$('#state').value;cards.forEach(a=>a.hidden=!a.dataset.user.toLowerCase().includes($('#search').value.trim().toLowerCase())||!!v&&(sessionFilters[v]?a.dataset.online!==sessionFilters[v]:a.dataset.state!==v));$('#empty').hidden=cards.some(a=>!a.hidden);$('#empty').textContent=cards.length?(sessionFilters[v]&&sessionFilters[v]!=='unknown'&&!sessionsFresh?'نمونهٔ تازه برای این فیلتر در دسترس نیست.':'نتیجه‌ای پیدا نشد. نام یا وضعیت را تغییر بده.'):'هنوز کاربری نداری. از «ساخت پروفایل» شروع کن.'}
 let sessionsFresh=false;$('#search').oninput=$('#state').onchange=apply;apply();
const [today,months,lastDay]='''+months()+''',fa=n=>n.toLocaleString('fa-IR',{useGrouping:false}),pad=n=>String(n).padStart(2,'0');
function bindCal(root){root.querySelectorAll('.cal').forEach(el=>{let pos=0,f=el.closest('form'),date=f.elements.until,ext=f.elements.extend,summary=el.querySelector('summary'),label=summary.textContent,grid=el.querySelector('.dates'),[prev,next]=el.querySelectorAll('.chooser button');function draw(){let [y,m,first,total]=months[pos];el.querySelector('strong').textContent='فروردین اردیبهشت خرداد تیر مرداد شهریور مهر آبان آذر دی بهمن اسفند'.split(' ')[m-1]+' '+fa(y);prev.disabled=!pos;next.disabled=pos===months.length-1;grid.replaceChildren();for(let i of ['ش','ی','د','س','چ','پ','ج',...Array(first).fill('')]){let s=document.createElement('span');s.textContent=i;grid.append(s)}for(let i=1;i<=total;i++){let day=y+'/'+pad(m)+'/'+pad(i),b=document.createElement('button');b.type='button';b.textContent=fa(i);b.disabled=day<today||day>lastDay;b.setAttribute('aria-label',day);b.setAttribute('aria-pressed',day===date.value);if(day===today)b.classList.add('today');if(day===date.value)b.classList.add('primary');b.onclick=()=>{date.value=day;summary.textContent='قطع دسترسی: '+day;if(ext){ext.value=0;ext.disabled=true}draw()};grid.append(b)}}prev.onclick=()=>{pos--;draw()};next.onclick=()=>{pos++;draw()};el.querySelector('.unset').onclick=()=>{date.value='';summary.textContent=label;if(ext)ext.disabled=false;draw()};el.ontoggle=()=>{if(el.open)draw()}});}bindCal(document);

const quick=$('#quick'),qform=quick.querySelector('form'),receipt=$('#receipt'),out=receipt.querySelector('textarea'),send=qform.querySelector('[type=submit]');
qform.onsubmit=async e=>{e.preventDefault();if(send.disabled)return;send.disabled=true;let err=qform.querySelector('[role=alert]');err.textContent='در حال ساخت…';try{let r=await fetch(location.pathname,{method:'POST',headers:{'X-Panel':'inline'},body:new URLSearchParams(new FormData(qform))});if(!r.ok){err.textContent=(await r.json()).error;return}if(!r.headers.get('content-type').includes('application/json'))throw Error();let x=await r.json();out.value=['نام کاربری: '+x.n,'رمز عبور: '+x.pw,'انقضا به وقت تهران: '+x.end].join('\\n');receipt.querySelector('[name=n]').value=x.n;qform.hidden=true;receipt.hidden=false;$('#copyQuick').focus()}catch{err.textContent='ساخت تأیید نشد. قبل از تلاش دوباره، فهرست کاربران و تاریخ انتخابی را بررسی کن.'}finally{send.disabled=false}};
$('#copyQuick').onclick=async()=>{let s=receipt.querySelector('[role=status]');try{await navigator.clipboard.writeText(out.value);s.textContent='مشخصات کپی شد.'}catch{out.focus();out.select();s.textContent='متن انتخاب شد؛ گزینهٔ کپی را بزن.'}};
quick.oncancel=e=>{if(send.disabled)e.preventDefault()};quick.querySelector('.close').onclick=()=>{if(!send.disabled)quick.close()};quick.onclose=()=>{if(!receipt.hidden){out.value='';receipt.hidden=true;location.reload()}};window.addEventListener('pagehide',()=>{out.value=''});
for(const [key,i] of [['copyName',0],['copyPass',1]])$('#'+key).onclick=async()=>{try{await navigator.clipboard.writeText(out.value.split(String.fromCharCode(10))[i].split(': ')[1]);receipt.querySelector('[role=status]').textContent='کپی شد.'}catch{out.select()}};$('#sendInfo').onclick=async()=>{if(!navigator.share)return $('#copyQuick').click();try{await navigator.share({text:out.value})}catch{}};
let busyUI=false;const csrf2=$('input[name=csrf]').value;
function noteError(f,text){let p=f.querySelector('.inlineErr');if(!p){p=document.createElement('p');p.className='inlineErr';p.setAttribute('role','alert');f.append(p)}p.textContent=text;p.scrollIntoView({block:'nearest'})}
async function request2(data){const r=await fetch(location.pathname,{method:'POST',headers:{'X-Panel':'inline'},body:new URLSearchParams(data)});if(r.redirected){location.href=r.url;return null}if(!r.ok){let text='عملیات انجام نشد. ورودی را بررسی کن.';try{let body=await r.json();if(body.disconnect==='failed')return body;text=body.error||text}catch{}throw Error(text)}return r.headers.get('content-type')?.includes('application/json')?await r.json():{}}
const pick=()=>all('.pick:checked').map(i=>i.closest('article').dataset.user);
function counts2(){$('#selected').textContent=fmt(pick().length)}
$('#checkAll').onchange=e=>{cards.forEach(c=>{if(!c.hidden)c.querySelector('.pick').checked=e.target.checked});counts2()};
const bulkForm=$('#batch form'),bulkReceipt=$('#bulkReceipt');
const bulkKey='orvix-bulk:'+location.pathname+':'+bulkReceipt.dataset.actor;
const bulkLabels={extend:'تمدید روزانه',extra:'افزایش حجم',on:'فعال‌سازی',off:'تعلیق',applyplan:'تغییر پلن'};
const bulkReasons={not_found:'حساب پیدا نشد',waiting:'اشتراک هنوز شروع نشده',date_limit:'بیش از ۷۳۰ روز',unlimited:'حجم نامحدود است',volume_limit:'بیش از سقف حجم',active_limit:'اتصال فعال بیش از سقف پلن است',plan_changed:'پلن عوض شده است',not_started:'هنوز اجرا نشده'};
let bulkLast=null;
function bulkRemember(){try{if(bulkLast)sessionStorage.setItem(bulkKey,JSON.stringify(bulkLast));else sessionStorage.removeItem(bulkKey)}catch{}}
function bulkShow(rows){
 bulkReceipt.replaceChildren();$('#bulkReplay').hidden=$('#bulkNew').hidden=!bulkLast;$('#bulkRetry').hidden=!rows?.some(x=>x.status==='failed');
 for(const key of ['#bulkRetry','#bulkNew','#bulkReplay']){let b=$(key);b.style.display=b.hidden?'none':''}
 if(!bulkLast)return;
 const line=(s,bad=false)=>{let p=document.createElement('p');p.textContent=s;if(bad)p.className='bad';bulkReceipt.append(p)};
 let {job,id}=bulkLast;
 line('آخرین درخواست: '+bulkLabels[job.action]+' '+(job.amount||job.plan||'')+' · '+id);
 if(!rows){line('برای پیگیری، همان درخواست را دوباره بفرست. اگر هنوز اجرا نشده باشد اجرا می‌شود.');line(job.names);return}
 for(const r of rows){
  let text=r.status==='success'?(r.new_file_required?'موفق · گواهی تازه صادر شد؛ فایل جدید را دریافت و وارد کن.':'موفق · فایل تازه لازم نیست.'):r.status==='failed'?'ناموفق · '+(bulkReasons[r.reason]||'ورودی را بررسی کن'):'نامشخص · حساب و گواهی را دستی بررسی کن؛ تکرار نکن.';
  line(r.n+' — '+text+(r.audit_warning?' · ثبت گزارش کامل نشد.':''),r.status!=='success'||r.audit_warning);
 }
}
function bulkFields(){
 let f=bulkForm.elements,mode=f.action.value;
 f.amount.disabled=!['extend','extra'].includes(mode);f.amount.required=!f.amount.disabled;
 f.amount.step=mode==='extend'?'1':'any';f.amount.min=mode==='extend'?'1':'0.001';f.amount.max=mode==='extend'?'730':'100000';
 f.plan.disabled=mode!=='applyplan';f.plan.required=!f.plan.disabled;
}
bulkForm.elements.action.onchange=bulkFields;bulkFields();
try{bulkLast=JSON.parse(sessionStorage.getItem(bulkKey));if(bulkLast)$('#batch').open=true}catch{bulkLast=null}
bulkShow();
async function bulkSend(how){
 if(busyUI)return;
 let f=bulkForm,job=bulkLast?.job;
 if(how==='submit'){
  job={action:f.elements.action.value,names:[...new Set(pick())].sort().join(',')};
  if(!job.names)return noteError(f,'اول کاربر انتخاب کن.');
  for(let k of ['amount','plan'])if(!f.elements[k].disabled)job[k]=f.elements[k].value;
  if(JSON.stringify(job)===JSON.stringify(bulkLast?.job))how='replay';
 }
 if(!job)return;
 let label=how==='retry'?'فقط موارد ناموفق آخرین درخواست دوباره اجرا شوند؟':how==='replay'?'همان درخواست پیگیری شود؟ اگر قبلاً ارسال نشده باشد اجرا می‌شود.':(bulkLast?'درخواست تازه و مستقل است؛ نتیجهٔ قبلی را بررسی کرده‌ای؟ ':'')+bulkLabels[job.action]+' برای '+fmt(job.names.split(',').length)+' حساب اجرا شود؟';
 if(!confirm(label))return;
 if(how==='submit'){
  let id=Math.floor(Date.now()/1000)+'-'+Array.from(crypto.getRandomValues(new Uint8Array(16)),x=>x.toString(16).padStart(2,'0')).join('');
  bulkLast={job,id};bulkRemember();
 }
 const data=new URLSearchParams({...job,op:'bulk',csrf:csrf2,request_id:bulkLast.id,retry_failed:how==='retry'?'1':'0'});
 if(data.toString().length>=16384)return noteError(f,'تعداد انتخاب‌ها را کاهش بده.');
 busyUI=true;f.querySelector('.inlineErr')?.remove();bulkShow();
 try{
  let r=await request2(data);if(!r?.rows||r.request_id!==bulkLast.id)throw Error('پاسخ تأیید نشد.');bulkShow(r.rows);
 }catch(ex){noteError(f,(ex instanceof TypeError?'ارتباط برقرار نشد.':ex.message)+' برای دریافت نتیجه همان درخواست را پیگیری کن.')}
 finally{busyUI=false;load()}
}
$('#bulkRetry').onclick=()=>bulkSend('retry');$('#bulkReplay').onclick=()=>bulkSend('replay');
$('#bulkNew').onclick=()=>{if(!busyUI&&confirm('نتیجهٔ قبلی بررسی شد؟ ارسال بعدی حتی با همان مقادیر دوباره اعمال می‌شود.')){bulkLast=null;bulkRemember();bulkShow()}};
function density(v){$('#users').classList.toggle('dense',v);$('#density').textContent=v?'نمای کارتی':'نمای فشرده';localStorage.setItem('density',v?'1':'0')}
$('#density').onclick=()=>density(!$('#users').classList.contains('dense'));density(localStorage.getItem('density')==='1');
document.addEventListener('change',e=>{const x=e.target;if(x.matches('.pick'))counts2();if(x.matches('.planpick')&&x.value){const f=x.form.elements,[gb,days,slots]=x.selectedOptions[0].dataset.spec.split(',');if(f.gb){f.gb.value=gb;f.days.value=days;f.slots.value=slots}if(f.title?.tagName==='INPUT')f.title.value=x.value}if(x.name==='waiting'){let cal=x.form.querySelector('.cal');if(cal){cal.hidden=x.checked;if(x.checked)cal.querySelector('.unset').click()}}});
function expandCard(c,on){c.classList.toggle('expanded',on);let b=c.querySelector('[data-more]');b.setAttribute('aria-expanded',String(on));b.textContent=on?'بستن جزئیات':'جزئیات اتصال'}
document.addEventListener('click',e=>{let b=e.target.closest('[data-more]');if(b){let c=b.closest('article');expandCard(c,!c.classList.contains('expanded'))}});
async function act(e){let f=e.target,op=f.elements.op?.value;if(!op||['get','quick','logout','login'].includes(op))return;if(op==='bulk'){e.preventDefault();return bulkSend('submit')}if(op==='export'){f.elements.names.value=pick().join(',');if(!pick().length){e.preventDefault();noteError(f,'اول کاربر انتخاب کن.');return}if(op==='export')return}
if(!['setendpoint','undoendpoint','bulkcreate','plan','delplan','off','on','add','password','reset','redate','edit','delete','routecheck','routeadd','routedel','webout','kick','kickall','diagnose','reissue','direct','route','ads','invite','activate','cancel','revoke','rename','adminpw'].includes(op))return;
e.preventDefault();if(busyUI)return;let msg={setendpoint:'مقصد فایل‌های اتصال جدید عوض شود؟',undoendpoint:'مقصد قبلی بازگردانی شود؟',reset:'مصرف این دوره صفر شود؟',redate:'دوره از امروز شروع شود؟',off:'دسترسی معلق شود؟',delplan:'پلن حذف شود؟',kick:'نشست قطع شود؟',kickall:'همه نشست‌های این کاربر قطع شوند؟',route:'مسیر پنل تغییر کند؟',routedel:'این مسیر مستقیم حذف شود؟',webout:'نشست مدیریت بسته شود؟',plan:'پلن با این نام ذخیره یا جایگزین شود؟'}[op];if(msg&&!confirm(msg))return;busyUI=true;let btn=e.submitter;if(btn)btn.disabled=true;f.querySelector('.inlineErr')?.remove();try{let data=new URLSearchParams(new FormData(f));if(op==='bulkcreate'){let count=Number(data.get('count')),box=$('#batchResult');if(box.value&&!confirm('مشخصات قبلی را کپی کردی؟'))return;box.hidden=false;box.value='';data.set('count','1');for(let i=0;i<count;i++){const r=await request2(data);if(!r?.items?.length)throw Error('ساخت متوقف شد. موارد ساخته‌شده را بردار.');const x=r.items[0];box.value+=x.n+'  |  '+x.pw+'  |  '+x.end+'\\n';f.querySelector('[role=status]').textContent=fmt(i+1)+' از '+fmt(count)}return}
let r=await request2(data);if(!r)return;if(op==='diagnose'){$('#diagnosis').textContent=r.message;$('#results').showModal();return}if(op==='routecheck'){f.querySelector('[role=status]').textContent=r.message;return}if(['kick','kickall'].includes(op)){$('#kickStatus').textContent=r.message;busyUI=false;await load();return}location.reload()}catch(ex){noteError(f,ex.message)}finally{if(btn)btn.disabled=false;busyUI=false}}
document.addEventListener('submit',act);
const safe=s=>String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
function drawSummary(m){$('#todayBytes').textContent=bytes(m.today);$('#monthBytes').textContent=bytes(m.month);$('#speed').textContent=m.online===null?'نامشخص':'↑ '+bytes(m.up)+' · ↓ '+bytes(m.down)+' / ثانیه';$('#netSummary').textContent='نشست فعال: '+(m.online===null?'—':fa(m.online.length));$('#since').textContent='ثبت از '+m.since+' تهران · خاکستری: بدون نمونه';const max=Math.max(1,...m.series.map(x=>x[1]||0));$('#bars').innerHTML=m.series.map(([h,v])=>`<i class="${v===null?'gap':''}" title="${fmt(h)}:۰۰ · ${v===null?'بدون نمونه':bytes(v)}" style="height:${100*(v||0)/max}%"></i>`).join('');$('#attention').textContent='انقضا تا ۳ روز: '+(m.expiring.join('، ')||'—')+' · مصرف بالای ۸۰٪: '+(m.low.join('، ')||'—');
if(m.online===null||(!$('#connections').hidden&&!busyUI)){const kickform=(n,id,op,t)=>`<form method=post><input type=hidden name=op value="${op}"><input type=hidden name=n value="${safe(n)}"><input type=hidden name=csrf value="${csrf2}"><input type=hidden name=which value="${safe(id)}"><button class=off>${t}</button></form>`;$('#liveRows').innerHTML=!m.online?'گزارش نشست‌ها در دسترس نیست.':!m.online.length?'نشست فعالی وجود ندارد.':m.online.map(([n,id,ip,peer,at,tx,rx,age])=>`<article><h3>${safe(n)}</h3><p>ورودی: <bdi>${safe(peer)}</bdi> · داخلی: <bdi>${safe(ip)}</bdi><br>از ${safe(at)} · ${fmt(Math.floor(age/60))} دقیقه · ارسال ${bytes(tx)} · دریافت ${bytes(rx)}</p><div class=tools>${kickform(n,id,'kick','قطع این نشست')+kickform(n,'','kickall','قطع همهٔ نشست‌های کاربر')}</div></article>`).join('')}}
$('#renewLive').onclick=()=>load();$('[data-tab=connections]').addEventListener('click',()=>load());
async function syncCards(m){const grid=$('#users .grid');if(grid.dataset.rev===m.rev||busyUI||$('dialog[open]'))return;let res=await fetch(location.pathname);if(!res.ok)return;let temp=new DOMParser().parseFromString(await res.text(),'text/html'),g=temp.querySelector('#users .grid');if(!g||$('dialog[open]')||busyUI)return;let delivered=$('#portalReceipt');if(!delivered||delivered.hidden){let list=$('#portal select[name=n]'),fresh=temp.querySelector('#portal select[name=n]');if(list&&fresh){let val=list.value;list.innerHTML=fresh.innerHTML;if([...list.options].some(o=>o.value===val))list.value=val}}let chosen=new Set(pick()),expanded=new Set(cards.filter(x=>x.classList.contains('expanded')).map(x=>x.dataset.user));grid.replaceWith(g);cards=all('[data-user]');for(let c of cards){c.querySelector('.pick').checked=chosen.has(c.dataset.user);expandCard(c,expanded.has(c.dataset.user))}let oldUser=lu.value;lu.innerHTML=temp.querySelector('#logUser').innerHTML;lu.value=oldUser;wireCards();bindCal(g);counts2();apply()}

 function show(r){sessionsFresh=r._meta.sessionState==='fresh';let a=0,b=0,c=0,valid=sessionsFresh;const expanded=$('#netDetails')?.open;$('#health').innerHTML=r._meta.network;if(expanded&&$('#netDetails'))$('#netDetails').open=true;$('#netError').textContent='';cards.forEach(x=>{if(!Object.hasOwn(r,x.dataset.user))return;let [info,used,count,total,state]=r[x.dataset.user];if(state!==x.dataset.state){note.hidden=false;note.className='flash';note.textContent='وضعیت حساب تغییر کرد. برای نمایش اطلاعات جدید صفحه را تازه کن.';x.dataset.state=state;let badge=x.querySelector('.pill,.bad');badge.textContent=state;badge.className=state==='فعال'?'pill':'bad';if(x.querySelector('.get'))x.querySelector('.get').disabled=state!=='فعال'}x.dataset.online=!sessionsFresh?'unknown':count>0?'yes':'no';let panel=x.querySelector('.connPanel');if(panel&&(!sessionsFresh||!panel.contains(document.getSelection()?.anchorNode)))panel.innerHTML=r[x.dataset.user][5];x.querySelector('progress').value=used;x.querySelector('.amount').textContent=bytes(used);x.querySelector('.count').textContent=fmt(+count||0)+(+x.dataset.limit?' از '+fmt(+x.dataset.limit)+' اتصال':' اتصال · نامحدود');x.querySelector('.lifetime').textContent='از ابتدا: '+bytes(total);if(!Number.isFinite(+count)){valid=false;x.querySelector('.count').textContent='نامشخص'}a+=+count;b+=count>0;c+=total});apply();$('#live').textContent=valid?fmt(a):'—';$('#people').textContent=valid?fmt(b):'—';$('#total').textContent=fmt(cards.length);$('#traffic').textContent=bytes(c);sampleLabel(r._meta)}
 let sampleTimer,liveSeq=0;
 function sampleLabel(m){
  const state={fresh:'تازه',stale:'قدیمی؛ در انتظار نمونهٔ تازه',missing:'در دسترس نیست',invalid:'ناقص یا نامعتبر'}[m.sessionState];
  const label='نمونهٔ نشست‌ها: '+state+(m.sessionAge==null?'':' · '+fmt(Math.max(0,m.sessionAge))+' ثانیه پیش');
  for(let el of all('.sessionAge,#now'))el.textContent=label;
 }
 function expireSample(m){
  sessionsFresh=false;sampleLabel(m);
  $('#liveRows').textContent='وضعیت نشست‌ها نامشخص است.';
  $('#people').textContent=$('#live').textContent=$('#speed').textContent='—';
  for(const el of all('#health .metrics b').slice(1))el.textContent='—';
  for(const x of cards){x.dataset.online='unknown';x.querySelector('.count').textContent='نامشخص';x.querySelector('.connPanel').textContent='وضعیت نشست‌ها نامشخص است.'}
  apply();
 }
 async function load(){const seq=++liveSeq;try{let r=await fetch('/live');if(r.status===401)return location.reload();if(!r.ok)throw Error();let r2=await r.json(),m=r2._meta;if(seq!==liveSeq)return;await syncCards(m);if(seq!==liveSeq)return;clearTimeout(sampleTimer);drawSummary(m);show(r2);
 if(sessionsFresh)sampleTimer=setTimeout(()=>expireSample({sessionState:'stale',sessionAge:m.sessionMaxAge}),Math.max(0,m.sessionMaxAge-m.sessionAge)*1000)
 }catch{if(seq!==liveSeq)return;clearTimeout(sampleTimer);$('#netError').textContent='به‌روزرسانی انجام نشد؛ اطلاعات زیر مربوط به آخرین دریافت است.';expireSample({sessionState:'missing'})}}
 $('#refresh').onclick=load;load();setInterval(()=>{if(!document.hidden)load()},5000)'''+portal.js()+'''</script></html>'''
from http.cookies import SimpleCookie
import sys,csv
sys.path.insert(0,'/opt/orvix/app')
import access as ac,shield,portal,dnschoices as dc
SESSION_TTL=7*24*60*60
sample={};rates={};origin='https://'+P('authority').read_text().strip()
labels={'edit':'ویرایش','renew':'تمدید گواهی؛ دانلود دوباره لازم است','reset':'ریست مصرف','archive':'انتقال مصرف به سابقه','redate':'شروع دوباره دوره','full':'رد اتصال اضافه','ads':'تغییر فیلتر','route':'تغییر مسیر پنل','login':'ورود مدیر','logout':'خروج مدیر','loginfail':'ورود ناموفق مدیر','connect':'اتصال','disconnect':'قطع اتصال','denied':'رد اعتبار اشتراک','verified':'احراز هویت اشتراک','off':'تعلیق','on':'فعال‌سازی','get':'دریافت پروفایل','add':'ایجاد اشتراک','password':'تغییر رمز اشتراک','adminpw':'تغییر رمز مدیر'}
labels.update(invite='در انتظار تأیید رمزساز',activate='مدیر فعال شد',cancel='درخواست لغو شد',rename='تغییر نام مالک',revoke='دسترسی مدیر لغو شد',delete='حذف کاربر')
import hashlib,ipaddress,tempfile,shutil
from datetime import timedelta
sessionfile=P('auth/web-sessions.json')
def sidkey(s):return hashlib.sha256(s.encode()).hexdigest()
class Sessions(dict):
 def flush(self):save(sessionfile,json.dumps(self))
 def __setitem__(self,k,v):super().__setitem__(k,v);self.flush()
 def __delitem__(self,k):super().__delitem__(k);self.flush()
 def pop(self,k,default=None):
  result=super().pop(k,default)
  if result:self.flush()
  return result
 def clear(self):super().clear();self.flush()
sessions=Sessions()
if sessionfile.exists():
 for key,v in json.loads(sessionfile.read_text()).items():
  if v[0]>time.time():
   if isinstance(v[3],list):v[3]=tuple(v[3])
   dict.__setitem__(sessions,key,v)
plansfile=P('plans.json');plans=json.loads(plansfile.read_text()) if plansfile.exists() else {'آزمایشی':[1,1,1],'اقتصادی':[30,30,1],'استاندارد':[100,30,2],'خانوادگی':[300,30,5],'ویژه':[0,30,0]}
labels.update(plan='ذخیره پلن',delplan='حذف پلن',reissue='تعویض گواهی',kick='قطع نشست',kickall='قطع همه نشست‌ها',direct='مسیریابی اشتراک',routeadd='افزودن مسیر',routedel='حذف مسیر',webout='بستن نشست مدیریت',bulk='عملیات گروهی',export='خروجی اکسل',bulkcreate='ساخت گروهی')
def endlabel(u):return 'نامحدود' if u['end']==NEVER else 'از اولین اتصال، '+str(u['days'])+' روز' if u.get('waiting') else jal(u['end'])
def audit2(me,op,n,detail=''):
 ac.audit(n,op,peer='مدیر: '+me+(' · '+detail if detail else ''))
def rev():return hashlib.sha256(json.dumps([(n,u['on'],u['limit'],ac.cap(u),u['end'],u.get('days'),bool(u.get('waiting')),u['used']>=u['limit'] if u['limit'] else False) for n,u in users.items()]).encode()).hexdigest()[:16]
def paths():
 return [ipaddress.IPv4Network((r.split()[2],r.split()[3])) for r in ac.routes('').splitlines()]
def direct(n):return not P('auth',n+'.no-direct').exists()
def checkuser(n):
 if n not in users:raise PanelError('کاربر پیدا نشد. فهرست را تازه کن.')
 return users[n]
def diag(n):
 u=checkuser(n);v=ac.cap(u);r=online();busy=ac.db.execute('select count(*) from leases where n=?',(n,)).fetchone()[0]
 valid=not sp.run(['openssl','verify','-purpose','sslclient','-CAfile','ca.pem','users/'+n+'.pem'],capture_output=True,timeout=4).returncode
 out=[('وضعیت اشتراک',u['on']),('اعتبار زمانی',u['end']>time.time()),('حجم باقی‌مانده',not u['limit'] or u['used']<u['limit']),('ظرفیت اتصال جدید',not v or busy<v),('گواهی معتبر',valid),('فایل مجوز و رمز',P('ccd',n).exists() and ac.credential(n).exists()),('گزارش زندهٔ نشست‌ها',r is not None)]
 out.append(('رابط شبکه',P('/sys/class/net/tunorvix').is_dir()))
 lines=[('✓ ' if ok else '⚠ ')+name for name,ok in out];lines.append('اتصال‌های رزروشده: '+str(busy)+' | سقف: '+str(v or 'نامحدود'));lines.append('آخرین رویدادها:')
 for t,op in ac.db.execute('select t,op from events where n=? order by id desc limit 5',(n,)):lines.append(jal(t)+' · '+labels.get(op,op))
 return chr(10).join(lines)
def mgcommand(command,deadline=None):
 if deadline is None:deadline=time.monotonic()+3
 status=command=='status 2'
 with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as sock:
  def budget():
   left=deadline-time.monotonic()
   if left<=0:raise TimeoutError()
   sock.settimeout(left)
  budget();sock.connect('/run/orvix-management/openvpn.sock')
  with sock.makefile('rb') as f:
   budget();f.readline(4096);budget();sock.sendall((command+'\n').encode());rows=[];header=False
   for _ in range(2048):
    budget();raw=f.readline(4096)
    if not raw.endswith(b'\n'):break
    line=raw.decode().rstrip('\r\n')
    if line.startswith('ERROR'):break
    if not status and line.startswith('SUCCESS:'):return True
    if status and line.startswith('HEADER,CLIENT_LIST,'):header=True
    if status and line=='END' and header:return rows
    if status and line.startswith('CLIENT_LIST,'):
     row=next(csv.reader([line],strict=True))
     if len(row)<=10 or not row[10].isdigit() or not row[8].isdigit():break
     rows.append(row)
 raise PanelError('پاسخ مدیریت اتصال کامل نبود.')

# A successful client-kill only acknowledges the command. Never kill a
# replacement session during verification; one deadline covers the whole batch.
def disconnect_sessions(n,which='',*,drain=False):
 global session_barrier
 deadline=time.monotonic()+2.5
 result=dict(disconnect='failed',matched=0,sent=0,access='unchanged')
 def current():
  return {r[10]+':'+r[8]:r for r in mgcommand('status 2',deadline) if r[1]==n}
 try:
  targets={key:r for key,r in current().items() if not which or which==key}
  result['matched']=len(targets)
  ports={int(r[2].rsplit(':',1)[1]) for r in targets.values()}
  for row in targets.values():
   mgcommand('client-kill '+str(int(row[10])),deadline)
   result['sent']+=1
  result['disconnect']='pending'
  while True:
   live=current()
   leases={p for p, in ac.db.execute('select port from leases where n=?',(n,))}
   remaining=(live or leases) if drain else (targets.keys() & live.keys() or ports & leases)
   if not remaining:
    result['disconnect']='confirmed';break
   if time.monotonic()+.1>=deadline:break
   time.sleep(.1)
 except (PanelError,OSError,ValueError,IndexError,csv.Error):pass
 finally:
  if result['matched'] or drain:session_barrier=time.time()
 return result

def kick(n,which):
 checkuser(n);return disconnect_sessions(n,which)

def disconnect_message(result):
 status=result['disconnect'];access=result['access']
 if status=='confirmed':
  text='قطع نشست‌های انتخاب‌شده تأیید شد.' if result['matched'] else 'نشست مورد نظر دیگر فعال نیست.'
 elif status=='pending':text='قطع نشست هنوز تأیید نشده است. وضعیت را دوباره بررسی کن.'
 else:text='خواندن وضعیت یا اجرای فرمان قطع ناموفق بود. نتیجهٔ قطع را بررسی کن.'
 return text+' '+{'unchanged':'دسترسی اشتراک تغییر نکرد؛ اتصال مجدد ممکن است.',
  'suspended':'صدور انجام نشد؛ اشتراک معلق است. پس از بررسی و صدور موفق، در صورت نیاز آن را فعال کن.',
  'reissued':'گواهی تازه صادر شد و فایل قبلی دیگر پذیرفته نمی‌شود.',
  'deleted':'حساب حذف و دسترسی لغو شد.'}[access]

def reissue(n):
 checkuser(n);ac.audit(n,'off',peer='تعویض گواهی');was=users[n]['on'];change(n,'off',{})
 try:
  result=disconnect_sessions(n,drain=True)
  if result['disconnect']!='confirmed':return dict(result,access='suspended')
  with tempfile.TemporaryDirectory(dir='users') as root:
   f=str(P(root)/n);run('openssl','req','-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1','-nodes','-subj','/CN='+n,'-keyout',f+'.key','-out',f+'.req');run('openssl','x509','-req','-in',f+'.req','-CA','ca.pem','-CAkey','ca.key','-days','740','-out',f+'.pem','-extfile','ext');run('openssl','verify','-purpose','sslclient','-CAfile','ca.pem',f+'.pem');P('auth',n+'.pinned').touch(mode=0o600)
   for e in ('.key','.req','.pem'):P(f+e).replace(P('users',n+e))
  if was:change(n,'on',{})
  return dict(result,access='reissued')
 except Exception:raise PanelError('صدور کامل نشد. اشتراک برای حفاظت معلق است؛ دوباره اقدام کن.')

ac.db.executescript('CREATE TABLE IF NOT EXISTS hourly(h INTEGER PRIMARY KEY,b INTEGER);CREATE TABLE IF NOT EXISTS meter(n TEXT PRIMARY KEY,b INTEGER);')
lastmeter=0
def meter():
 global lastmeter
 now=int(time.time());hour=(now+12600)//3600
 if now-lastmeter<30 or ac.db.in_transaction:return
 with ac.db:
  for n,u in users.items():
   total=u['used']+u.get('history',0);row=ac.db.execute('select b from meter where n=?',(n,)).fetchone();delta=max(0,total-row[0]) if row else 0
   ac.db.execute('insert into hourly values(?,?) on conflict(h) do update set b=b+excluded.b',(hour,delta));ac.db.execute('insert or replace into meter values(?,?)',(n,total))
  ac.db.execute('delete from hourly where h<?',(hour-24*65,))
 lastmeter=now
previous_bytes={}
def stats2(rows):
 now=int(time.time());h=(now+12600)//3600;data=dict(ac.db.execute('select h,b from hourly'));today=h//24*24;start=today-(int(jal(now)[8:10])-1)*24
 total=lambda t:sum(b for k,b in data.items() if k>=t)
 active=[];up=down=0;stamp2=time.monotonic();seen=set()
 for name,ls in (rows or {}).items():
  if name not in users:continue
  peers=dict(ac.db.execute('select ip,peer from leases where n=?',(name,)))
  for r in ls:
   if len(r)>10:
    rid=(name,r[10],r[8]);seen.add(rid);before=previous_bytes.get(rid)
    if before:
     elapsed=max(.01,stamp2-before[0]);up+=max(0,int(r[5])-before[1])/elapsed;down+=max(0,int(r[6])-before[2])/elapsed
    if not before or stamp2-before[0]>=2:previous_bytes[rid]=(stamp2,int(r[5]),int(r[6]))
   if len(r)>10:active.append([name,r[10]+':'+r[8],r[3],peers.get(r[3]) or 'نامشخص',jal(int(r[8])),int(r[5]),int(r[6]),max(0,now-int(r[8]))])
 for stale in set(previous_bytes)-seen:previous_bytes.pop(stale,None)
 return dict(up=up,down=down,today=total(today),month=total(start),series=[[(k%24),data.get(k)] for k in range(h-23,h+1)],since=jal(min(data)*3600-12600) if data else 'در حال شروع',online=active if rows is not None else None,rate=sum(rates.get(n,0) for n in users),expiring=[n for n,u in users.items() if not u.get('waiting') and u['on'] and 0<u['end']-now<=259200],low=[n for n,u in users.items() if u['on'] and u['limit'] and .8<=u['used']/u['limit']<1],rev=rev())
def exportfile(self,selected):
 data=[[n,reportrow['state'],u['limit']/1e9 or 'نامحدود',round(u['used']/1e9,5),round((u.get('history',0)+u['used'])/1e9,5),ac.cap(u) or 'نامحدود',endlabel(u)] for n in selected for u in [users[n]] for reportrow in [dict(state='فعال' if ac.enabled(u) else 'تعلیق' if not u['on'] else 'منقضی' if u['end']<=time.time() else 'اتمام حجم')]]
 body=sp.run(['/usr/bin/python3','-I','/opt/orvix/app/export-v2.py'],input=json.dumps(data).encode(),capture_output=True,check=True,timeout=15).stdout
 self.send_response(200);self.send_header('Content-Type','application/vnd.openxmlformats-officedocument.spreadsheetml.sheet');self.send_header('Content-Disposition','attachment; filename=users.xlsx');self.send_header('Cache-Control','no-store');self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body)
def endpoint_value(host,port):
 host=host.strip().lower().rstrip('.')
 if not re.fullmatch('[0-9]{1,5}',port) or not 1<=int(port)<=65535:raise PanelError('پورت باید بین ۱ و ۶۵۵۳۵ باشد.')
 try:
  addr=ipaddress.IPv4Address(host)
  if not addr.is_global or addr.is_multicast or addr.is_reserved:raise PanelError('آی‌پی عمومی سرور ورودی را وارد کن.')
 except ipaddress.AddressValueError:
  if len(host)>253 or not re.fullmatch(r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}',host):raise PanelError('آی‌پی عمومی یا نام دامنه را بدون پروتکل و مسیر وارد کن.')
 return host+' '+str(int(port))
def endpoint_change(d,me,sid):
 if not owner(me):raise PanelError('فقط مالک پنل می‌تواند مقصد اتصال را تغییر دهد.')
 if not authpw(me,d.get('old','')):
  ac.audit(me,'loginfail');raise PanelError('رمز مالک درست نیست یا تعداد تلاش‌ها زیاد بوده.')
 current=P('endpoint').read_text().strip();prior=P('endpoint.previous.txt')
 if not secrets.compare_digest(hashlib.sha256(current.encode()).hexdigest(),d.get('seen','')):raise PanelError('آدرس قبلاً تغییر کرده. صفحه را تازه کن.')
 if d['op']=='undoendpoint':
  if not prior.exists():raise PanelError('مقصد قبلی موجود نیست.')
  val=endpoint_value(*prior.read_text().strip().split())
 else:val=endpoint_value(d['host'],d['port'])
 if val==current:raise PanelError('مقصد با تنظیم فعلی یکی است.')
 save(prior,current);save(P('endpoint'),val);audit2(me,d['op'],me,current+' → '+val);notice[sid] = ('endpoint','آدرس اتصال برای دانلودهای جدید تغییر کرد.')
labels.update(setendpoint='تغییر مقصد پروفایل',undoendpoint='بازگردانی مقصد')
# Bulk writes are serialized by the panel's single event loop. The directory
# lock also prevents simultaneous access by another copy of this handler.
def bulk_write(journal,folder):
 fd,name=tempfile.mkstemp(dir='auth',prefix='.bulk-')
 try:
  with os.fdopen(fd,'wb') as f:
   f.write(json.dumps(journal,separators=(',',':')).encode());f.flush();os.fsync(f.fileno())
  os.replace(name,'auth/bulk.json');os.fsync(folder)
 finally:P(name).unlink(missing_ok=True)

def bulk_input(d,web):
 bad=PanelError('درخواست گروهی معتبر نیست. نام‌ها، عملیات، مقدار و شناسه را بررسی کن.')
 keys={'op','action','names','amount','plan','request_id','retry_failed','dry_run'}
 if web:keys.update(('n','csrf'))
 if set(d)-keys:raise bad
 names=d.get('names');mode=d.get('action');rid=d.get('request_id','')
 if web and isinstance(names,str):names=names.split(',')
 if not isinstance(names,list) or not 1<=len(names)<=253 or not all(isinstance(n,str) and validname(n) for n in names):raise bad
 names=sorted(set(names));body=dict(action=mode,names=names)
 dry=d.get('dry_run',False);retry=d.get('retry_failed',False)
 if web:dry=d.get('dry_run','0');retry=d.get('retry_failed','0')
 if web:
  if dry not in ('0','1') or retry not in ('0','1'):raise bad
  dry=dry=='1';retry=retry=='1'
 if type(dry)!=bool or type(retry)!=bool or (dry and retry):raise bad
 if not isinstance(rid,str) or not re.fullmatch('[0-9]{10}-[a-zA-Z0-9_-]{16,64}',rid):raise bad
 now=int(time.time());issued=int(rid[:10])
 if not now-172800<issued<=now+300:raise PanelError('شناسه منقضی شده یا ساعت نادرست است. پیش از درخواست تازه نتیجهٔ قبلی را بررسی کن.')
 if mode in ('extend','extra'):
  s=str(d.get('amount',''))
  if not re.fullmatch('[0-9]{1,6}([.][0-9]{1,9})?',s):raise bad
  if mode=='extend':
   if not float(s).is_integer() or not 1<=float(s)<=730:raise bad
   body['amount']=int(float(s))
  else:
   if not .001<=float(s)<=100000:raise bad
   body['amount']=round(float(s)*10**9)
 elif mode=='applyplan':
  if not isinstance(d.get('plan'),str) or not re.fullmatch(r'[\w آ-ی‌-]{1,32}',d['plan']):raise bad
  body['plan']=d['plan']
 elif mode not in ('on','off'):raise bad
 if any(k in d and k not in body for k in ('amount','plan')):raise bad
 return body,rid,issued,dry,retry

def bulk_job(n,body,spec):
 mode=body['action'];u=users.get(n)
 if u is None:return 'not_found',{}
 if mode in ('on','off'):return mode,{}
 opts=dict(gb=u['limit']/1e9,days=period(n,u),slots=ac.cap(u));now=int(time.time())
 if mode=='extend':
  if u.get('waiting'):return 'waiting',{}
  opts['extend']=body['amount']
  if (now if u['end']==NEVER else max(now,u['end']))+opts['extend']*86400>now+730*86400:return 'date_limit',{}
 elif mode=='extra':
  if not u['limit']:return 'unlimited',{}
  total=u['limit']+body['amount']
  if total>100000*10**9:return 'volume_limit',{}
  opts['gb']=total/1e9
 else:
  if not spec or spec!=plans.get(body['plan']):return 'plan_changed',{}
  opts['gb'],opts['days'],opts['slots']=spec
 if opts['slots'] and opts['slots']<ac.db.execute('select count(*) from leases where n=?',(n,)).fetchone()[0]:return 'active_limit',{}
 return 'edit',opts

def bulk_run(d,me,web=False):
 import fcntl
 body,rid,issued,dry,retry=bulk_input(d,web)
 actor='web:'+me if web else 'local:root'
 key=hashlib.sha256((actor+':'+rid).encode()).hexdigest()
 digest=hashlib.sha256(json.dumps(body,sort_keys=True).encode()).hexdigest()
 folder=os.open('auth',os.O_DIRECTORY|os.O_RDONLY|os.O_NOFOLLOW)
 try:
  fcntl.flock(folder,fcntl.LOCK_EX)
  try:fd=os.open('auth/bulk.json',os.O_RDONLY|os.O_NOFOLLOW)
  except FileNotFoundError:journal={'version':1,'entries':{}}
  else:
   with os.fdopen(fd,'rb') as f:journal=json.load(f)
  if journal['version']!=1:raise PanelError('دفتر عملیات گروهی نیاز به بررسی دارد.')
  jobs=journal['entries'];now=int(time.time())
  for old in list(jobs):
   if jobs[old]['issued']<=now-172800:del jobs[old]
  job=jobs.get(key);new=job is None
  if new:
   if retry:raise PanelError('درخواست پیشین پیدا نشد. پیش از تکرار وضعیت حساب‌ها را بررسی کن.')
   if not dry and (len(jobs)>=1024 or sum(len(x['rows']) for x in jobs.values())+len(body['names'])>8192):raise PanelError('دفتر عملیات گروهی پر است. بعداً تلاش کن.')
   spec=plans.get(body.get('plan'))
   if body['action']=='applyplan' and not spec:raise PanelError('یک پلن موجود را انتخاب کن.')
   rows=[dict(n=n,status='failed',reason='not_started',new_file_required=False) for n in body['names']]
   job=jobs[key]=dict(issued=issued,digest=digest,rows=rows,spec=spec)
  elif job['digest']!=digest:raise PanelError('این شناسه برای درخواست دیگری استفاده شده است.')
  elif dry:raise PanelError('این شناسه قبلاً اجرا شده است.')
  rows=job['rows']
  if new or retry:
   if not dry:tick()
   for row in rows:
    if row['status']!='failed':continue
    n=row['n'];action,opts=bulk_job(n,body,job['spec'])
    if action not in ('edit','on','off'):
     row.update(reason=action);continue
    if dry:row.update(status='ready',reason='',new_file_required=None);continue
    # Persist uncertainty BEFORE invoking change(): cert, account and kernel
    # writes are not one transaction. Never retry an ambiguous outcome.
    row.update(status='unknown',reason='verify_account',new_file_required=None)
    bulk_write(journal,folder)
    try:fresh=change(n,action,opts)
    except Exception:pass
    else:row.update(status='success',reason='',new_file_required=bool(fresh))
    try:audit2(me,action if row['status']=='success' else 'bulk',n,'گروهی · '+body['action']+' · '+row['status']+' · '+rid)
    except Exception:row['audit_warning']=True
   if not dry:bulk_write(journal,folder)
  return dict(request_id=rid,action=body['action'],dry_run=dry,rows=[dict(r,new_certificate=r['new_file_required']) for r in rows])
 finally:os.close(folder)

def api2(self,d,me,sid):
 op=d['op'];n=d.get('n','');target=n or me;detail='';result={}
 if op=='rotateLink':
  if not owner(me) or d.get('confirm')!=n:raise PanelError('نام کاربر را برای تغییر لینک تأیید کن.')
  checkuser(n);portal.stable(n,new=True);ac.audit(n,'تعویض لینک ورود')
  self.reply('',303);return True
 if op in ('setendpoint','undoendpoint'):
  endpoint_change(d,me,sid);self.reply('{}',kind='application/json');return True
 if op not in ('bulk','bulkcreate','export','plan','delplan','direct','routeadd','routedel','routecheck','diagnose','kick','kickall','reissue','webout'):return False
 if op in ('routeadd','routedel','routecheck','plan','delplan','webout') and not owner(me):raise PanelError('فقط مالک پنل دسترسی دارد.')
 if op=='webout':
  for key,row in list(sessions.items()):
   if key!=sid and sessiontag(key)==d.get('tag'):sessions.pop(key,None);pending.pop(key,None);target=row[4];break
  else:raise PanelError('نشست پیدا نشد.')
 elif op in ('plan','delplan'):
  name=d['title'].strip()
  if not re.fullmatch(r'[\w آ-ی‌-]{1,32}',name):raise PanelError('نام پلن نامعتبر است.')
  if op=='delplan':plans.pop(name,None)
  else:
   g=float(d.get('gb') or 0);k=int(d.get('slots') or 0);days=int(d.get('days') or 0);assert (g==0 or .001<=g<=100000) and 0<=k<=253 and 0<=days<=730;plans[name]=[g,days,k]
  save(plansfile,json.dumps(plans));detail=name
 elif op in ('routeadd','routedel','routecheck'):
  ns=paths();item=d.get('cidr','').strip()
  if op=='routecheck':
   addr=ipaddress.IPv4Address(item);matches=[str(nw) for nw in ns if addr in nw];result['message']='مستقیم: '+', '.join(matches) if matches else 'عبور از VPN در سیاست پیش‌فرض'
  else:
   nw=ipaddress.IPv4Network(item)
   if op=='routeadd':
    if not nw.is_global or nw.prefixlen<8 or any(nw.overlaps(x) for x in ns):raise PanelError('فقط محدودهٔ عمومی و بدون هم‌پوشانی مجاز است.')
    ns.append(nw)
   else:ns.remove(nw)
   save(P('direct.push'),''.join(f'push "route {x.network_address} {x.netmask} net_gateway"\n' for x in ns));detail=str(nw)
 elif op=='bulkcreate':
  count=int(d['count']);assert count==1 and len(users)+count<=253
  free(count);items=[]
  for _ in range(count):
   try:r=create_account(d,True)
   except Exception:
    if not items:raise
    break
   items.append(r);audit2(me,'add',r['n'],'گروهی')
  result=dict(items=items,requested=count);detail=str(len(items))
 elif op=='bulk':
  result=bulk_run(d,me,web=True)
  self.reply(json.dumps(result),kind='application/json');return True
 elif op=='export':
  selected=list(dict.fromkeys(d.get('names','').split(',')))
  if not selected or any(k not in users for k in selected):raise PanelError('حداقل یک کاربر معتبر انتخاب کن.')
  if op=='export':audit2(me,op,me,str(len(selected)));exportfile(self,selected);return True
 else:
  checkuser(n)
  if op=='diagnose':result['message']=diag(n)
  elif op=='direct':
   f=P('auth',n+'.no-direct');f.unlink(missing_ok=True) if d.get('enable')=='yes' else f.touch(mode=0o600);detail='روشن' if direct(n) else 'خاموش'
  elif op=='reissue':
   if d.get('confirm')!=n:raise PanelError('نام کاربر مطابقت ندارد.')
   result=reissue(n)
  elif op in ('kick','kickall'):
   if op=='kick' and not d.get('which'):raise ValueError()
   result=kick(n,d['which'] if op=='kick' else '')
  if op in ('kick','kickall','reissue'):
   result['message']=disconnect_message(result);detail=result['message']
   if op=='reissue':notice[sid]=('users',detail)
   if result['disconnect']=='failed':result['error']=detail
 if op not in ('routecheck','diagnose'):audit2(me,op,target,detail)
 code={'pending':202,'failed':502}.get(result.get('disconnect'),200)
 self.reply(json.dumps(result),code,kind='application/json');return True
def sessiontag(k):return hashlib.sha256(k.encode()).hexdigest()[:20]

def stamp(t):return datetime.fromtimestamp(t,ZoneInfo('Asia/Tehran')).strftime('%Y-%m-%d %H:%M:%S') if t else 'هنوز ثبت نشده'
SESSION_MAX_AGE=15
session_barrier=0

def session_sample():
 stamp=None;age=None
 def sample(state,rows=None):
  return rows,dict(sessionState=state,sessionAge=age,sessionAt=stamp,sessionMaxAge=SESSION_MAX_AGE)
 try:
  with P('logs/live.csv').open() as f:
   before=os.fstat(f.fileno());lines=f.read().splitlines();after=os.fstat(f.fileno())
  if before.st_mtime_ns!=after.st_mtime_ns or before.st_size!=after.st_size:return sample('invalid')
  stamp=after.st_mtime;now=time.time();age=int(now-stamp)
  if stamp>now or not lines or lines[-1]!='END':return sample('invalid')
  out={};header=False;epoch=None
  for row in csv.reader(lines,strict=True):
   if not row:continue
   if row[:2]==['HEADER','CLIENT_LIST']:header=True
   if row[0]=='TIME':epoch=int(row[2])
   if row[0]=='CLIENT_LIST':
    if len(row)<=10 or not all(row[i].isdigit() for i in (5,6,8,10)):return sample('invalid')
    out.setdefault(row[1],[]).append(row)
  if not header or not epoch or epoch>now:return sample('invalid')
  stamp=min(epoch,stamp);age=int(now-stamp)
  if now-stamp>SESSION_MAX_AGE or after.st_mtime<=session_barrier:return sample('stale')
  return sample('fresh',out)
 except OSError:return sample('missing')
 except (ValueError,IndexError,csv.Error):return sample('invalid')

def online():return session_sample()[0]
pathfile=P('panel-path');prefix=pathfile.read_text().strip() if pathfile.exists() else '/admin'
def sessionview(rs,peers,last,rate,used,known):
 def fa(x):return str(x).translate(str.maketrans('0123456789.,','۰۱۲۳۴۵۶۷۸۹٫٬'))
 def compact(v):
  for k,unit in ((10**12,'ترابایت'),(10**9,'گیگابایت'),(10**6,'مگابایت'),(1000,'کیلوبایت')):
   if v>=k:return fa(f'{v/k:,.2f}')+' '+unit
  return fa(int(v))+' بایت'
 def clock(t):return fa(jal(int(t)))+':'+fa(stamp(int(t))[-2:])
 def field(label,value):return f'<div><small>{label}</small><bdi>{html.escape(str(value))}</bdi></div>'
 h='<div class=connectionSummary>'+field('آخرین اتصال · تهران',clock(last[0]) if last else 'ثبت نشده')+field('مصرف دوره',compact(used))+field('سرعت مصرف',compact(rate)+' بر ثانیه' if known else 'نامشخص')+'</div>'
 if not rs:return h+'<p>'+('اتصال فعالی وجود ندارد.' if known else 'اطلاعات نشست در دسترس نیست.')+'</p>'
 for i,r in enumerate(rs,1):
  h+='<div class=linkRow><div class=row><b class=linkTag>● نشست '+fa(i)+'</b><small>شروع · <bdi>'+clock(r[8])+'</bdi> تهران</small></div><div class=linkStats>'+field('آی‌پی ورودی',peers.get(r[3]) or 'نامشخص')+field('آی‌پی داخلی',r[3])+field('↓ دریافت کاربر',compact(int(r[6])))+field('↑ ارسال کاربر',compact(int(r[5])))+'</div></div>'
 return h
def netview(current,meta):
 esc=html.escape
 def num(x):return str(x).translate(str.maketrans('0123456789.,','۰۱۲۳۴۵۶۷۸۹٫٬'))
 def size(v):
  if v is None:return '—'
  for k,s in [(10**12,'ترابایت'),(10**9,'گیگابایت'),(10**6,'مگابایت'),(1000,'کیلوبایت')]:
   if v>=k:return num(f'{v/k:,.2f}')+' '+s
  return num(int(v))+' بایت'
 def badge(t,c):return f'<span class="nb {c}">{t}</span>'
 def row(t,v):return f'<div class=nl><span>{t}</span><bdi>{v}</bdi></div>'
 def icon(p,c=''):return f'<span class="ni {c}"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round" stroke-linecap="round" aria-hidden="true"><path d="{p}"/></svg></span>'
 def title(t,p):return '<div class=nt>'+icon(p)+'<h3>'+t+'</h3></div>'
 d=health();sv=d['sv'];fresh=True
 online=len(current) if current is not None else '—';active=sum(map(len,current.values())) if current is not None else '—'
 rx=d.get('rx_bytes') if fresh else None;tx=d.get('tx_bytes') if fresh else None
 total=(rx or 0)+(tx or 0);pct=100*(rx or 0)/total if total else 0
 state,cls=('برقرار','yes') if d['rx_bytes'] is not None else ('قطع','no')
 h='<div class=nc><div class=nh style="margin:0">'+title('رابط OpenVPN','M3 12h4l3-8 4 16 3-8h4')+badge(state,cls)+'</div>'
 h+='<p class=sessionAge></p><div class=metrics>'+''.join(f'<div><small>{t}</small><b>{num(v)}</b></div>' for t,v in [('حساب‌ها',len(users)),('نشست VPN',active),('کاربر آنلاین',online)])+'</div>'
 h+='<details id=netDetails><summary>آدرس شبکه</summary>'+row('ورودی VPN',html.escape(P('endpoint').read_text().strip()))+'</details></div>'
 h+='<div class=ng><div class=nc>'+title('سلامت سرویس‌ها','M12 2l9 4v6c0 5-6 9-9 10-3-1-9-5-9-10V6zM8 12l3 3 5-6')
 for name,s in zip(['HTTPS','OpenVPN','پنل مدیریت'],sv):h+=row(name,badge(*{'active':('فعال','yes'),'inactive':('متوقف','no'),'failed':('خطا','no'),'activating':('در حال شروع','maybe')}.get(s,('نامشخص','maybe'))))
 h+='</div><div class=nc>'+title('ترافیک تونل','M3 20h18M6 16v-5M12 16V4M18 16V8')+'<small class=subline>مجموع از زمان ایجاد رابط OpenVPN</small>'
 h+=f'<div class=meter aria-hidden=true><span class=rx style="width:{pct:.2f}%"></span><span class=tx style="width:{100-pct if total else 0:.2f}%"></span></div>'+row('<b class=rx>↓ دریافت</b>',size(rx))+row('<b class=tx>↑ ارسال</b>',size(tx))+'</div></div>'
 h+='<div class=nc>'+title('مصرف اشتراک‌ها','M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2M13 7a4 4 0 1 1-8 0 4 4 0 1 1 8 0M17 4q6 3 0 7M18 15q4 1 4 6')+row('مجموع مصرف حساب‌های فعلی',size(sum(u['used']+u.get('history',0) for u in users.values())))+row('دانلود لحظه‌ای کاربران',size(meta['down'])+' بر ثانیه' if current is not None else '—')+row('آپلود لحظه‌ای کاربران',size(meta['up'])+' بر ثانیه' if current is not None else '—')+'</div>'
 return h
def health():
 try:
  sv=sp.run(['systemctl','is-active','orvix-https','orvix-vpn','orvix-panel'],timeout=2,capture_output=True,text=True).stdout.splitlines()
 except Exception:sv=[]
 d={'sv':sv if len(sv)==3 else ['unknown']*3}
 for k in ('rx_bytes','tx_bytes'):
  try:d[k]=int(P('/sys/class/net/tunorvix/statistics',k).read_text())
  except (OSError,ValueError):d[k]=None
 return d
def dash(current):
 return ' · '.join(x+': '+y for x,y in zip(['HTTPS','OpenVPN','ORVIX'],health()['sv']))
def report():
 current,freshness=session_sample();out={"_dashboard":dash(current)};now=time.monotonic()
 for n,u in users.items():
  rs=(current or {}).get(n,[]);last=ac.db.execute('SELECT t FROM last WHERE n=?',(n,)).fetchone();prior=sample.get(n)
  if prior and now-prior[0]>=1:rates[n]=max(0,(u['used']-prior[1])/(now-prior[0]))
  if not prior or now-prior[0]>=1:sample[n]=(now,u['used'])
  count=str(len(rs)) if current is not None else 'نامشخص';a=[f'نشست فعال: {count} · آخرین اتصال: {stamp(last[0] if last else 0)}',f'مصرف دوره: {u["used"]:,} بایت · نرخ مصرف: {rates.get(n,0)/1000:,.2f} کیلوبایت بر ثانیه']
  peers=dict(ac.db.execute('select ip,peer from leases where n=?',(n,)))
  for r in rs:a.extend([f'آی‌پی داخلی: {r[3]} · آی‌پی ورودی: {peers.get(r[3]) or "نامشخص"}',f'ارسال کاربر: {r[5]} بایت · دریافت: {r[6]} بایت · از {stamp(int(r[8]))}'])
  out[n]=['\n'.join(a),u['used'],count,u.get('history',0)+u['used'],'تعلیق' if not u['on'] else 'منقضی' if u['end']<=time.time() else 'اتمام حجم' if u['limit'] and u['used']>=u['limit'] else 'فعال',sessionview(rs,peers,last,rates.get(n,0),u['used'],current is not None)]
 out['_meta']=dict(stats2(current),**freshness);out['_meta']['network']=netview(current,out['_meta']);return out
def logview(n,params):
 where=[];args=[]
 if n:where.append('n=?');args.append(n)
 if params.get('term'):
  term=params['term'][:100];ops=[k for k,v in labels.items() if term in v];where.append("(instr(lower(n||' '||coalesce(peer,'')||' '||coalesce(ip,'')||' '||op),lower(?))>0 or op in ("+','.join('?' for _ in ops)+'))');args.extend([term,*ops])
 for key,cond in [('from','t>=?'),('to','t<?')]:
  if params.get(key):
   y,m,day=map(int,params[key].split('/'));t=jdatetime.datetime(y,m,day).togregorian().replace(tzinfo=tehran);where.append(cond);args.append(int((t+timedelta(days=key=='to')).timestamp()))
 clause=(' WHERE '+' AND '.join(where)) if where else ''
 kinds=[x[0] for x in ac.db.execute('select distinct op from events'+clause,args)]
 if params.get('kind'):
  clause+=(' AND ' if clause else ' WHERE ')+'op=?';args.append(params['kind'])
 start=max(0,int(params.get('offset') or 0));total=ac.db.execute('select count(*) from events'+clause,args).fetchone()[0]
 rows=ac.db.execute('SELECT t,n,op,peer,ip,rx,tx FROM events'+clause+' ORDER BY id DESC LIMIT 150 offset ?',(*args,start)).fetchall()
 a=f'<select id=kind data-count="{total}" aria-label="نوع رویداد"><option value="">همهٔ رویدادها</option>'




 for op in sorted(kinds):a+='<option value="'+html.escape(op)+'">'+html.escape(labels.get(op,op))+'</option>'
 a+='</select><div class=events>'
 for t,user,op,peer,ip,rx,tx in rows:
  a+=f'<div class=event data-kind="{html.escape(op)}"><time>{jal(t)}:{stamp(t)[-2:]}</time><strong><bdi>{html.escape(user)}</bdi></strong><div class="{"bad" if op in ("denied","loginfail","delete","full","revoke") else ""}">{html.escape(labels.get(op,op))}</div>'
  if (peer or '').startswith('مدیر: '):a+='<p>'+html.escape(peer)+'</p>'
  elif peer or ip:a+='<p>'+html.escape(f'مبدأ: {peer or "—"} · تونل: {ip or "—"}')+'</p>'
  if op=='archive':a+=f'<p>مصرف ثبت‌شده: {rx:,} بایت</p>'
  if op=='disconnect':a+=f'<p>ارسال: {rx:,} · دریافت: {tx:,} بایت</p>'
  a+='</div>'
 a+='<p class=none hidden>رویدادی پیدا نشد.</p></div><details class=usage><summary>مصرف اشتراک‌ها به بایت</summary>'
 for name,u in users.items():
  if not n or name==n:a+=f'<div class=row><bdi>{html.escape(name)}</bdi><span>دوره: {u["used"]:,} · قبلی: {u.get("history",0):,} · جمع: {u["used"]+u.get("history",0):,}</span></div>'
 return a+'</details>'
header='<!doctype html><html lang=fa dir=rtl><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><title>ORVIX Panel | مدیریت شبکه</title><style>@font-face{font-family:v;src:url(data:font/woff2;base64,FONT) format(\'woff2\');font-display:swap}*{box-sizing:border-box}body{--bg:#f2f5fa;--card:white;--line:#dae3ed;--text:#13203b;--sub:#53667f;--a:#006858;--tint:#dff6ee;--warn:#ad293e;--btn:#6335de;--soft:#f0edff;--ink:#5228b8;background:var(--bg);color:var(--text);font:15px/1.8 v,Tahoma;margin:0}body.night{color-scheme:dark;--bg:#090e21;--card:#141a32;--text:#edf3ff;--sub:#acbbd4;--line:#2b3950;--a:#59e7c4;--tint:#103c37;--warn:#ff998a;--soft:#20304a;--ink:#afc7ff;--btn:#3358de}main{max-width:1210px;margin:auto;padding:24px clamp(12px,3vw,40px) 60px}header,.row,nav,.tools{display:flex;align-items:center;flex-wrap:wrap;gap:9px}header,.row{justify-content:space-between}h1,h2,h3,p,pre{margin:0}h1{font-size:23px}h2{font-size:18px}h3{font-size:17px}small,p,.meta,label{color:var(--sub)}small,.meta{font-size:13px}nav{padding:18px 0}button,a,input,textarea{font:inherit;color:inherit;border:1px solid var(--line);padding:9px 14px;min-height:44px;background:var(--card);border-radius:11px}button,a{display:inline-flex;align-items:center;justify-content:center;text-decoration:none;cursor:pointer;line-height:1.4}nav button,nav a{background:transparent;border-color:transparent;color:var(--sub)}nav .active,.edit{color:var(--ink);background:var(--soft)}button:active,a:active{transform:scale(.98)}button:hover,a:hover{border-color:var(--ink)}.primary{background:var(--btn);color:white;border:0}.off,.bad,.reset{color:var(--warn)}:focus-visible{outline:3px solid #ecaa41}input,textarea{display:block;direction:ltr;width:100%;min-width:0;color:var(--text);margin:4px 0 12px;background:var(--bg);font-size:16px}input[type=checkbox]{display:inline;width:22px;min-height:22px;vertical-align:middle;margin:0 0 0 9px;accent-color:var(--btn)}.grid,.stats,.pair{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:15px}.stats{grid-template-columns:repeat(4,minmax(0,1fr));margin:0 0 24px}article,aside,dialog,.box{border-radius:19px;padding:20px;border:1px solid var(--line);background:var(--card);box-shadow:0 5px 14px #111d3a04;overflow-wrap:anywhere;min-width:0}aside strong{display:block;font-size:23px;direction:ltr;text-align:right;font-weight:600}aside:first-child{color:white;background:linear-gradient(120deg,#173db5,#3866f5);border:0}aside:first-child small{color:#edf4ff}dialog{color:inherit;width:min(480px,94%);max-height:92dvh}dialog::backdrop{background:#040e22a8;backdrop-filter:blur(4px)}dialog form{margin:14px 0}.pill{font-size:13px;color:var(--a);background:var(--tint);border-radius:30px;padding:4px 12px}progress{border:none;appearance:none;border-radius:8px;overflow:hidden;background:var(--soft);width:100%;height:8px;accent-color:var(--btn);margin:10px 0}progress::-webkit-progress-bar{background:var(--soft)}progress::-webkit-progress-value{background:var(--btn)}.detail{border-top:1px solid var(--line);margin-top:15px;padding-top:14px}.tools{margin-top:15px;gap:7px}.tools>*{flex:auto}.tools form button{width:100%}pre{white-space:pre-wrap;font:inherit;unicode-bidi:plaintext}summary{cursor:pointer;padding:10px 0}#search{width:min(100%,340px);direction:rtl;margin:0}section>.row{margin-bottom:15px}.box label.switch{display:block;border-bottom:1px solid var(--line);padding:14px 0;color:var(--text)}.box h2,p{margin-bottom:12px}.brand{background:none;color:white;padding:0;border-radius:12px;display:grid;place-items:center}bdi{unicode-bidi:isolate}.soft{color:var(--sub);font-size:14px}.grid[hidden],[hidden]{display:none!important}@media(max-width:850px){.grid,.pair{grid-template-columns:1fr}.stats{grid-template-columns:repeat(2,minmax(0,1fr));gap:9px}aside,article,.box{padding:14px}aside strong{font-size:19px}main{padding-top:15px}h1{font-size:19px}nav{gap:3px;flex-wrap:nowrap;overflow:auto}nav>*{flex:auto;padding:7px 4px;font-size:12px;white-space:nowrap}.row#filter>*{flex:auto}#search{width:100%}}@media(max-width:430px){.tools>*{flex:1 0 39%}.stats{margin-bottom:15px}h1{font-size:17px}button,a{padding:9px 10px}body{font-size:14px}}main{max-width:1260px}header{padding:0 0 18px;border-bottom:1px solid var(--line)}header .row{gap:12px}nav{gap:6px;margin:12px 0 22px;padding:5px;background:var(--card);border:1px solid var(--line);border-radius:14px}nav>*{flex:1;font-weight:600}nav .active{background:var(--soft);box-shadow:inset 0 0 0 1px var(--line)}.stats{gap:0;border:1px solid var(--line);border-radius:16px;overflow:hidden;background:var(--card)}aside,aside:first-child{border:none;background:none;color:var(--text);padding:14px 20px;border-radius:0}aside:first-child small{color:var(--sub)}aside:first-child strong{color:var(--a)}.grid{grid-template-columns:1fr;gap:12px}article,.box,dialog{border-radius:16px}article[data-user]{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr) minmax(0,1.15fr);gap:8px 28px;align-items:center}article[data-user]>.tools{grid-column:1/-1;border-top:1px solid var(--line);padding-top:12px;margin:4px 0 0;justify-content:flex-end}article[data-user]>.tools>*{flex:0 1 auto}.detail{border:0;padding:0;margin:6px 0}article details{grid-column:1/-1}summary{color:var(--ink);min-height:44px}.bad{font-weight:600}.danger{background:#b02039;color:white}progress{margin:6px 0}.lifetime{font-size:13px;margin:0}.tools button{font-size:14px}.erase{color:var(--warn);margin-inline-start:auto}.meta,pre,bdi,h3{overflow-wrap:anywhere}select{font:inherit;color:var(--text);background:var(--card);border:1px solid var(--line);border-radius:10px;padding:8px;min-height:46px;max-width:100%}.flash,#empty,.none{padding:14px;border-radius:12px;background:var(--tint);color:var(--a);margin-bottom:16px}.event{border-top:1px solid var(--line);padding:14px 0;display:grid;grid-template-columns:180px 1fr 1.5fr;gap:6px 16px;align-items:center}.event p{grid-column:2/-1;margin:0;font-size:14px}time{direction:ltr;text-align:right;color:var(--sub);font-size:14px}.box+.box{margin-top:14px}.pair>.box{margin:0}.pair{align-items:start}.box .row+.row{border-top:1px solid var(--line);padding-top:12px;margin-top:12px}code{display:block;direction:ltr;overflow-wrap:anywhere;user-select:all;background:var(--soft);padding:10px}img{display:block;max-width:100%;margin:auto}input::placeholder,textarea::placeholder{color:var(--sub)}button:disabled{opacity:.55}.tools .erase{order:9}#filter{justify-content:flex-start}#filter h2{margin-inline-end:auto}#filter .primary{margin-inline-start:auto}.amount{color:var(--ink);font-weight:bold}dialog{overflow:auto}dialog .row{position:sticky;top:-20px;background:var(--card);padding:8px 0;z-index:1}dialog h2{max-width:80%}#health{line-height:2.4}label{display:block}input[type=datetime-local]{max-width:100%}@media(max-width:850px){nav{display:grid;grid-template-columns:repeat(3,1fr);gap:2px;overflow:visible}nav>*{font-size:14px;padding:6px}article[data-user]{grid-template-columns:1fr;gap:3px}article[data-user]>.tools>*{flex:1 1 28%;margin:0}.event{grid-template-columns:1fr 1fr}.event p,.event time{grid-column:1/-1}.stats{gap:0}aside,aside:first-child{padding:10px 14px}header>.row:last-child{gap:5px}#filter h2{width:100%}#filter select{flex:1;min-width:0}#filter .primary{margin:0}.row#filter>*{flex:auto}#search{width:100%}dialog .row{top:-14px}}@media(max-width:480px){header>.row:last-child{width:100%;justify-content:flex-end}header>.row:last-child small{margin-inline-end:auto}nav>*{font-size:13px}article[data-user]>.tools>*{flex-basis:40%}.box{padding:13px}}</style><main><script nonce="__NONCE__">document.body.classList.toggle(\'night\',(localStorage.getItem(\'mvtheme\')||(matchMedia(\'(prefers-color-scheme:dark)\').matches?\'night\':\'day\'))===\'night\')</script>'.replace('FONT',base64.b64encode(P('/opt/orvix/app/font.woff2').read_bytes()).decode())
nonce=secrets.token_urlsafe(24)
pw='<label>رمز جدید<input type=password name=pw autocomplete=new-password required minlength=14 maxlength=64></label>'
from base64 import b64encode
login_template=P('/opt/orvix/app/login.html').read_text().replace('__FONT__',b64encode(P('/opt/orvix/app/font.woff2').read_bytes()).decode())
def login_page(error=''):
 return login_template.replace('__ERROR__',html.escape(error))
def admin_version():
 st=P('auth/panel.hash').stat();return (st.st_ino,st.st_mtime_ns)
from cryptography.hazmat.primitives.twofactor.totp import TOTP
from cryptography.hazmat.primitives.twofactor import InvalidToken
from cryptography.hazmat.primitives.hashes import SHA1
factor=TOTP(P('auth/totp.key').read_bytes(),6,SHA1(),30)
def verify_code(raw):
 code=raw.strip().translate(str.maketrans('۰۱۲۳۴۵۶۷۸۹٠١٢٣٤٥٦٧٨٩','01234567890123456789'))
 if not re.fullmatch('[0-9]{6}',code):return False
 now=int(time.time())//30
 used=P('auth/totp.last');last=int(used.read_text()) if used.exists() else -1
 for slot in (now,now-1,now+1):
  if slot<=last:continue
  try:factor.verify(code.encode('ascii'),slot*30)
  except InvalidToken:continue
  save(used,str(slot));return True
 return False
class H(BaseHTTPRequestHandler):
 def context(self):
  h=self.headers.get('Host','')
  self.web=True
  self.mount='/vpn'
  self.cname='__Secure-orvix'
  self.expected=origin
  if 'https://'+h.lower()!=origin or not self.path.startswith('/vpn/'):return False
  self.path=self.path[4:]
  return True
 def log_message(self,*a):pass
 def session(self):
  c=SimpleCookie()
  try:c.load(self.headers.get('Cookie',''))
  except Exception:return '',''
  sid=sidkey(c[self.cname].value) if self.cname in c else '';now=time.time()
  for k in list(sessions):
   if sessions[k][0]<=now:del sessions[k];pending.pop(k,None);notice.pop(k,None)
   elif pending.get(k,{}).get('expires',0)<now:pending.pop(k,None)
  if sid not in sessions or sessions[sid][2]!=self.mount or not version(sessions[sid][4]) or sessions[sid][3]!=version(sessions[sid][4]):return '',''
  return sid,sessions[sid][1]
 def reply(self,body,code=200,name=None,cookie=None,kind='text/html; charset=utf-8'):
  prefix=self.mount+globals()['prefix']
  if code>=400 and self.headers.get('X-Panel')=='inline' and kind.startswith('text/html'):
   text=body.removeprefix(header).split('<a ')[0].strip() or 'دسترسی معتبر نیست. دوباره وارد شو.';body=json.dumps({'error':html.unescape(text)});kind='application/json'
  nonce=secrets.token_urlsafe(24) if '__NONCE__' in body and not name and kind.startswith('text/html') else globals()['nonce']
  if not name and kind.startswith('text/html'):body=body.replace('__NONCE__',nonce)
  if kind.startswith('text/html') and not name:body=body.replace('href="/"','href="'+prefix+'"').replace('href="/logs','href="'+prefix+'/logs').replace("fetch('/live')","fetch('"+prefix+"/live')")
  if not name and kind.startswith('text/html') and code==200 and 'ORVIX' in body and 'کد منبع ORVIX' not in body:body+='<footer dir=ltr><a rel=noreferrer href="https://github.com/mmhdih/orvix-openvpn">ORVIX · Source · AGPL-3.0</a> © Mahdi Habibi</footer>'
  b=body.encode();self.send_response(code);self.send_header('Content-Type','application/octet-stream' if name else kind);self.send_header('Cache-Control','no-store');self.send_header('X-Content-Type-Options','nosniff');self.send_header('Referrer-Policy','same-origin');self.send_header('Content-Security-Policy',"default-src 'none';font-src data:;img-src data:;style-src 'unsafe-inline';frame-ancestors 'none';form-action 'self';connect-src 'self';script-src 'nonce-"+nonce+"'");self.send_header('Content-Length',str(len(b)))
  if name:self.send_header('Content-Disposition','attachment; filename='+name+('' if name.endswith('.yaml') else '.ovpn'))
  if cookie is not None:self.send_header('Set-Cookie',self.cname+'='+cookie+('; Secure; Path=/vpn/' if self.web else '; Path=/')+'; HttpOnly; SameSite=Strict; Max-Age='+(str(SESSION_TTL) if cookie else '0'))
  if code==303:self.send_header('Location',prefix)
  try:self.end_headers();self.wfile.write(b)
  except (BrokenPipeError,ConnectionResetError):pass
 def do_GET(self):
  if not self.context():return self.send_error(404)
  if self.path.startswith('/sub/'):return portal.landing(self,globals())
  if self.path==prefix+'/':return self.reply('',303)
  if self.path!=prefix and not self.path.startswith(prefix+'/'):return self.reply('',404)
  self.path=self.path[len(prefix):] or '/'
  sid,token=self.session()
  if portal.get(self,globals()):return
  if not token:return self.reply(login_page() if self.path=='/' else '',200 if self.path=='/' else 401)
  tick()
  if self.path=='/live':return self.reply(json.dumps(report()),kind='application/json')
  if self.path.startswith('/events'):
   path,_,query=self.path.partition('?');n=path[8:] if path.startswith('/events/') else ''
   if path!='/events' and n not in users:return self.reply('',404)
   try:return self.reply(logview(n,dict(url.parse_qsl(query))))
   except (ValueError,OverflowError):return self.reply('',400)

  if self.path=='/logs' or (self.path.startswith('/logs/') and self.path[6:] in users):
   self.send_response(303);self.send_header('Location',self.mount+prefix+'#'+self.path[1:]);self.send_header('Cache-Control','no-store');self.send_header('Content-Length','0');self.end_headers();return
  if self.path!='/':return self.reply('',404)
  self.reply(page(token,sessions[sid][4],sid))
 def do_POST(self):
  global prefix
  if not self.context():return self.send_error(404)
  if self.headers.get('Origin')!=self.expected or self.path not in (prefix,prefix+'/user',prefix+'/share/download'):return self.reply('',403)
  try:
   size=int(self.headers['Content-Length']);
   if not 0<size<16384:return self.reply('',400)
   d=dict(url.parse_qsl(self.rfile.read(size).decode()));n=d.get('n','');op=d['op'];sid,token=self.session();password=d.get('pw','')
   self.path=self.path[len(prefix):] or '/'
   if self.path!='/':
    if portal.post(self,globals(),d):return
    return self.reply('',404)
   if op=='login':
    ver=version(n)
    if not ver or not authpw(n,password) or not verify_manager(n,d.get('otp','')):
     ac.audit(n if ver else 'unknown','loginfail');return self.reply(login_page('ورود انجام نشد. نام کاربری، رمز و کد تازهٔ رمزساز را بررسی کن. بعد از چند تلاش ناموفق، دو دقیقه صبر کن.'),401)
    sessions.pop(sid,None);rawsid=secrets.token_hex(32);sid=sidkey(rawsid);sessions[sid]=(time.time()+SESSION_TTL,secrets.token_hex(32),self.mount,ver,n);ac.audit(n,'login');return self.reply('',303,cookie=rawsid)
   if not token or not d.get('csrf','').isascii() or not secrets.compare_digest(d.get('csrf',''),token):return self.reply('',403)
   me=sessions[sid][4]
   if portal.admin(self,globals(),d,me):return
   if api2(self,d,me,sid):return
   if op in ('invite','activate','cancel','rename','revoke','adminpw'):
    if manage(me,sid,op,d):
     sessions.pop(sid,None);pending.pop(sid,None);return self.reply('',303,cookie='')
    notice[sid]=('admins',labels[op]);return self.reply('',303)
   if op in ('route','ads','dnsPolicy') and not owner(me):return self.reply('',403)
   if op=='dnsPolicy':
    dc.change_policy({k:d.get(k) for k in dc.KEYS},ac,users)
    ac.audit(me,'تنظیم اختیار فیلترها');notice[sid]=('shield','اختیار فیلترهای مشترک‌ها ذخیره شد.');return self.reply('',303)
   if op=='route':
    val=d['path'].strip().rstrip('/')
    if not re.fullmatch(r'/[a-zA-Z0-9_-]{1,48}',val):return self.reply(header+'مسیر باید مثل /admin باشد؛ فقط حرف انگلیسی، عدد، خط تیره یا زیرخط.',400)
    save(pathfile,val);prefix=val;sessions.clear();pending.clear();ac.audit(me,'route');return self.reply('',303,cookie='')
   if op=='logout':sessions.pop(sid);pending.pop(sid,None);ac.audit(me,op);return self.reply('',303,cookie='')

   tick()
   if op=='get':body=profile(n);ac.audit(n,op);return self.reply(body,name=n)
   if op=='delete':
    remove_user(n,d)
    result=dict(disconnect_sessions(n,drain=True),access='deleted')
    msg=disconnect_message(result);audit2(me,op,n,msg);notice[sid]=('users',msg)
    if self.headers.get('X-Panel')=='inline':return self.reply(json.dumps(dict(result,message=msg)),kind='application/json')
    return self.reply('',303)
   elif op=='add':create_account(d)
   elif op=='quick':
    result=create_account(d,True);ac.audit(result['n'],'add',peer='مدیر: '+me);return self.reply(json.dumps(result),kind='application/json')
   elif op=='ads':shield.update(d);run('/usr/bin/python3','-I','/opt/orvix/app/shield.py');dnsroute();n=me
   elif op=='password' and n in users:ac.store(n,password)
   elif op in ('off','on','edit','reset','redate') and n in users:
    if change(n,op,d):
     ac.audit(n,op);return self.reply(header+'اعتبار تمدید شد. برای استفاده بعد از انقضای گواهی قبلی، فایل تازه را دانلود و وارد کنید. <a href="/">بازگشت</a>')
   else:raise ValueError()
   notice[sid]=('shield' if op=='ads' else 'users',labels[op]+' · '+n)
   ac.audit(n,op,peer='مدیر: '+me+(' · '+str({k:d[k] for k in ('gb','days','slots','until','extend','waiting') if d.get(k)}) if op in ('add','edit') else ''));self.reply('',303)
  except PanelError as err:self.reply(header+html.escape(str(err))+' <a href="/">بازگشت به پنل</a>',400)
  except (OSError,sp.SubprocessError):self.reply(header+'عملیات کامل نشد. وضعیت حساب را بررسی کن. <a href="/">بازگشت</a>',500)
  except OverflowError:self.reply(header+'اول اتصال‌های اضافی این کاربر را قطع کنید، سپس سقف را کاهش دهید. <a href="/">بازگشت</a>',409)
  except (IndexError,ValueError,KeyError,TypeError,AssertionError,UnicodeError):self.reply(header+'اطلاعات نامعتبر یا نام تکراری است. رمز باید ۱۴ تا ۶۴ نویسهٔ انگلیسی باشد. <a href="/">بازگشت</a>',400)
import select,struct
def create_account(d,quick=False):
 with ac.db:
  ac.db.execute('BEGIN IMMEDIATE')
  n=d.get('n','');password=d.get('pw','')
  if quick:
   while True:
    n='u'+''.join(secrets.choice('abcdefghjkmnpqrstuvwxyz23456789') for _ in range(9))
    if n not in users and not P('auth',n+'.retired').exists() and not P('users',n+'.key').exists():break
   password=''.join(secrets.choice('ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789') for _ in range(22))
  waiting=d.get('waiting')=='on'
  if waiting and d.get('until'):raise PanelError('شروع از اولین اتصال و تاریخ ثابت هم‌زمان ممکن نیست.')
  if n in users:raise PanelError('این نام کاربری قبلاً ثبت شده؛ نام دیگری وارد کن.')
  add(n,float(d.get('gb') or 0),int(d.get('days') or 0),password,int(d.get('slots') or 0),deadline(d),waiting)
 return dict(n=n,pw=password if quick else '',end=endlabel(users[n]))
def ctl(d):
 global prefix
 if d.get('op')=='bulk':return bulk_run(d,'ترمینال')
 op=d['op'];n=d.get('n','');me=man['owner'];tick()
 if op=='list':
  r=report();return {k:dict(used=u['used'],limit=u['limit'],cap=ac.cap(u),days=period(k,u),end=endlabel(u),info=r[k][0],state=r[k][4],on=u['on']) for k,u in users.items()}
 if op=='health':return report()['_dashboard']
 if op=='dnsPolicy':
  dc.change_policy({k:d.get(k) for k in dc.KEYS},ac,users);ac.audit(me,'تنظیم اختیار فیلترها');return 'DNS options saved.'
 if op=='settings':return dict(path=prefix,policies=dc.read()['modes'],dns=shield.config(),owner=me,admins=sorted(man['ops']))
 if op=='logs':
  query='select t,n,op,peer,ip,rx,tx from events'+(' where n=?' if n else '')+' order by id desc limit 150'
  return [[stamp(t),k,labels.get(o,o),peer,ip,rx,tx] for t,k,o,peer,ip,rx,tx in ac.db.execute(query,(n,) if n else ())]
 if op in ('quick','add'):
  result=create_account(d,op=='quick');ac.audit(result['n'],'add',peer='مدیر: ترمینال');return result
 if op=='get':
  body=profile(n);ac.audit(n,op,peer='مدیر: ترمینال');return body
 if op=='resetadmin':
  if n==me:ac.store('admin',d['pw'],True)
  elif n in man['ops']:
   row={**man['ops'][n],'hash':hashed(d['pw']),'ver':secrets.token_hex(16)};persist({**man,'ops':{**man['ops'],n:row}})
  else:raise ValueError()
  for sid,row in list(sessions.items()):
   if row[4]==n:sessions.pop(sid,None);pending.pop(sid,None);notice.pop(sid,None)
  ac.audit(n,'adminpw',peer='مدیر: ترمینال');return 'رمز مدیر تغییر کرد و نشست‌های او بسته شدند. رمزساز تغییری نکرد.'
 if op in ('invite','activate','cancel','rename','revoke'):
  for key in list(pending):
   if pending[key]['expires']<time.time():pending.pop(key,None)
  key='cli-'+d.get('ticket','')
  if op=='invite':key='cli-'+secrets.token_hex(24)
  if op in ('activate','cancel') and key not in pending:raise PanelError('درخواست پیدا نشد.')
  manage(me,key,op,d)
  if op=='invite':return dict(ticket=key[4:],key=pending[key]['key'])
  return labels[op]
 if op=='route':
  val=d['path'].strip().rstrip('/')
  if not re.fullmatch(r'/[a-zA-Z0-9_-]{1,48}',val):raise ValueError()
  save(pathfile,val);prefix=val;sessions.clear();pending.clear();n=me
 elif op=='ads':shield.update(d);run('/usr/bin/python3','-I','/opt/orvix/app/shield.py');dnsroute();n=me
 elif n not in users:raise PanelError('کاربر پیدا نشد.')
 elif op=='delete':remove_user(n,d)
 elif op=='password':ac.store(n,d['pw'])
 elif op in ('off','on','edit','reset','redate'):
  if change(n,op,d):ac.audit(n,op,peer='مدیر: ترمینال');return 'اعتبار گواهی تمدید شد؛ فایل تازه را دریافت کن.'
 else:raise ValueError()
 ac.audit(n,op,peer='مدیر: ترمینال');return labels[op]+' انجام شد.'
class LocalControl(socketserver.StreamRequestHandler):
 def handle(self):
  if struct.unpack('3i',self.request.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))[1]!=0:return
  try:
   d=json.loads(self.rfile.readline(16384));answer={'result':ctl(d)}
  except PanelError as e:answer={'error':str(e)}
  except OverflowError:answer={'error':'تعداد نشست‌های فعال از سقف جدید بیشتر است.'}
  except (ValueError,KeyError,TypeError):answer={'error':'اطلاعات نامعتبر یا نام تکراری است. رمز باید ۱۴ تا ۶۴ نویسهٔ انگلیسی باشد.'}
  except Exception:answer={'error':'عملیات کامل نشد؛ وضعیت را دوباره بررسی کن.'}
  self.wfile.write(json.dumps(answer,ensure_ascii=False).encode())
class Server(socketserver.UnixStreamServer):
 def get_request(self):
  c,a=super().get_request();c.settimeout(4);return c,('localhost',0)
if 'table inet orvix' not in run('nft','list','tables'):raise RuntimeError('ORVIX firewall unavailable')
for _account in users:portal.stable(_account)
dnsroute();tick();sync()
websock='/run/orvix-web/admin.sock'
P(websock).unlink(missing_ok=True);srv=Server(websock,H);os.chmod(websock,0o660);srv.timeout=3
P('control.sock').unlink(missing_ok=True);control=Server('control.sock',LocalControl);os.chmod('control.sock',0o600)
with socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM) as sock:sock.sendto(b'READY=1',os.environ['NOTIFY_SOCKET'].replace('@','\0',1))
while True:
 for listener in select.select([srv,control],[],[],3)[0]:listener.handle_request()
 tick()
