# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mahdi Habibi and ORVIX contributors
import os,time,sqlite3,re,json,secrets,bcrypt,ipaddress
from pathlib import Path as P
os.umask(0o077)
base=P('/var/lib/orvix');auth=base/'auth';db=sqlite3.connect(base/'logs/events.db',timeout=4)
db.executescript('''CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY,t INTEGER,n TEXT,op TEXT,peer TEXT,ip TEXT,rx INTEGER,tx INTEGER);CREATE INDEX IF NOT EXISTS who ON events(n,t);CREATE TABLE IF NOT EXISTS last(n TEXT PRIMARY KEY,t INTEGER);''')
def _record(n,op,peer='',ip='',rx=0,tx=0,stamp=None):
 now=int(time.time());t=stamp or now
 db.execute('INSERT INTO events(t,n,op,peer,ip,rx,tx) VALUES(?,?,?,?,?,?,?)',(t,n,op,peer,ip,int(rx or 0),int(tx or 0)))
 if op=='connect':db.execute('INSERT OR REPLACE INTO last VALUES(?,?)',(n,t))
 db.execute('DELETE FROM events WHERE id<=(SELECT max(id)-10000 FROM events) OR t<?',(now-30*86400,))
def audit(n,op,peer='',ip='',rx=0,tx=0,stamp=None):
 with db:_record(n,op,peer,ip,rx,tx,stamp)
def credential(n,admin=False):
 if not re.fullmatch('[A-Za-z][A-Za-z0-9_-]{1,30}',n):raise ValueError()
 return auth/('panel.hash' if admin else n+'.vpn')
def store(n,pw,admin=False):
 if not 14<=len(pw)<=64 or not pw.isascii() or not pw.isprintable() or pw!=pw.strip():raise ValueError()
 p=credential(n,admin);tmp=P(str(p)+'.new');tmp.write_bytes(bcrypt.hashpw(pw.encode(),bcrypt.gensalt(12)));tmp.replace(p)
def check(n,pw,admin=False):
 p=credential(n,admin);event='loginfail' if admin else 'denied';now=int(time.time())
 if db.execute('SELECT count(*) FROM events WHERE n=? AND op=? AND t>?',(n,event,now-120)).fetchone()[0]>=6:return False
 return p.exists() and 0<len(pw.encode())<=72 and bcrypt.checkpw(pw.encode(),p.read_bytes())
db.execute("""CREATE TABLE IF NOT EXISTS leases(
 n TEXT NOT NULL,port INTEGER NOT NULL,ip TEXT NOT NULL UNIQUE,peer TEXT NOT NULL,
 proto TEXT NOT NULL CHECK(proto IN ('tcp','udp')),PRIMARY KEY(n,proto,peer,port))""")
def cap(u):return u.get('cap',len(u.get('slots',[u['id']])))
def enabled(u):return u['on'] and u['end']>time.time() and (not u['limit'] or u['used']<u['limit'])
import sys
sys.path.insert(0,'/opt/orvix/app')
import dnschoices as dc
def rules(accounts):
 cmd=['flush set inet orvix valid','flush chain inet orvix accounts']
 leases=db.execute('select n,ip,proto from leases').fetchall()
 for name,ip,proto in leases:
  u=accounts.get(name)
  if not u:continue
  # Another daemon may have activated this user before the panel's next tick.
  if u.get('waiting'):
   u=u.copy();activate_state(name,u)
  if not enabled(u):continue
  left=int(u['end']-time.time());i=int(u['id']);ip=str(ipaddress.IPv4Address(ip))
  if left<1:continue
  expiry='' if u['end']==253402214400 else f' timeout {left}s'
  cmd.append(f'add element inet orvix valid {{ {ip}{expiry} }}')
  dev=dc.POOLS[proto][0]
  for direction,side in (('iifname','saddr'),('oifname','daddr')):
   rule=f'add rule inet orvix accounts {direction} "{dev}" ip {side} {ip} '
   if u['limit']:cmd.extend([rule+f'quota name "u{i}" drop',rule+'accept'])
   else:cmd.append(rule+f'counter name "c{i}" accept')
 cmd.extend(dc.rules(leases))
 return cmd
def apply(accounts):
 import subprocess
 subprocess.run(['/usr/sbin/nft','-f','-'],input='\n'.join(rules(accounts))+'\n',text=True,check=True,timeout=5)
db.execute('create table if not exists activated(n text primary key, started integer)')
def activate_state(n,u):
 if u.get('waiting'):
  row=db.execute('select started from activated where n=?',(n,)).fetchone()
  if row:u.update(waiting=False,end=row[0]+u['days']*86400)
def pinok(n,e):
 pin=auth/(n+'.pinned')
 if not pin.exists():return True
 import ssl,hashlib
 expected=hashlib.sha256(ssl.PEM_cert_to_DER_cert((base/'users'/(n+'.pem')).read_text())).hexdigest()
 return secrets.compare_digest(expected,e.get('tls_digest_sha256_0','').replace(':','').lower())
def routes(cn):
 if (auth/(cn+'.no-direct')).exists():return ''
 f=base/'direct.push'
 if not f.is_file():return ''
 lines=f.read_text().splitlines()
 if not all(re.fullmatch(r'push "route [0-9.]+ [0-9.]+ net_gateway"',line) for line in lines):return ''
 return '\n'.join(lines)+'\n'
def mh_secret(n):
 import hmac
 key=(auth/'mh-key').read_bytes()
 if len(key)!=32:raise ValueError()
 return 'M1-'+hmac.digest(key,n.encode()+b':'+credential(n).read_bytes(),'sha256').hex()[:48]
def vpn_check(n,pw):
 if pw.startswith('M1-') and len(pw)==51:
  try:
   if secrets.compare_digest(pw.encode(),mh_secret(n).encode()):return True
  except (ValueError,OSError):pass
 return check(n,pw)
def hook():
 if len(sys.argv)==3 and sys.argv[1]=='init' and sys.argv[2] in dc.POOLS:
  with db:
   db.execute('BEGIN IMMEDIATE')
   db.execute('DELETE FROM leases WHERE proto=?',(sys.argv[2],))
   apply(json.loads((base/'accounts.json').read_text()))
  return 0
 # The server supplies a fixed transport argument, never a client preference.
 if len(sys.argv)<2 or sys.argv[1] not in dc.POOLS:return 1
 proto=sys.argv[1];e=os.environ;cn=e.get('common_name','');kind=e.get('script_type','')
 peer=e.get('trusted_ip','');port=e.get('trusted_port','')
 if not re.fullmatch('[A-Za-z][A-Za-z0-9_-]{1,30}',cn):return 1
 if kind=='user-pass-verify':
  if len(sys.argv)!=3:return 1
  peer=e.get('untrusted_ip',peer)
  vals=P(sys.argv[2]).read_text().splitlines();ok=len(vals)==2 and vals[0]==cn and (base/'ccd'/cn).is_file() and pinok(cn,e) and vpn_check(cn,vals[1]);audit(cn,'verified' if ok else 'denied',peer);return 0 if ok else 1
 if not port.isdecimal() or not 1<=int(port)<=65535:return 1
 try:peer=str(ipaddress.IPv4Address(peer))
 except ValueError:return 1
 port=int(port);endpoint=(cn,proto,peer,port)
 if kind=='client-connect':
  if e.get('username')!=cn or len(sys.argv)!=3:return 1
  with db:
   db.execute('BEGIN IMMEDIATE');accounts=json.loads((base/'accounts.json').read_text());u=accounts.get(cn)
   if u:activate_state(cn,u)
   if not u or not pinok(cn,e) or not (base/'ccd'/cn).is_file() or not enabled(u):return 1
   busy={x[0] for x in db.execute('select ip from leases')};k=cap(u);num=db.execute('select count(*) from leases where n=?',(cn,)).fetchone()[0]
   if db.execute('select 1 from leases where n=? and proto=? and peer=? and port=?',endpoint).fetchone():return 1
   pool=dc.POOLS[proto][1]
   ip=None if k and num>=k else next((pool+str(i) for i in [u['id'],*range(2,255)] if 2<=i<=254 and pool+str(i) not in busy),None)
   if ip:
    if u.get('waiting'):
     db.execute('insert or ignore into activated values(?,?)',(cn,int(time.time())));activate_state(cn,u)
    P(sys.argv[2]).write_text(f'ifconfig-push {ip} 255.255.255.0\n'+routes(cn))
    db.execute('insert into leases(n,proto,peer,port,ip) values(?,?,?,?,?)',(*endpoint,ip))
    _record(cn,'connect',peer,ip)
    apply(accounts)
  if not ip:audit(cn,'full',peer);return 1
  return 0
 if kind=='client-disconnect':
  with db:
   db.execute('BEGIN IMMEDIATE')
   r=db.execute('select peer,ip from leases where n=? and proto=? and peer=? and port=?',endpoint).fetchone()
   if r:
    db.execute('delete from leases where ip=?',(r[1],))
    apply(json.loads((base/'accounts.json').read_text()))
  if r:audit(cn,'disconnect',*r,e.get('bytes_received'),e.get('bytes_sent'))
  return 0
 return 1
if __name__=='__main__':raise SystemExit(hook())
