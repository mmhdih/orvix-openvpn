# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mahdi Habibi and ORVIX contributors
import json,os,re,sys,subprocess as sp,fcntl,time
from pathlib import Path as P
root=P('/var/lib/orvix-dns')
settings=root/'settings.json'
groups={'sc':('soundcloud.com','sndcdn.com','soundcloud-pax.pandora.com','adserver.pandora.com'),'yt':('youtube.com','youtube-nocookie.com','ads.youtube.com'),'ig':('instagram.com','ads.facebook.com')}
extra=['ads.instagram.com','ads.facebook.com','ads.youtube.com','promoted.soundcloud.com','promoted.sndcdn.com','va.sndcdn.com','soundcloud-pax.pandora.com','adserver.pandora.com']
def config():return json.loads(settings.read_text()) if settings.exists() else dict(enabled=True,sc=True,ig=True,yt=True,allow=[],deny=[])
def domains(x):
 out=sorted(set(i.lower().rstrip('.') for i in x.split()))
 if any(not re.fullmatch(r'(?=.{3,253}$)(?:[a-z0-9][a-z0-9-]{0,62}\.)+[a-z]{2,63}',i) for i in out):raise ValueError()
 return out
def save(file,s):
 t=file.with_suffix('.new');t.write_text(s);t.chmod(0o640);t.replace(file)
def update(d):
 c={k:d.get(k)=='on' for k in ('enabled',*groups)};c.update({k:domains(d.get(k,'')) for k in ('allow','deny')})
 if set(c['allow'])&set(c['deny']):raise ValueError()
 save(settings,json.dumps(c))
def compilelist(c,text):
 blocked={i.strip() for i in text.splitlines() if not i.startswith("#")};blocked.discard('')
 if not 1<len(blocked)<900000 or 'doubleclick.net' not in blocked or any(not re.fullmatch(r'[a-z0-9_.-]{3,253}',i) or '.' not in i for i in blocked) or blocked.intersection(('youtube.com','soundcloud.com','instagram.com','google.com','example.com','sndcdn.com')):raise ValueError('invalid list')
 blocked.update(extra);allow={'graph.instagram.com','graph-fallback.instagram.com'}
 for k,roots in groups.items():
  if not c[k]:allow.update(roots)
 suffix=tuple('.'+x for x in allow);blocked={i for i in blocked if not i.endswith(suffix)}-allow
 blocked.update(c['deny']);allow=set(c['allow']);blocked-=allow
 if allow:blocked={i for i in blocked if not i.endswith(tuple('.'+x for x in allow))}
 if not c['enabled']:blocked=set()
 data=''.join('server=/'+i+'/\n' for i in sorted(blocked))+''.join('server=/'+i+'/#\n' for i in sorted(allow))
 return len(blocked),data
if __name__=='__main__':
 lock=open(root/'builder.lock','a');fcntl.flock(lock,fcntl.LOCK_EX)
 src=root/'list.txt';dest=root/'servers.conf';c=config()
 if 'refresh' in sys.argv:
  text=sp.check_output(['curl','-fsS','--max-time','50','--max-filesize','20000000','https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/pro.plus-onlydomains.txt'],text=True)
  if not 100000<len(text.splitlines())<950000:raise ValueError('incomplete download')
 else:text=src.read_text()
 size,rules=compilelist(c,text);save(dest,rules)
 if 'refresh' in sys.argv:save(src,text)
 if not settings.exists():save(settings,json.dumps(c))
 if 'init' not in sys.argv:sp.run(['systemctl','reload-or-restart','orvix-dns@8.service'],check=True)
 save(root/'applied.json',json.dumps(dict(count=size,ts=int(time.time()),config=c)));print(size)
