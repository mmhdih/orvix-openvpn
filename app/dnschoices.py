# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mahdi Habibi and ORVIX contributors
import os, json, tempfile, ipaddress, re, time
from pathlib import Path as P
POOLS={'tcp':('tunorvix','10.93.0.'),'udp':('tunorvixudp','10.93.1.')}
BASE=P('/var/lib/orvix')
PREF=BASE/'auth'/'dnschoices.json'
ROOT=P('/var/lib/orvix-dns')
KEYS={'ads':8,'ir':1,'cn':2,'ru':4}
DEFAULT={k:'no' for k in KEYS}
TITLES={'ads':'تبلیغات و ردیاب‌ها','ir':'دامنه‌های ایران','cn':'دامنه‌های چین','ru':'دامنه‌های روسیه'}
MODES={'yes':'اختیاری · پیش‌فرض روشن','no':'اختیاری · پیش‌فرض خاموش','on':'همیشه روشن','off':'همیشه خاموش'}
GROUPS={'ir':'ir xn--mgba3a4f16a xn--mgba3a4fra aparat.com digikala.com filimo.com torob.com varzesh3.com','cn':'cn xn--fiqs8s xn--fiqz9s baidu.com bilibili.com douyin.com jd.com qq.com taobao.com tencent.com weibo.com zhihu.com','ru':'ru xn--p1ai vk.com vk.me yandex.com yandex.net'}

def read():
    if not PREF.exists():return {'modes':DEFAULT.copy(),'users':{}}
    c=json.loads(PREF.read_text());validate(c['modes'])
    if not isinstance(c['users'],dict):raise ValueError()
    return c

def validate(m):
    if set(m)!=set(KEYS) or not all(x in MODES for x in m.values()):raise ValueError('Invalid DNS settings')

def ads_enabled():
    return json.loads((ROOT/'settings.json').read_text())['enabled'] is True

def selected(n,c,ads):
    result={}
    for k,mode in c['modes'].items():
        if k=='ads' and not ads:mode='off'
        val=mode=='on' if mode in ('on','off') else c['users'].get(n,{}).get(k,mode=='yes')
        if type(val)!=bool:raise ValueError()
        result[k]=(val,mode in ('on','off'))
    return result

def rules(leases,c=None):
    c=read() if c is None else c;ads=ads_enabled()
    out=['flush chain inet orvix predns','flush chain inet orvix dnschoices']
    for name,ip,proto in leases:
        dev,prefix=POOLS[proto];gateway=prefix+'1'
        ip=str(ipaddress.IPv4Address(ip))
        if not ip.startswith(prefix):raise ValueError('lease in wrong pool')
        mask=sum(KEYS[k] for k,(v,_) in selected(name,c,ads).items() if v)
        port=5354 if mask==15 else 15440+mask
        match=f'iifname "{dev}" ip saddr {ip} '
        out.append('add rule inet orvix predns '+match+'meta l4proto { tcp, udp } th dport 53 '+f'counter dnat ip to {gateway}:{port}')
        # Check the selected port again on input: old conntrack mappings may survive a policy change.
        out.append('add rule inet orvix dnschoices '+match+f'ip saddr @valid ip daddr {gateway} ct status dnat th dport {port} jump accounts')
    out.append('add rule inet orvix dnschoices counter drop')
    return out

def commit(ac,accounts,modify):
    import subprocess as sp
    with ac.db:
        ac.db.execute('BEGIN IMMEDIATE');c=read();modify(c);validate(c['modes'])
        c['users']={n:m for n,m in c['users'].items() if n in accounts}
        leases=ac.db.execute('select n,ip,proto from leases').fetchall()
        cmd='\n'.join(rules(leases,c))+'\n'
        def load(text,check=False):
            sp.run(['/usr/sbin/nft']+(['-c'] if check else [])+['-f','-'],text=True,input=text,check=True,timeout=4)
        load(cmd,True)
        with tempfile.NamedTemporaryFile(dir=PREF.parent,mode='w',delete=False,suffix='.tmp') as f:
            json.dump(c,f);f.flush();os.fsync(f.fileno())
        try:
            load(cmd)
            try:os.replace(f.name,PREF)
            except Exception:
                load('\n'.join(rules(leases))+'\n');raise
        finally:P(f.name).unlink(missing_ok=True)

def change_policy(m,ac,accounts):
    validate(m);commit(ac,accounts,lambda c:c.update(modes=m.copy()))

def change_user(n,m,ac,accounts):
    if n not in accounts or not ac.enabled(accounts[n]):raise PermissionError()
    def update(c):
        states=selected(n,c,ads_enabled());allowed={k for k,(_,locked) in states.items() if not locked}
        if not allowed or set(m)!=allowed or any(v not in ('on','off','default') for v in m.values()):raise ValueError()
        prefs=c['users'].setdefault(n,{})
        for k,v in m.items():
            if v=='default':prefs.pop(k,None)
            else:prefs[k]=v=='on'
    commit(ac,accounts,update)


def config(mask):
    if not 0<=mask<=15:raise ValueError()
    whitelist=set(re.findall(r'^local=/([a-z0-9.-]+)/$',(ROOT/'country.conf').read_text(),re.M))
    if whitelist!={x for text in GROUPS.values() for x in text.split()}:raise ValueError('review domain mapping before activation')
    lines=['port='+str(5354 if mask==15 else 15440+mask),'bind-dynamic',*('listen-address='+p+'1' for _,p in POOLS.values()),'no-resolv','no-hosts','no-poll','cache-size=512','no-negcache','stop-dns-rebind','domain-needed','bogus-priv']
    if mask>8:
        lines[lines.index('cache-size=512')]='cache-size=0';lines.append('server=127.0.0.1#15448')
    else:lines+=['server=1.1.1.1','server=9.9.9.9']
    if mask==8:lines+=['listen-address=127.0.0.1','servers-file='+str(ROOT/'servers.conf')]
    for code,domains in GROUPS.items():
        if mask&KEYS[code]:lines+=['local=/'+d+'/' for d in domains.split()]
    return '\n'.join(lines)+'\n'


EN_TITLES={'ads':'Ads and trackers','ir':'Iranian domains','cn':'Chinese domains','ru':'Russian domains'}
EN_MODES={'yes':'Optional · on by default','no':'Optional · off by default','on':'Always on','off':'Always off'}

def policy_ui(form):
    from orvix_lang import T
    c=read();out='<div id=policyPicker><h2>'+T('اختیار فیلترها برای مشترک‌ها','Subscriber filter permissions')+'</h2><p>'+T('حالت اختیاری به هر مشترک اجازه می‌دهد از لینک ثابت خود انتخاب کند. حالت همیشه روشن یا خاموش، انتخاب همه را قفل می‌کند. با بازگشت به حالت اختیاری، انتخاب قبلی افراد برمی‌گردد.','Optional filters let subscribers choose in their portal. Always on or off locks a filter for everyone. Switching back to optional restores saved choices.')+'</p>'+form('dnsPolicy')+'<div class=pair>'
    for key,label in T(TITLES, EN_TITLES).items():
        out+=f'<label>{label}<select name="{key}" required>'
        for v,t in T(MODES, EN_MODES).items():out+=f'<option value="{v}"'+(' selected' if c['modes'][key]==v else '')+'>'+t+'</option>'
        out+='</select></label>'
    return out+'</div><p>'+T('این تنظیمات فقط برای DNS عبوری از VPN هستند. برداشتن فیلتر یک کشور می‌تواند درخواست نام دامنه را به DNS بالادست بفرستد؛ محدودیت آی‌پی سرور و مسیر مستقیم جدا هستند. کلید اصلی تبلیغات در پایین، بر انتخاب تبلیغات اولویت دارد.','Only DNS through the VPN is affected. Unblocked domain queries may reach upstream DNS. Direct routes and IP restrictions are separate. The global ad switch below takes precedence.')+'</p><button class=primary>'+T('ذخیرهٔ اختیار مشترک‌ها','Save permissions')+'</button></form></div><hr>'

def user_ui(n,form,saved):
    from orvix_lang import T
    c=read();states=selected(n,c,ads_enabled());prefs=c['users'].get(n,{})
    out='<section id=filterSettings class=box><h2>'+T('فیلترهای من','My filters')+'</h2><small>'+T('فقط روی حساب تو و دستگاه‌های همین اشتراک اثر دارد.','Applies only to this account and its devices.')+'</small>'
    if saved:out+='<strong role=status>'+T('ذخیره شد. اگر هنوز نتیجهٔ قبلی را می‌بینی، یک بار اتصال را قطع و وصل کن.','Saved. Reconnect if you still see cached results.')+'</strong>'
    out+=form('userFilters');any_open=False
    for k,label in T(TITLES, EN_TITLES).items():
        v,locked=states[k];now=T('روشن','On') if v else T('خاموش','Off')
        status_text=T('وضعیت: ','Status: ')
        out+=f'<div class=filterrow><div><label for="dns_{k}">{label}</label><small>{status_text}{now}</small></div>'
        if locked:out+='<span class=locked>'+T('تعیین‌شده توسط مدیر','Set by administrator')+'</span>'
        else:
            any_open=True;val=('on' if prefs[k] else 'off') if k in prefs else 'default'
            out+=f'<select id="dns_{k}" aria-label="{label}" name={k}>'
            for key,text in [('default',T('پیش‌فرض مدیر','Admin default')),('on',T('روشن','On')),('off',T('خاموش','Off'))]:out+=f'<option value={key}'+(' selected' if val==key else '')+'>'+text+'</option>'
            out+='</select>'
        out+='</div>'
    if any_open:out+='<button type=submit class=primary>'+T('ذخیرهٔ فیلترهای من','Save my filters')+'</button>'
    out+='</form><small>'+T('روشن یعنی مسدود کردن دامنه‌های فهرست‌شده در DNS این VPN. ترافیک مستقیم یا DNS رمزگذاری‌شده شامل نمی‌شود. خاموش کردن، محدودیت آی‌پی سرور را برنمی‌دارد. تبلیغی که از خودِ دامنهٔ محتوا می‌آید ممکن است بماند.','On blocks listed domains on VPN DNS. Direct traffic and encrypted DNS are excluded. Turning a filter off does not remove server IP restrictions. Ads served from the content domain may remain.')+'</small></section>'
    return out
