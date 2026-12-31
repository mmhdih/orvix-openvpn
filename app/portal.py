# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mahdi Habibi and ORVIX contributors
"""Personal portal for the panel's single-process, serial request loop.

Renewal, DNS preferences and stable login identifiers persist. Sessions and one-use grants die on restart.
Dispatch POST after exact Origin validation, admin() after admin CSRF.
"""
import hashlib
import json
import re
import secrets
import time
from functools import lru_cache
from html import escape as esc
from http.cookies import SimpleCookie, CookieError
from base64 import b64encode
from pathlib import Path

SESSION = 3600
GRANT = 900
_sessions = {}
_grants = {}
_attempts = []
_STATUS = {'pending': 'در انتظار بررسی', 'done': 'انجام شد', 'rejected': 'رد شد'}


def _base(h, g):
    return h.mount + g['prefix']


def _cookie(h):
    return '__Secure-orvix-user' if h.web else 'orvix-user'


def _redirect(h, g, sid=None):
    path = _base(h, g) + '/user'
    h.send_response(303)
    h.send_header('Location', path+('#filterSettings' if getattr(h,'saved_choices',False) else ''))
    h.send_header('Cache-Control', 'no-store')
    h.send_header('Content-Length', '0')
    if sid is not None:
        flags = '; Secure' if h.web else ''
        h.send_header('Set-Cookie', f'{_cookie(h)}={sid}; Path={path}; Max-Age={SESSION if sid else 0}; HttpOnly; SameSite=Strict{flags}')
    try:
        h.end_headers()
    except (BrokenPipeError, ConnectionResetError):
        pass
    return True


def _version(g, n):
    if n not in g['users'] or not g['validname'](n):
        return None
    try:
        st = g['ac'].credential(n).stat()
        return st.st_ino, st.st_mtime_ns, st.st_ctime_ns
    except OSError:
        return None


def _prune():
    now = time.monotonic()
    for store in (_sessions, _grants):
        for k, row in list(store.items()):
            if row['until'] <= now:
                del store[k]


def _session(h, g):
    _prune()
    c = SimpleCookie()
    try:
        c.load(h.headers.get('Cookie', ''))
        sid = c[_cookie(h)].value
    except (CookieError, KeyError):
        return '', None
    row = _sessions.get(sid)
    if not row or row['base'] != _base(h, g):
        return '', None
    if row['version'] != _version(g, row['n']):
        del _sessions[sid]
        return '', None
    return sid, row


def _requests(g):
    db = g['ac'].db
    db.execute('''CREATE TABLE IF NOT EXISTS portal_renewal(
        n TEXT PRIMARY KEY, ticket TEXT NOT NULL, created INTEGER NOT NULL,
        state TEXT NOT NULL, updated INTEGER NOT NULL)''')
    return db


def _request(g, n):
    db = _requests(g)
    now = int(time.time())
    with db:
        result = db.execute('''INSERT INTO portal_renewal VALUES(?,?,?,'pending',?)
          ON CONFLICT(n) DO UPDATE SET ticket=excluded.ticket,created=excluded.created,
          state='pending',updated=excluded.updated WHERE state!='pending' AND updated<=?''',
          (n, secrets.token_hex(16), now, now, now - 300))
    if result.rowcount:
        g['ac'].audit(n, 'درخواست تمدید')


def _form(op, csrf='', n='', path=''):
    action = f' action="{esc(path)}"' if path else ''
    fields = [('op', op), ('csrf', csrf), ('n', n)]
    return f'<form method=post{action}>' + ''.join(
        f'<input type=hidden name={key} value="{esc(value)}">' for key, value in fields if value)


@lru_cache(maxsize=1)
def _font():
    try:
        return b64encode(Path('/opt/orvix/app/font.woff2').read_bytes()).decode()
    except OSError:
        return ''


_STYLE = '''*{box-sizing:border-box}body{--bg:#f2f5fa;--card:white;--line:#dae3ed;--text:#13203b;--sub:#53667f;--a:#006858;--warn:#ad293e;background:var(--bg);color:var(--text);font:16px/1.9 v,Tahoma,sans-serif;margin:0}
body.night{color-scheme:dark;--bg:#090e21;--card:#141a32;--text:#edf3ff;--sub:#acbbd4;--line:#2b3950;--a:#59e7c4;--warn:#ff998a}
main{max-width:720px;margin:auto;padding:20px 12px 48px}header,.tools,.row{display:flex;align-items:center;gap:10px;flex-wrap:wrap}header,.row{justify-content:space-between}h1,h2,p,form{margin:0}h1{font-size:22px}h2{font-size:18px}p,small,label{color:var(--sub)}.box{margin-top:16px;padding:clamp(14px,4vw,24px);background:var(--card);border:1px solid var(--line);border-radius:18px;display:grid;gap:12px;grid-template-columns:minmax(0,1fr)}button,a,input{font:inherit;color:inherit;border:1px solid var(--line);padding:8px 14px;min-height:44px;background:var(--card);border-radius:11px}button,a,summary{cursor:pointer;text-decoration:none}.primary{background:#6335de;color:white;border:0}input{display:block;direction:ltr;width:100%;background:var(--bg);margin:4px 0 12px}progress{width:100%;accent-color:var(--a)}strong,summary{color:var(--a)}[role=alert]{color:var(--warn)}:focus-visible{outline:3px solid #ecaa41}bdi{overflow-wrap:anywhere}details{border-top:1px solid var(--line);padding-top:10px}[hidden]{display:none!important}.filterrow{display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;padding:12px 0;border-top:1px solid var(--line)}.filterrow small{display:block;color:var(--sub)}.filterrow select{background:var(--bg);border:1px solid var(--line);min-height:44px;border-radius:12px;color:inherit;font:inherit;padding:4px 9px;max-width:100%}.locked{font-size:13px;background:var(--bg);color:var(--sub);border-radius:12px;padding:5px 10px}#filterSettings button{width:100%;margin-top:8px}'''
_GUIDE = '''<section class=box id=guide><h2>راهنمای اتصال و نصب برنامه‌ها</h2><p>این لینک را در مرورگر باز کن، نه در قسمت ورود با نشانی برنامه. برای OpenVPN Connect فایل عادی و برای برنامهٔ سازگار با Mihomo فایل هوشمند YAML را بگیر. فایل هوشمند با پسوند ovpn مخصوص خط فرمان لینوکس است.</p>
<small>دستگاهت را انتخاب کن. فایل هوشمند YAML را فقط در برنامه‌ای وارد کن که از OpenVPN در Mihomo پشتیبانی می‌کند. سازگاری همهٔ نسخه‌ها روی دستگاه واقعی آزمایش نشده.</small>
<details id=ios><summary>آیفون و آیپد · iOS / iPadOS</summary><p><strong>هوشمند · YAML</strong></p><a href="https://apps.apple.com/us/app/clash-rule-based-proxy/id6794257189" target="_blank" rel="noopener noreferrer" referrerpolicy="no-referrer" style="display:block;overflow-wrap:anywhere;margin:8px 0;color:var(--a);font-weight:600">Clash - Rule Based Proxy · اپ‌استور ↗</a><p>فایل YAML را در Files ذخیره کن و از بخش پروفایل‌ها وارد کن. حالت Rule را انتخاب کن و مجوز VPN را بده.</p><p style="margin-top:14px"><strong>عادی · OVPN</strong></p><a href="https://apps.apple.com/us/app/openvpn-connect/id590379981" target="_blank" rel="noopener noreferrer" referrerpolicy="no-referrer" style="display:block;overflow-wrap:anywhere;margin:8px 0;color:var(--a);font-weight:600">OpenVPN Connect · اپ‌استور ↗</a>از اپ‌استور OpenVPN Connect را نصب کن. فایل عادی را در Files ذخیره کن. در برنامه روی + و سپس Upload File بزن، فایل را انتخاب کن و افزودن پروفایل را تأیید کن. هنگام اتصال اجازهٔ ساخت VPN را بده.</details>
<details id=android><summary>اندروید</summary><p><strong>هوشمند · YAML</strong></p><a href="https://github.com/concord-net/FlClash/releases/latest" target="_blank" rel="noopener noreferrer" referrerpolicy="no-referrer" style="display:block;overflow-wrap:anywhere;margin:8px 0;color:var(--a);font-weight:600">FlClash · گیت‌هاب ↗</a><p>برای بیشتر گوشی‌ها نسخهٔ Android arm64-v8a با پسوند APK را بگیر. فایل YAML را به‌عنوان پروفایل محلی وارد کن. حالت Rule را انتخاب کن و مجوز VPN را بده.</p><p style="margin-top:14px"><strong>عادی · OVPN</strong></p><a href="https://play.google.com/store/apps/details?id=net.openvpn.openvpn" target="_blank" rel="noopener noreferrer" referrerpolicy="no-referrer" style="display:block;overflow-wrap:anywhere;margin:8px 0;color:var(--a);font-weight:600">OpenVPN Connect · گوگل پلی ↗</a>OpenVPN Connect را نصب کن. در بخش My Profiles روی + بزن، Upload File را انتخاب کن و فایل عادی را از Downloads باز کن. افزودن پروفایل و مجوز اتصال VPN را تأیید کن.</details>
<details id=win><summary>ویندوز</summary><p><strong>هوشمند · YAML</strong></p><a href="https://github.com/clash-verge-rev/clash-verge-rev/releases/latest" target="_blank" rel="noopener noreferrer" referrerpolicy="no-referrer" style="display:block;overflow-wrap:anywhere;margin:8px 0;color:var(--a);font-weight:600">Clash Verge Rev · ویندوز ↗</a><p>از بخش Assets نصب‌کنندهٔ ویندوز را بگیر، پروفایل محلی را وارد و TUN را روشن کن. حالت Rule را انتخاب کن و مجوز VPN را بده.</p><p style="margin-top:14px"><strong>عادی · OVPN</strong></p><a href="https://openvpn.net/client/" target="_blank" rel="noopener noreferrer" referrerpolicy="no-referrer" style="display:block;overflow-wrap:anywhere;margin:8px 0;color:var(--a);font-weight:600">OpenVPN Connect · ویندوز ↗</a>OpenVPN Connect را نصب و اجرا کن. فایل عادی را روی پنجرهٔ برنامه بکش و تأیید کن. اگر ویندوز اجازهٔ تغییر تنظیمات شبکه خواست، نام برنامه را بررسی و تأیید کن.</details>
<details id=mac><summary>مک · macOS</summary><p><strong>هوشمند · YAML</strong></p><a href="https://github.com/clash-verge-rev/clash-verge-rev/releases/latest" target="_blank" rel="noopener noreferrer" referrerpolicy="no-referrer" style="display:block;overflow-wrap:anywhere;margin:8px 0;color:var(--a);font-weight:600">Clash Verge Rev · مک ↗</a><p>از بخش Assets برای مک‌های سری M نسخهٔ aarch64 و برای اینتل x64 با پسوند DMG را بگیر. پروفایل را وارد و TUN را روشن کن. حالت Rule را انتخاب کن و مجوز VPN را بده.</p><p style="margin-top:14px"><strong>عادی · OVPN</strong></p><a href="https://openvpn.net/client/" target="_blank" rel="noopener noreferrer" referrerpolicy="no-referrer" style="display:block;overflow-wrap:anywhere;margin:8px 0;color:var(--a);font-weight:600">OpenVPN Connect · مک ↗</a>OpenVPN Connect را نصب کن و در صورت درخواست، افزونهٔ شبکه را در تنظیمات سیستم مجاز کن. روی فایل عادی دوبار کلیک کن و وارد کردن آن را تأیید کن.</details>
<details id=linux><summary>لینوکس · عادی و هوشمند</summary><p><strong>هوشمند · YAML</strong></p><a href="https://github.com/MetaCubeX/mihomo/releases/latest" target="_blank" rel="noopener noreferrer" referrerpolicy="no-referrer" style="display:block;overflow-wrap:anywhere;margin:8px 0;color:var(--a);font-weight:600">Mihomo · نسخه‌های لینوکس ↗</a><p>نسخهٔ متناسب با پردازنده را بگیر. فایل YAML را با هستهٔ Mihomo و دسترسی TUN اجرا کن. حالت Rule را انتخاب کن و مجوز VPN را بده.</p><p style="margin-top:14px"><strong>عادی · OVPN</strong></p><a href="https://openvpn.net/community/" target="_blank" rel="noopener noreferrer" referrerpolicy="no-referrer" style="display:block;overflow-wrap:anywhere;margin:8px 0;color:var(--a);font-weight:600">OpenVPN Community · لینوکس ↗</a>برای فایل عادی، در تنظیمات شبکه گزینهٔ افزودن VPN از فایل را با افزونهٔ OpenVPN انتخاب کن. برای حالت هوشمند، بستهٔ OpenVPN را نصب کن، ترمینال را در پوشهٔ دانلود باز کن و نام فایل خودت را جای FILE.ovpn بگذار:<pre dir=ltr style="white-space:pre-wrap;overflow-wrap:anywhere">sudo openvpn --config ./FILE.ovpn</pre>پس از رمز سیستم، نام و رمز اشتراک را وارد کن. تا نمایش <bdi>Initialization Sequence Completed</bdi> صبر کن و ترمینال را باز بگذار. با <bdi>Ctrl+C</bdi> قطع کن. برای برگشت، فایل عادی را اجرا کن. این روش فقط در خط فرمان لینوکس آزمایش شده است.</details>
<details id=chrome><summary>کروم‌بوک · ChromeOS</summary><p style="margin-top:14px"><strong>عادی · OVPN</strong></p><a href="https://play.google.com/store/apps/details?id=de.blinkt.openvpn" target="_blank" rel="noopener noreferrer" referrerpolicy="no-referrer" style="display:block;overflow-wrap:anywhere;margin:8px 0;color:var(--a);font-weight:600">OpenVPN for Android · گوگل پلی ↗</a>اگر دستگاهت فروشگاه گوگل پلی دارد، OpenVPN for Android را نصب کن، گزینهٔ وارد کردن پروفایل از فایل را بزن و فایل عادی را از دانلودها انتخاب کن. در دستگاه‌های مدیریت‌شده ممکن است دسترسی مدیر لازم باشد.</details>
<details><summary>روتر و دستگاه‌های دیگر</summary>اگر دستگاه از OpenVPN Client با TCP، گواهی شخصی، نام و رمز و tls-crypt پشتیبانی می‌کند، فایل عادی را در بخش ورود فایل انتخاب کن. در غیر این صورت از برنامه روی گوشی یا رایانه استفاده کن.</details>
<p>نام و رمز اشتراک را در برنامه وارد کن و اتصال را روشن کن. فایل حاوی کلید خصوصی است؛ آن را نفرست. اگر نشانی سرور تغییر کرد، از همین لینک فایل جدید بگیر و جایگزین کن.</p><small>اگر مدیر مسیر مستقیم تعریف کند، آن مقصدها IP اینترنت خودت را می‌بینند. هیچ مسیری به‌صورت پیش‌فرض مستثنا نیست.</small></section>'''
def _page(h, body, status=200, script=''):
    h.reply('''<!doctype html><html lang=fa dir=rtl><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><meta name=robots content="noindex,nofollow"><title>ORVIX Portal | اشتراک من</title><style>@font-face{font-family:v;font-display:swap;src:url(data:font/woff2;base64,'''+_font()+')}' + _STYLE + '''</style><body><main><header><div style="display:flex;gap:8px;align-items:center"><svg xmlns="http://www.w3.org/2000/svg" width="40" height="40" viewBox="0 0 64 64" aria-hidden="true" style="stroke:none;display:block"><rect width="64" height="64" rx="16" style="fill:#0b1028"/><path style="fill:#9566ff" d="M53 17 32 5 9 18v28l10 6V24l13-7 11 6Z"/><path style="fill:#29e4d2" d="M11 47 32 59 55 46V18l-10-6v28l-13 7-11-6Z"/><path style="fill:#cec0ff;fill-rule:evenodd" d="m32 21 10 6v11l-10 6-10-6V27Zm0 6-5 3v5l5 3 5-3v-5Z"/></svg><div><b dir=ltr>ORVIX Portal</b><h1 style="margin:0;font-size:14px">اشتراک من</h1></div></div><button id=theme>روشن / تاریک</button></header>''' + body + '''</main><script nonce="__NONCE__">
    const ua=navigator.userAgent,os=/CrOS/.test(ua)?'chrome':/Android/.test(ua)?'android':/iPhone|iPod|iPad/.test(ua)||(/Macintosh/.test(ua)&&navigator.maxTouchPoints>1)?'ios':/Windows/.test(ua)?'win':/Macintosh/.test(ua)?'mac':/Linux/.test(ua)?'linux':'';
    const guide=document.querySelector('#guide');if(os&&guide){const target=guide.querySelector('#'+os);guide.insertBefore(target,guide.querySelector('details'));target.open=true}
    const night=v=>document.body.classList.toggle('night',v);night(matchMedia('(prefers-color-scheme:dark)').matches);
    try{if(localStorage.mvtheme)night(localStorage.mvtheme==='night')}catch{}
    document.getElementById('theme').onclick=()=>{const on=document.body.classList.toggle('night');try{localStorage.mvtheme=on?'night':'day'}catch{}};
    window.addEventListener('pageshow',e=>{if(e.persisted)location.reload()});
    document.addEventListener('formdata',e=>{const p=e.target.querySelector('input[type=password]');if(p)p.value=''});
    ''' + script + '</script></body></html>', status)
    return True


def _login_page(h, g, msg='', code=200, n=''):
    body = '<div class=box><h2>ورود با حساب اتصال</h2><p>برای دانلود پروفایل هوشمند Mihomo یا فایل عادی OpenVPN وارد شو. دکمه‌های دانلود بالای صفحهٔ بعد هستند.</p>'
    if msg:
        body += '<p role=alert>' + esc(msg) + '</p>'
    body += _form('userLogin', path=_base(h, g)+'/user') + f'''<label>نام کاربری<input name=n value="{esc(n[:31])}" autocomplete=username autocapitalize=none spellcheck=false maxlength=31 required></label><label>رمز اشتراک<input name=pw type=password autocomplete=current-password maxlength=64 required></label><button class=primary>ورود و مشاهدهٔ پروفایل‌ها</button></form></div>'''
    return _page(h, body + _GUIDE, code)


def _allow_attempt(n):
    # Shared login and download budget behind the Unix bridge.
    now = time.monotonic()
    _attempts[:] = [(t,k) for t,k in _attempts if t > now - 120]
    if len(_attempts) >= 40 or sum(k == n for _,k in _attempts) >= 6:
        return False
    _attempts.append((now,n))
    return True


def _login(h, g, d):
    n, pw = d.get('n','').strip(), d.get('pw','')
    now = time.monotonic()
    msg = 'ورود انجام نشد. نام و رمز را بررسی کن و پس از چند تلاش، دو دقیقه صبر کن.'
    if not _allow_attempt(n):
        return _login_page(h, g, msg, 429, n)
    ac = g['ac']
    ver = _version(g, n)
    if not ver or not ac.check(n, pw):
        ac.audit(n if ver else 'unknown', 'ورود ناموفق به اشتراک')
        return _login_page(h, g, msg, 401, n)
    old, _ = _session(h, g)
    _sessions.pop(old, None)
    sid = secrets.token_hex(32)
    ac.audit(n, 'ورود به اشتراک')
    _sessions[sid] = dict(n=n, version=ver, base=_base(h,g), until=now+SESSION, csrf=secrets.token_hex(32))
    return _redirect(h, g, sid)


def _amount(v):
    for unit, size in [('گیگابایت',10**9), ('مگابایت',10**6), ('کیلوبایت',1000), ('بایت',1)]:
        if v >= size or size == 1:
            return f'{v/size:,.2f} {unit}'


def _account(h, g, row):
    g['tick']()
    n, csrf = row['n'], row['csrf']
    u = g['users'][n]
    ac = g['ac']
    end, used, limit = u.get('end'), u['used'], u['limit']
    waiting = u.get('waiting')
    state = 'تعلیق' if not u['on'] else 'منقضی' if not waiting and end <= time.time() else 'اتمام حجم' if limit and used >= limit else 'در انتظار اولین اتصال' if waiting else 'فعال'
    expiry = 'نامحدود' if end==253402214400 else f"{u.get('days', '—')} روز از اولین اتصال" if waiting else g['jal'](end)+' تهران'
    current = g['online']()
    count = len(current.get(n, [])) if current is not None else 'نامشخص'
    last = ac.db.execute('SELECT t FROM last WHERE n=?',(n,)).fetchone()
    path = _base(h,g)+'/user'
    def form(op):
        return _form(op, csrf, path=path)
    def item(label, value):
        return f'<div class=row><small>{label}</small><bdi>{esc(str(value))}</bdi></div>'
    body = f'<div class=box><div class=row><h2><bdi>{esc(n)}</bdi> · {state}</h2>'+form('userLogout')+'<button>خروج</button></form></div>'
    if ac.enabled(u):
        body += '<section id=downloads style="display:grid;gap:10px"><h2>دانلود پروفایل</h2><small>رمز اشتراک را دوباره وارد کن و یکی از دو فایل را بگیر.</small>'
        body += _form('',csrf,path=path) + '<label>رمز اشتراک<input required type=password name=pw autocomplete=current-password maxlength=64></label><button style="width:100%" class=primary name=op value=userMihomo>دانلود هوشمند Mihomo · Orvix Smart</button><button style="width:100%;margin-top:10px" name=op value=userFile>دانلود عادی OpenVPN</button></form>'
        body += '<small>فایل هوشمند YAML برای برنامهٔ سازگار با Mihomo است و روی آیفون واقعی هنوز آزمایش نشده. برای OpenVPN Connect فایل عادی را بگیر. هر دو فایل خصوصی‌اند؛ آن‌ها را برای کسی نفرست.</small><a href="#guide" style="text-align:center;color:var(--a)">دانلود برنامه و راهنمای نصب ↓</a></section>'
    else:
        body += '<p role=alert>دانلود فعال نیست. وضعیت اشتراک را بررسی کن: '+esc(state)+'</p>'
    body += '</div>'
    if ac.enabled(u):body += g['dc'].user_ui(n,form,row.pop('dns_saved',False))
    body += '<div class=box><h2>جزئیات اشتراک</h2>'
    body += item('آخرین تغییر مقصد اتصال',g['jal'](Path('endpoint').stat().st_mtime)+' تهران')+'<p>اگر مقصد عوض شده، فایل تازه را دانلود و دوباره در برنامه وارد کن.</p>'
    body += item('اعتبار', expiry)+item('اتصال‌های فعال / سقف هم‌زمان',f"{count} / {ac.cap(u) or 'نامحدود'}")
    body += item('آخرین اتصال به وقت تهران',g['jal'](last[0]) if last else 'هنوز ثبت نشده')
    body += item('مصرف دوره (ارسال و دریافت)',_amount(used))+item('سقف دوره',_amount(limit) if limit else 'نامحدود')
    if limit:
        body += f'<progress aria-label="مصرف دوره" max="{limit}" value="{min(used,limit)}"></progress>'+item('باقی‌مانده',_amount(max(0,limit-used)))
    body += item('مصرف از ابتدا',_amount(used+u.get('history',0)))+'<small>نامحدود یعنی بدون سقف شخصی؛ ظرفیت کل شبکه مشترک است.</small><div class=tools>'
    body += f'<a href="{esc(path)}">به‌روزرسانی</a></div></div>'
    body += _GUIDE
    if ac.enabled(u):
        body += '<div class=box><h2>راهنمای Orvix Smart · Mihomo</h2><p>فقط محدوده‌های مستقیمی که مدیر تعیین کند با IP اینترنت خودت باز می‌شوند. پس از تغییر رمز، فایل جدید بگیر.</p><details><summary>راهنمای آیفون و آیپد</summary>اگر برنامهٔ سازگار با هستهٔ Mihomo و نوع OpenVPN داری، از بخش پروفایل‌ها فایل را از Files وارد کن. پروفایل اصلی را بدون بازنویسی انتخاب کن، حالت Rule را بزن و مجوز VPN را بده.</details><details><summary>اندروید، ویندوز، مک و لینوکس</summary>در برنامهٔ مبتنی بر Mihomo با پشتیبانی از OpenVPN، از بخش پروفایل‌ها فایل محلی را وارد و انتخاب کن. حالت Rule و TUN را فعال کن. اگر برنامه نوع OpenVPN را نپذیرفت از فایل عادی استفاده کن.</details></div>'
        if not g['direct'](n):body=body.replace('فقط محدوده‌های مستقیمی که مدیر تعیین کند با IP اینترنت خودت باز می‌شوند.', 'مسیر مستقیم برای این اشتراک خاموش است. پروفایل جدید مسیر مستقیم ندارد و برخی مقصدها ممکن است باز نشوند.')
        try:
            count = g['smart_routes']().count('\n') if g['direct'](n) else 0
        except (OSError, ValueError):
            body += '<div class=box><h2>اتصال هوشمند</h2><p>فهرست مسیرها آماده نیست. فایل عادی را دریافت کن.</p></div>'
        else:
            if count:body += f'''<div class=box><h2>هوشمند OpenVPN · فقط لینوکس</h2>
<p>آزمایش‌شده فقط با نسخهٔ خط فرمان <bdi>OpenVPN 2.5.11</bdi> در لینوکس. این فایل را با فایل YAML بالای صفحه اشتباه نگیر.</p>
<p>مقصدهای فهرست مسیرهای مستقیم مدیر از اینترنت خودت عبور می‌کنند، نشانی واقعی اینترنتت را می‌بینند و از سهمیهٔ VPN کم نمی‌شوند. تشخیص بر اساس IP است، نه دامنه. شامل IPv6 نیست.</p>
<p>بارگذاری {count:,} مسیر ممکن است چند دقیقه طول بکشد. در ترمینال با دسترسی مدیر، <bdi dir=ltr>openvpn --config FILE.ovpn</bdi> را با مسیر فایل اجرا کن و تا تکمیل اتصال صبر کن. پس از تغییر فهرست، فایل تازه را دریافت کن. برای بازگشت، اتصال را قطع و فایل عادی را اجرا کن.</p>'''
            if count:body += form('userSmart') + '<label>رمز اشتراک<input type=password name=pw required autocomplete=off></label><button>دانلود هوشمند لینوکس</button></form></div>'
    body += '<div class=box><h2>تمدید اشتراک</h2>'
    request = _requests(g).execute('SELECT state,updated FROM portal_renewal WHERE n=?',(n,)).fetchone()
    if request:
        body += item('آخرین درخواست',_STATUS[request[0]]+' · '+g['jal'](request[1])+' تهران')
    if not request or request[0] != 'pending':
        if request and time.time() < request[1]+300:
            body += '<p>پنج دقیقه پس از پاسخ مدیر می‌توانی درخواست دیگری ثبت کنی.</p>'
        else:
            body += '<p>ثبت درخواست برای مدیر، تاریخ و حجم را خودکار تغییر نمی‌دهد.</p>'+form('userRenew')+'<button>ثبت درخواست تمدید</button></form>'
    return _page(h, body+'</div>')


def _share_page(h):
    # Keep the bearer secret out of request URLs, Referer and proxy access logs.
    return _page(h, '''<div class=box><h2>دریافت فایل شخصی</h2><p>فقط یک بار می‌توانی فایل را بگیری. تا آمادهٔ ذخیره نیستی دکمه را نزن. اعتبار پیوند از زمان ساخت ۱۵ دقیقه است.</p><form method=post autocomplete=off><input type=hidden name=op value=shareFile><input type=hidden name=grant><button class=primary disabled>دریافت فایل اتصال</button></form><p id=warning role=alert>پیوند کامل را در مرورگر با جاوااسکریپت فعال باز کن.</p></div>'''+_GUIDE, script='''
    const token=location.hash.slice(1),form=document.forms[0];history.replaceState(null,'',location.pathname);
    if(/^[a-f0-9]{64}$/.test(token)){form.elements.grant.value=token;form.querySelector('button').disabled=false;document.getElementById('warning').hidden=true;form.onsubmit=()=>{form.querySelector('button').disabled=true}}''')


def _digest(token):
    return hashlib.sha256(token.encode()).digest()


def mihomo(n,ac):
    import ipaddress
    host,port=Path('endpoint').read_text().split()
    port=int(port);endpoint_domain=False
    try:host=str(ipaddress.IPv4Address(host))
    except ipaddress.AddressValueError:
        if len(host)>253 or not re.fullmatch(r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}',host):raise ValueError()
        endpoint_domain=True
    if not 1<=port<=65535:raise ValueError()
    proxy=dict(name='VPN',type='openvpn',server=host,port=port,proto='tcp',udp=True,username=n,password=ac.mh_secret(n))
    for k,f in [('ca','server.pem'),('cert','users/'+n+'.pem'),('key','users/'+n+'.key'),('tls-crypt','control.key')]:proxy[k]=Path(f).read_text()
    if proxy['ca'].count('BEGIN CERTIFICATE')!=1 or 'PRIVATE KEY' in proxy['ca']:raise ValueError()
    direct_enabled=not Path('auth',n+'.no-direct').exists()
    domains=[]
    nets=[ipaddress.IPv4Network((r.split()[2], r.split()[3])) for r in ac.routes(n).splitlines()]
    if not direct_enabled:domains=[];nets=[]
    rules=['DOMAIN-SUFFIX,'+x+',DIRECT' for x in domains]+['IP-CIDR,'+str(x)+',DIRECT' for x in nets]+['MATCH,VPN']
    dns={'enable':True,'ipv6':False,'enhanced-mode':'fake-ip','nameserver':['udp://1.1.1.1:53#VPN'],'nameserver-policy':{'+.'+x:['system'] for x in domains}}
    tun={'enable':True,'stack':'mixed','auto-route':True,'auto-detect-interface':True,'dns-hijack':['any:53','tcp://any:53'],'route-exclude-address':[host+'/32']}
    if endpoint_domain:
        tun.pop('route-exclude-address')
        dns['proxy-server-nameserver']=['system']
        dns['fake-ip-filter']=[host]
        dns['nameserver-policy'][host]=['system']
    config={'mode':'rule','allow-lan':False,'ipv6':False,'log-level':'warning','tun':tun,'dns':dns,'proxies':[proxy]}
    return json.dumps(config)[:-1]+',"rules":['+',\n'.join(map(json.dumps,rules))+']}\n'

def _download(h, g, n, grant=None, *, smart=False):
    error = '<div class=box role=alert>فایل در دسترس نیست. وضعیت اشتراک را بررسی کن یا از مدیر پیوند تازه بگیر.</div>'
    g['tick']()
    if n not in g['users'] or not g['ac'].enabled(g['users'][n]):
        return _page(h, error, 403)
    try:
        if smart=='mh':
            data=mihomo(n,g['ac'])
            g['ac'].audit(n,'دریافت هوشمند Mihomo')
            h.reply(data,name=n+'-smart.yaml');return True
        data = g['profile'](n, smart=True) if smart else g['profile'](n)
    except (OSError, ValueError):
        return _page(h, error, 409)
    if grant:
        if grant['until'] <= time.monotonic() or grant['version'] != _version(g,n):
            return _page(h, error, 410)
    event = 'دریافت هوشمند لینوکس' if smart else 'دریافت از حساب شخصی'
    g['ac'].audit(n,'دریافت با پیوند یک‌بارمصرف' if grant else event)
    h.reply(data, name=n+'-linux-smart' if smart else n)
    return True


def stable(n,new=False):
    import os,tempfile
    if not re.fullmatch('[A-Za-z][A-Za-z0-9_-]{1,30}',n):return ''
    cert=Path('users',n+'.pem');path=Path('auth',n+'.subid')
    if not cert.is_file():return ''
    if new or not path.exists():
        # Freeze previously issued public login paths before replacing the certificate.
        value=secrets.token_hex(20) if new else hashlib.sha256(b'orvix-public-link-v1:'+n.encode()+b':'+cert.read_bytes()).hexdigest()[:40]
        with tempfile.NamedTemporaryFile(dir=path.parent,delete=False,suffix='.tmp') as t:
            t.write(value.encode());t.flush();os.fsync(t.fileno())
        try:os.replace(t.name,path)
        finally:Path(t.name).unlink(missing_ok=True)
    value=path.read_text('ascii')
    if not re.fullmatch('[0-9a-f]{40}',value):raise ValueError('invalid login identifier')
    return '/sub/'+value


def landing(h,g):
    if re.fullmatch('/sub/[a-f0-9]{40}', h.path):
        for n in g['users']:
            if g['validname'](n) and stable(n)==h.path:
                return _login_page(h,g,n=n)
    return _page(h,'<div class=box>این لینک معتبر نیست. لینک جدید را از مدیر بگیر.</div>',404)


def get(h, g):
    if h.path == '/share/download':
        return _share_page(h)
    if h.path == '/user':
        _, row = _session(h, g)
        return _account(h,g,row) if row else _login_page(h,g)
    if h.path.startswith(('/share/','/user/')):
        h.reply('',404)
        return True
    return False


def post(h, g, d):
    op = d.get('op')
    if h.path == '/share/download' and op == 'shareFile':
        _prune()
        key = _digest(d.get('grant',''))
        grant = _grants.get(key)
        if not grant or grant['base'] != _base(h,g):
            return _page(h,'<div class=box role=alert>این پیوند نامعتبر است، منقضی شده یا قبلاً استفاده شده است.</div>',410)
        # Reserve before any I/O: a failed transfer also burns the grant.
        return _download(h,g,_grants.pop(key)['n'],grant)
    if h.path != '/user':
        if not h.path.startswith(('/share/','/user/')):
            return False
        h.reply('',404)
        return True
    if op == 'userLogin':
        return _login(h,g,d)
    sid, row = _session(h,g)
    if not row:
        return _login_page(h,g,'دوباره وارد حساب شو.',401)
    token = d.get('csrf','')
    if not token.isascii() or not secrets.compare_digest(token,row['csrf']):
        h.reply('',403)
        return True
    # Never accept the target identity from a subscriber form.
    if op == 'userLogout':
        del _sessions[sid]
        return _redirect(h,g,'')
    if op == 'userFilters':
        if d.get('n') or not g['ac'].enabled(g['users'][row['n']]):
            h.reply('',403);return True
        try:g['dc'].change_user(row['n'],{k:v for k,v in d.items() if k not in ('op','csrf')},g['ac'],g['users'])
        except (ValueError,PermissionError):
            return _page(h,'<div class=box role=alert>این انتخاب مجاز نیست یا تنظیمات مدیر تغییر کرده است. صفحه را تازه کن.</div>',400)
        g['ac'].audit(row['n'],'تنظیم فیلترهای شخصی');row['dns_saved']=True;h.saved_choices=True
        return _redirect(h,g)
    if op == 'userRenew':
        _request(g,row['n'])
        return _redirect(h,g)
    if op in ('userFile', 'userSmart','userMihomo'):
        n = row['n']
        if not _allow_attempt(n):
            return _page(h, '<div class=box role=alert>دو دقیقه صبر کن و دوباره تلاش کن.</div>', 429)
        pw = d.get('pw','')
        if not pw or not g['ac'].check(n,pw) or _version(g,n) != row['version']:
            g['ac'].audit(n, 'تأیید ناموفق رمز برای دانلود')
            return _page(h, '<div class=box role=alert>رمز تأیید نشد. به حساب برگرد و دوباره تلاش کن.</div>', 403)
        return _download(h,g,n,smart='mh' if op=='userMihomo' else op=='userSmart')
    h.reply('',403)
    return True


def admin(h, g, d, me):
    op, n = d.get('op'), d.get('n','')
    if op in ('portalShare','portalCancel'):
        h.reply('',410);return True
    if op!='portalResolve':
        return False
    def answer(message, code=200, **fields):
        h.reply(json.dumps(dict(message=message,**fields)),code,kind='application/json')
        return True
    if h.path not in ('', '/') or not (g['owner'](me) or me in g['man']['ops']):
        return answer('دسترسی نداری.',403)
    if n not in g['users'] or not g['validname'](n):
        return answer('کاربر پیدا نشد.',404)
    ac = g['ac']
    peer = 'مدیر: '+me
    if op == 'portalResolve':
        state = d.get('state')
        if state not in ('done','rejected'):
            return answer('پاسخ معتبر نیست.',400)
        db = _requests(g)
        with db:
            result = db.execute("UPDATE portal_renewal SET state=?,updated=? WHERE n=? AND ticket=? AND state='pending'",(state,int(time.time()),n,d.get('ticket','')))
        if not result.rowcount:
            return answer('درخواست تغییر کرده است. صفحه را تازه کن.',409)
        ac.audit(n,'تمدید: '+_STATUS[state],peer=peer)
        return answer(_STATUS[state])


def ui(g, csrf, me):
    """Inner HTML; wrap in <section hidden id=portal> in page()."""
    users = g['users']
    options = ''.join(f'<option>{esc(n)}</option>' for n in sorted(users))
    body = '''<div class=box><h2>ورود کاربران</h2><p>کاربر با نام و رمز اشتراک خود وارد می‌شود.</p><div data-delivery><input readonly autocomplete=off aria-label="نشانی ورود کاربران" id=portalAddress><div class=tools><button type=button data-copy>کپی نشانی</button><button type=button data-send hidden>اشتراک‌گذاری</button></div><small role=status></small></div></div>'''
    body += '<div class=box><h2>لینک ثابت اشتراک</h2><p>لینک را برای کاربر بفرست و رمز را جداگانه بده. تغییر رمز یا تمدید، لینک را عوض نمی‌کند.</p>'
    if users:
        choices = ''.join(f'<option value="{esc(stable(n))}">{esc(n)}</option>' for n in sorted(users))
        body += f'''<label>کاربر <select dir=ltr id=stableSelect>{choices}</select></label><div data-delivery><input id=stableAddress dir=ltr readonly aria-label="لینک ثابت اشتراک"><div class=tools><button type=button data-copy>کپی لینک ثابت</button><button type=button data-send hidden>اشتراک‌گذاری</button></div><small role=status></small></div>'''
        if g['owner'](me):
            body+='<details><summary>باطل‌کردن لینک قبلی و ساخت لینک تازه</summary><p>فقط لینک ورود عوض می‌شود، نه رمز یا دسترسی دستگاه‌های متصل.</p>'+_form('rotateLink',csrf)+'<label>حساب<select dir=ltr name=n>'+options+'</select></label><label>نام کاربر برای تأیید<input dir=ltr name=confirm required autocomplete=off></label><button>تعویض لینک</button></form></details>'
    else:body += '<p>هنوز کاربری وجود ندارد.</p>'
    body += '</div><div class=box><div class=row><h2>درخواست‌های تمدید</h2><button type=button id=portalRefresh>تازه‌سازی صفحه</button></div><p>ابتدا در بخش کاربران اعتبار را ویرایش کن. ثبت پاسخ فقط وضعیت درخواست را تغییر می‌دهد. زمان‌ها به وقت تهران است.</p>'
    rows = [(n,k,t,s) for n,k,t,s in _requests(g).execute("SELECT n,ticket,created,state FROM portal_renewal ORDER BY state='pending' DESC,created DESC") if n in users]
    if not rows:
        body += '<p>هنوز درخواستی ثبت نشده است.</p>'
    for n,ticket,created,state in rows:
        body += f'<div class=row><bdi>{esc(n)}</bdi><bdi>{g["jal"](created)}</bdi>'
        if state == 'pending':
            body += _form('portalResolve',csrf,n)+f'''<input type=hidden name=ticket value="{esc(ticket)}"><div class=tools><button value=done>انجام شد</button><button class=off value=rejected>رد درخواست</button></div><p role=status></p></form>'''
        else:
            body += '<strong>'+_STATUS[state]+'</strong>'
        body += '</div>'
    return body+'</div>'


def js():
    return r''';(()=>{
const root=document.getElementById('portal');if(!root)return;
const url=location.pathname.replace(/\/$/,'');
root.querySelector('#portalAddress').value=location.origin+url+'/user';
const publicURL=path=>path?location.origin+'/vpn'+path:'';
const sel=root.querySelector('#stableSelect');if(sel){sel.onchange=()=>{let el=root.querySelector('#stableAddress');el.value=publicURL(sel.value);el.parentElement.querySelector('small').textContent=sel.value?'':'فایل کاربر آماده نیست.'};sel.onchange()}
document.addEventListener('click',async e=>{const b=e.target.closest('[data-stable]');if(!b)return;const link=publicURL(b.dataset.stable);if(!link)return;try{await navigator.clipboard.writeText(link);b.textContent='کپی شد ✓';setTimeout(()=>b.textContent='کپی لینک ثابت',2000)}catch{prompt('لینک اشتراک را کپی کن',link)}});
root.querySelectorAll('[data-delivery]').forEach(box=>{
 const input=box.querySelector('input'),status=box.querySelector('[role=status]'),send=box.querySelector('[data-send]');
 box.querySelector('[data-copy]').onclick=async()=>{try{await navigator.clipboard.writeText(input.value);status.textContent='کپی شد.'}catch{input.focus();input.select();status.textContent='نشانی انتخاب شد؛ گزینهٔ کپی را بزن.'}};
 if(navigator.share){send.hidden=false;send.onclick=async()=>{try{await navigator.share({url:input.value})}catch(e){if(e.name!=='AbortError')status.textContent='ارسال انجام نشد. نشانی را کپی کن.'}}}
});
root.querySelectorAll('form').forEach(f=>{
 f.onsubmit=e=>{e.preventDefault();submit(f.elements.op.value,e.submitter?.value)};
 async function submit(op,state){
 if(f.hasAttribute('aria-busy'))return;
 if(op==='portalResolve'&&!confirm('پاسخ برای کاربر ثبت شود؟'))return;
 const data=new URLSearchParams(new FormData(f)),status=f.querySelector('[role=status]');data.set('op',op);if(state)data.set('state',state);
 const controls=f.querySelectorAll('button,select');controls.forEach(b=>b.disabled=true);f.setAttribute('aria-busy','true');status.textContent='در حال ثبت…';
 try{const r=await fetch(url,{method:'POST',body:data,cache:'no-store'}),x=await r.json();status.textContent=x.message;if(!r.ok)return;
 if(op==='portalResolve'){f.querySelector('.tools').remove();return}
 }catch{status.textContent='ثبت تأیید نشد. صفحه را تازه کن و وضعیت را بررسی کن.'}finally{controls.forEach(b=>b.disabled=false);f.removeAttribute('aria-busy')}
 }
});
})();'''
