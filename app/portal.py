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

from orvix_lang import en, T, switcher
from transport import protocol, validate_protocol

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


_STYLE = """
*{box-sizing:border-box}
body{--bg:#f1f5f9;--card:white;--line:#d7e1eb;--field:#7a8da2;--text:#102b45;--sub:#486179;--a:#006858;--tint:#dcf6ef;--warn:#ae263e;--btn:#006f65;--on:#fff;
  background:var(--bg);color:var(--text);font:1rem/1.85 Vazirmatn,Tahoma,sans-serif;margin:0;overflow-wrap:anywhere}
body.night{color-scheme:dark;--bg:#091524;--card:#112337;--text:#f1f7ff;--sub:#b2c6d9;--line:#2a4259;--field:#6e87a4;--a:#6be4cf;--tint:#133e40;--warn:#ff9ca7;--btn:#5ed9c4;--on:#052928}
:lang(en) body{font:1rem/1.6 system-ui,sans-serif}
header button.langSwitch[lang=fa]{font-family:Vazirmatn,Tahoma,sans-serif}
header button.langSwitch,#theme{min-width:44px;min-height:44px;border-radius:10px}
.night .moon,body:not(.night) .sun{display:none}
main{max-width:1100px;margin:auto;padding:clamp(14px,3vw,32px) clamp(12px,3vw,32px) 32px}
header,.tools,.row,.brand,.filterrow{display:flex;align-items:center;gap:10px;flex-wrap:wrap}
header,.row,.filterrow{justify-content:space-between}
header{margin-block-end:clamp(16px,3vw,28px)}
.brand{line-height:1.4;flex-wrap:nowrap}.brand b{font:750 1.125rem/1.4 system-ui,sans-serif;letter-spacing:-.025em}
h1,h2,h3,p,form,pre{margin:0}h1{font-size:.875rem;color:var(--sub);font-weight:500}
h2{font-size:1.25rem;line-height:1.45}h3{font-size:1.0625rem}
:lang(en) h2{letter-spacing:-.02em}
p,small{color:var(--sub)}small,footer{font-size:.9rem}
.columns,.stack,.box,.actions,.methods{display:grid;gap:18px;grid-template-columns:minmax(0,1fr);align-items:start}
.box{background:var(--card);border:1px solid var(--line);border-radius:18px;padding:clamp(16px,3vw,28px);gap:14px;box-shadow:0 3px 8px #07182e05}
.message{max-width:38rem;margin:6vh auto}.box:target{outline:2px solid var(--a);outline-offset:2px}section{scroll-margin-block:12px}
button,input,select{font:inherit;color:inherit;border:1px solid var(--field);padding:9px 13px;min-height:46px;max-width:100%;background:var(--card);border-radius:11px}
button,a,summary,select{cursor:pointer;touch-action:manipulation}
button,a{display:inline-flex;align-items:center;justify-content:center;text-align:center;gap:8px;font-weight:650;line-height:1.5}
button{color:var(--a)}button svg{flex:none}button.primary{background:var(--btn);color:var(--on);border-color:var(--btn)}
button:disabled{background:var(--bg);color:var(--sub);border-color:var(--line);cursor:not-allowed}
button:active:not(:disabled){transform:scale(.985)}
button[type=submit]:not(.identity button),#filterSettings button{width:100%}.actions{gap:10px}
.protocol{display:flex;align-items:center;justify-content:space-between;gap:8px;margin-block:0 12px}
.protocol select{flex:none;min-width:88px;background:var(--bg)}
#downloads input{margin-bottom:10px}
label{display:block;font-weight:550}input{display:block;width:100%;background:var(--bg);margin:5px 0 16px;direction:ltr;unicode-bidi:isolate;font-weight:400}
a{color:var(--a);text-underline-offset:.22em;text-decoration-thickness:1px;min-height:44px}
summary{font-weight:650;min-height:48px;line-height:1.6;padding:12px 2px}details[open] > summary, strong{color:var(--a)}
details,.filterrow,.stat,.identity{border-block-start:1px solid var(--line)}
.identity{border-block-start:none;border-block-end:1px solid var(--line);padding-block-end:14px}
.identity h2{min-width:0;max-width:100%;font-size:1.0625rem}.identity .row{flex:auto}
.actions button span{text-wrap:balance}.actions bdi{display:inline-block;max-width:100%}
.badge,.locked{display:inline-block;font-weight:550;font-size:.875rem;border-radius:9px;padding:4px 10px;background:var(--tint);color:var(--a)}
.locked,.badge.inactive{background:var(--bg);color:var(--sub)}
.stat,.filterrow{padding-block:12px}.stat bdi{font-weight:600;font-variant-numeric:tabular-nums}.stat small{flex:1 1 10rem}
.stat p{font-size:.9rem;flex-basis:100%}.filterrow small{display:block}.filterrow select{background:var(--bg)}
#filterSettings button{margin-block-start:8px}
progress{width:100%;accent-color:var(--a);display:block;block-size:.8rem;margin-block-end:12px}
[role=alert]{color:var(--warn)}:focus-visible{outline:3px solid var(--a);outline-offset:3px}
[hidden]{display:none!important}bdi{overflow-wrap:anywhere}
.methods{gap:14px;margin-block:2px 20px}.methods a{justify-content:start;text-align:start;display:flex;width:fit-content}
.methods p+p,.methods h3:not(:first-child){margin-block-start:12px}
pre{white-space:pre-wrap;overflow-wrap:anywhere;background:var(--bg);border-radius:10px;padding:10px;margin-block:10px;font-size:.9375rem}
.notice{background:var(--tint);color:var(--a);padding:12px 14px;border-radius:12px}
footer{display:flex;align-items:center;justify-content:center;flex-wrap:wrap;gap:4px 12px;color:var(--sub);padding:0 12px 24px}
@media(hover:hover){button:not(:disabled):hover,select:hover{border-color:var(--a);box-shadow:0 0 0 1px var(--a)}summary:hover,a:hover{color:var(--text)}}
@media(min-width:840px){.columns{grid-template-columns:minmax(0,1fr) minmax(0,1fr)}.entry{grid-template-columns:minmax(0,9fr) minmax(0,11fr)}
  .wideGuide .methods:has(>div+div){grid-template-columns:repeat(2,minmax(0,1fr));gap:32px}.wideGuide .intro{max-width:78ch}}
@media(max-width:540px){#theme span{display:none}header .tools{gap:6px}header button{padding-inline:10px}.columns,.stack{gap:14px}.filterrow select{width:100%}}
@media(max-width:368px){.brand svg{width:32px}.brand{gap:6px}.brand b{font-size:1rem}header{gap:6px}header button{padding-inline:7px}}
@media(prefers-reduced-motion:reduce){button:active:not(:disabled){transform:none}}
"""


def _guide():
    """Render trusted installation copy in the current request's language."""
    smart = T('هوشمند · YAML', 'Smart · YAML')
    regular = T('عادی · OVPN', 'Standard · OVPN')
    play = T('گوگل پلی', 'Google Play')
    store = T('اپ‌استور', 'App Store')
    connect = 'OpenVPN Connect'
    desktop = 'https://openvpn.net/client/'
    verge = 'https://github.com/clash-verge-rev/clash-verge-rev/releases/latest'

    def method(kind, app, site, url, instructions, extra=''):
        return (f'<div><h3>{kind}</h3><a href="{url}" target="_blank" rel="noopener noreferrer" '
                f'referrerpolicy="no-referrer"><span><bdi dir=ltr>{app}</bdi> · {site}</span>'
                f'<span aria-hidden=true>↗</span></a><p>{instructions}</p>{extra}</div>')

    def device(key, title, *methods):
        return (f'<details id={key}><summary>{title}</summary><div class=methods>'
                + ''.join(methods) + '</div></details>')

    out = '<section class=box id=guide><h2>' + T('نصب برنامه و راهنمای اتصال', 'Apps and setup') + '</h2>'
    out += '<p class=intro>' + T(
        'این لینک را در مرورگر باز کن، نه در بخش ورود با نشانیِ برنامه. دستگاهت را انتخاب کن. برای OpenVPN Connect فایل عادی و برای برنامهٔ سازگار با Mihomo فایل هوشمند YAML را بگیر. فایل هوشمند OVPN فقط برای خط فرمان لینوکس است.',
        'Open this link in a browser, not in the app’s URL field. Choose your device below. Use the standard OVPN file for OpenVPN Connect or the smart YAML file for a compatible Mihomo app. Smart OVPN is for the Linux command line only.') + '</p>'
    out += '<small>' + T(
        'برنامهٔ مبتنی بر Mihomo باید از OpenVPN پشتیبانی کند. همهٔ نسخه‌ها روی دستگاه واقعی آزمایش نشده‌اند.',
        'Your Mihomo app must support OpenVPN. Not all versions have been tested on physical devices.') + '</small><div>'
    out += device('ios', T('آیفون و آیپد · iOS / iPadOS', 'iPhone and iPad · iOS / iPadOS'),
        method(smart, 'Clash - Rule Based Proxy', store, 'https://apps.apple.com/us/app/clash-rule-based-proxy/id6794257189', T(
            'فایل YAML را در Files ذخیره کن و از بخش پروفایل‌ها وارد کن. حالت Rule را انتخاب کن و مجوز VPN را بده.',
            'Save the YAML file in Files, then import it from Profiles. Select Rule mode and allow the VPN connection.')),
        method(regular, connect, store, 'https://apps.apple.com/us/app/openvpn-connect/id590379981', T(
            'برنامه را از اپ‌استور نصب و فایل عادی را در Files ذخیره کن. در برنامه روی + و سپس Upload File بزن، فایل را انتخاب کن و افزودن پروفایل و ساخت VPN را تأیید کن.',
            'Install OpenVPN Connect and save the standard file in Files. Tap + in the app, then Upload File. Choose the file, confirm the new profile and allow the app to add a VPN configuration.')))
    out += device('android', T('اندروید', 'Android'),
        method(smart, 'FlClash', T('گیت‌هاب', 'GitHub'), 'https://github.com/concord-net/FlClash/releases/latest', T(
            'برای بیشتر گوشی‌ها نسخهٔ Android arm64-v8a با پسوند APK را بگیر. فایل YAML را به‌عنوان پروفایل محلی وارد کن. حالت Rule را انتخاب کن و مجوز VPN را بده.',
            'For most phones, choose the Android arm64-v8a APK. Import the YAML file as a local profile. Select Rule mode and allow the VPN connection.')),
        method(regular, connect, play, 'https://play.google.com/store/apps/details?id=net.openvpn.openvpn', T(
            'برنامه را نصب کن. در My Profiles روی + بزن، Upload File را انتخاب کن و فایل عادی را از Downloads باز کن. افزودن پروفایل و مجوز اتصال VPN را تأیید کن.',
            'Install OpenVPN Connect. In My Profiles, tap + and select Upload File. Open the standard file from Downloads. Confirm the profile and allow the VPN connection.')))
    windows = T('ویندوز', 'Windows')
    out += device('win', windows,
        method(smart, 'Clash Verge Rev', windows, verge, T(
            'از بخش Assets نصب‌کنندهٔ ویندوز را بگیر. پروفایل محلی را وارد و TUN را روشن کن. حالت Rule را انتخاب کن و مجوز VPN را بده.',
            'Get the Windows installer from Assets. Import the local profile and turn on TUN. Select Rule mode and allow the VPN connection.')),
        method(regular, connect, windows, desktop, T(
            'برنامه را نصب و اجرا کن. فایل عادی را روی پنجرهٔ برنامه بکش و تأیید کن. اگر ویندوز اجازهٔ تغییر تنظیمات شبکه خواست، نام برنامه را بررسی و تأیید کن.',
            'Install and open OpenVPN Connect. Drag the standard file into the app and confirm. If Windows asks to change network settings, check the app name before allowing it.')))
    mac = T('مک', 'Mac')
    out += device('mac', mac + ' · macOS',
        method(smart, 'Clash Verge Rev', mac, verge, T(
            'از بخش Assets برای مک‌های سری M نسخهٔ aarch64 و برای اینتل x64 با پسوند DMG را بگیر. پروفایل را وارد و TUN را روشن کن. حالت Rule را انتخاب کن و مجوز VPN را بده.',
            'From Assets, download the aarch64 DMG for Apple silicon or x64 for Intel. Import the profile, turn on TUN, select Rule mode and allow the VPN connection.')),
        method(regular, connect, mac, desktop, T(
            'برنامه را نصب کن و در صورت درخواست، افزونهٔ شبکه را در تنظیمات سیستم مجاز کن. روی فایل عادی دوبار کلیک کن و وارد کردن آن را تأیید کن.',
            'Install OpenVPN Connect. If prompted, allow its network extension in System Settings. Double-click the standard file and confirm the import.')))
    linux_cli = ('<h3>' + T('هوشمند · خط فرمان لینوکس', 'Smart OVPN · Linux command line') + '</h3><p>'
        + T('بستهٔ OpenVPN را نصب کن. ترمینال را در پوشهٔ دانلود باز کن و نام فایل خودت را جای <bdi>FILE.ovpn</bdi> بگذار:',
            'Install the OpenVPN package. Open a terminal in your download folder and replace FILE.ovpn with your filename:')
        + '</p><pre dir=ltr>sudo openvpn --config ./FILE.ovpn</pre><p>'
        + T('پس از رمز سیستم، نام و رمز اشتراک را وارد کن. تا نمایش <bdi>Initialization Sequence Completed</bdi> صبر کن و ترمینال را باز بگذار. با <bdi>Ctrl+C</bdi> قطع کن. برای برگشت، فایل عادی را اجرا کن. این روش فقط در خط فرمان لینوکس آزمایش شده است.',
            'Enter your system password, then your subscription username and password. Wait for “Initialization Sequence Completed” and keep the terminal open. Press Ctrl+C to disconnect. To switch back, use the standard file. This method was tested only on the Linux command line.') + '</p>')
    out += device('linux', T('لینوکس · عادی و هوشمند', 'Linux · Standard and smart'),
        method(smart, 'Mihomo', T('نسخه‌های لینوکس', 'Linux releases'), 'https://github.com/MetaCubeX/mihomo/releases/latest', T(
            'نسخهٔ متناسب با پردازنده را بگیر. فایل YAML را با هستهٔ Mihomo و دسترسی TUN اجرا کن. حالت Rule را انتخاب کن و مجوز VPN را بده.',
            'Download the build for your processor. Run the YAML file with the Mihomo core and TUN access. Select Rule mode and allow the VPN connection.')),
        method(regular, 'OpenVPN Community', T('لینوکس', 'Linux'), 'https://openvpn.net/community/', T(
            'در تنظیمات شبکه با افزونهٔ OpenVPN گزینهٔ افزودن VPN از فایل را انتخاب کن و فایل عادی را وارد کن.',
            'In network settings, use the OpenVPN plugin to add a VPN from a file. Select the standard profile.'), linux_cli))
    out += device('chrome', T('کروم‌بوک · ChromeOS', 'Chromebook · ChromeOS'),
        method(regular, 'OpenVPN for Android', play, 'https://play.google.com/store/apps/details?id=de.blinkt.openvpn', T(
            'اگر دستگاهت گوگل پلی دارد، برنامه را نصب کن و گزینهٔ وارد کردن پروفایل از فایل را بزن. فایل عادی را از دانلودها انتخاب کن. در دستگاه‌های مدیریت‌شده ممکن است دسترسی مدیر لازم باشد.',
            'If Google Play is available, install OpenVPN for Android. Import a profile from a file and select the standard file in Downloads. Managed devices may require administrator approval.')))
    out += device('other', T('روتر و دستگاه‌های دیگر', 'Routers and other devices'), '<p>' + T(
        'اگر دستگاه از OpenVPN Client با پروتکل انتخابی (TCP یا UDP)، گواهی شخصی، نام و رمز و <bdi>tls-crypt</bdi> پشتیبانی می‌کند، فایل عادی را وارد کن. در غیر این صورت از برنامه روی گوشی یا رایانه استفاده کن.',
        'Import the standard file if your device supports an OpenVPN client with your chosen protocol (TCP or UDP), a personal certificate, username and password, and tls-crypt. Otherwise, use an app on your phone or computer.') + '</p>')
    out += '</div><p class=notice>' + T(
        'نام و رمز اشتراک را در برنامه وارد کن و اتصال را روشن کن. فایل حاوی کلید خصوصی است؛ آن را برای کسی نفرست. اگر نشانی سرور تغییر کرد، از همین لینک فایل جدید بگیر و جایگزین کن.',
        'Enter your subscription username and password in the app and connect. Never share the file: it contains your private key. If the server address changes, download a replacement here.') + '</p>'
    return out + '<small>' + T(
        'اگر مدیر مسیر مستقیم تعریف کند، آن مقصدها IP اینترنت خودت را می‌بینند. هیچ مسیری به‌صورت پیش‌فرض مستثنا نیست.',
        'Destinations on direct routes set by the administrator see your own IP address. No routes are excluded by default.') + '</small></section>'


_LOGO = '<svg xmlns="http://www.w3.org/2000/svg" width="40" height="40" viewBox="0 0 64 64" aria-hidden="true" style="stroke:none;display:block"><rect width="64" height="64" rx="16" style="fill:#0b1028"/><path style="fill:#9566ff" d="M53 17 32 5 9 18v28l10 6V24l13-7 11 6Z"/><path style="fill:#29e4d2" d="M11 47 32 59 55 46V18l-10-6v28l-13 7-11-6Z"/><path style="fill:#cec0ff;fill-rule:evenodd" d="m32 21 10 6v11l-10 6-10-6V27Zm0 6-5 3v5l5 3 5-3v-5Z"/></svg>'


def _page(h, body, status=200, script=''):
    title = T('اشتراک من', 'My subscription')
    theme = T('حالت تاریک', 'Dark mode')
    h.reply(f"""<!doctype html><html lang=fa dir=rtl><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1"><meta name=robots content="noindex,nofollow">
<title>ORVIX Portal | {title}</title><style>@font-face{{font-family:Vazirmatn;font-display:swap;src:url(data:font/woff2;base64,{_font()})}}{_STYLE}</style>
<body><main><header><div class=brand>{_LOGO}<div><b dir=ltr>ORVIX Portal</b><h1>{title}</h1></div></div>
<div class=tools>{switcher()}<button type=button id=theme aria-pressed=false aria-label="{theme}" title="{theme}">
<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linejoin="round" aria-hidden="true"><path class="moon" d="M21 13A9 9 0 1 1 11 3a7 7 0 0 0 10 10Z"/><path class="sun" d="M17 12a5 5 0 1 1-10 0 5 5 0 1 1 10 0M12 2v2m0 16v2M2 12h2m16 0h2M5 5l1 1m12 12 1 1M5 19l1-1M18 6l1-1"/></svg><span>{theme}</span></button></div>
</header>{body}</main><script nonce="__NONCE__">""" + """
    const ua=navigator.userAgent,os=/CrOS/.test(ua)?'chrome':/Android/.test(ua)?'android':/iPhone|iPod|iPad/.test(ua)||(/Macintosh/.test(ua)&&navigator.maxTouchPoints>1)?'ios':/Windows/.test(ua)?'win':/Macintosh/.test(ua)?'mac':/Linux/.test(ua)?'linux':'';
    const guide=document.querySelector('#guide');
    if(os&&guide){const target=guide.querySelector('#'+os);target.parentElement.prepend(target);target.open=true}
    const themeButton=document.getElementById('theme');
    function night(on){document.body.classList.toggle('night',on);themeButton.setAttribute('aria-pressed',String(on))}
    night(matchMedia('(prefers-color-scheme:dark)').matches);
    try{if(localStorage.mvtheme)night(localStorage.mvtheme==='night')}catch{}
    themeButton.onclick=()=>{const on=!document.body.classList.contains('night');night(on);try{localStorage.mvtheme=on?'night':'day'}catch{}};
    window.addEventListener('pageshow',e=>{if(e.persisted)location.reload()});
    document.addEventListener('formdata',e=>{const p=e.target.querySelector('input[type=password]');if(p)p.value=''});
    """ + script + '</script></body></html>', status)
    return True


def _login_page(h, g, msg='', code=200, n=''):
    body = '<div class="columns entry"><section class=box><h2>' + T('ورود به اشتراک', 'Sign in') + '</h2><p>'
    body += T('با نام کاربری و رمز اشتراک وارد شو تا فایل هوشمند Mihomo یا فایل عادی OpenVPN را دانلود کنی.',
              'Use your subscription credentials to download a smart Mihomo or standard OpenVPN profile.') + '</p>'
    if msg:
        body += '<p role=alert>' + esc(msg) + '</p>'
    body += _form('userLogin', path=_base(h, g)+'/user') + f"""
<label>{T('نام کاربری', 'Username')}<input dir=ltr name=n value="{esc(n[:31])}" autocomplete=username autocapitalize=none spellcheck=false maxlength=31 required></label>
<label>{T('رمز اشتراک', 'Subscription password')}<input dir=ltr name=pw type=password autocomplete=current-password maxlength=64 required></label>
<button type=submit class=primary>{T('ورود و مشاهدهٔ پروفایل‌ها', 'Sign in to view profiles')}</button></form></section>"""
    return _page(h, body + _guide() + '</div>', code)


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
    msg = T('ورود انجام نشد. نام و رمز را بررسی کن و پس از چند تلاش، دو دقیقه صبر کن.',
            'Sign in failed. Check your username and password. After several attempts, wait two minutes before trying again.')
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
    for unit, size in [(T('گیگابایت', 'GB'), 10**9), (T('مگابایت', 'MB'), 10**6),
                       (T('کیلوبایت', 'KB'), 1000), (T('بایت', 'B'), 1)]:
        if v >= size or size == 1:
            return f'{v/size:,.2f} {unit}'


def _state(u):
    if not u['on']:
        return T('معلق', 'Suspended')
    if not u.get('waiting') and u['end'] <= time.time():
        return T('منقضی', 'Expired')
    if u['limit'] and u['used'] >= u['limit']:
        return T('اتمام حجم', 'Data limit reached')
    if u.get('waiting'):
        return T('در انتظار اولین اتصال', 'Waiting for first connection')
    return T('فعال', 'Active')


def _calendar():
    return T('تاریخ‌ها شمسی و به وقت تهران‌اند.', 'Dates use the Jalali calendar and Tehran time.')


def _details(g, n, u, path):
    def item(label, value, help_text=''):
        hint = f'<p>{help_text}</p>' if help_text else ''
        return f'<div class="row stat"><small>{label}</small><bdi>{esc(str(value))}</bdi>{hint}</div>'

    end, used, limit = u['end'], u['used'], u['limit']
    unlimited = T('نامحدود', 'Unlimited')
    if end == 253402214400:
        expiry = unlimited
    elif u.get('waiting'):
        days = u.get('days', '—')
        expiry = T(f'{days} روز از اولین اتصال', f'{days} day from first connection' if days == 1 else f'{days} days from first connection')
    else:
        expiry = g['jal'](end)
    current = g['online']()
    count = len(current.get(n, [])) if current is not None else T('نامشخص', 'Unknown')
    last = g['ac'].db.execute('SELECT t FROM last WHERE n=?', (n,)).fetchone()
    body = '<section class=box><div class=row><h2>' + T('جزئیات اشتراک', 'Subscription details') + '</h2>'
    body += f'<a href="{esc(path)}">' + T('به‌روزرسانی', 'Refresh') + '</a></div><small>' + _calendar() + '</small><div>'
    body += item(T('اعتبار', 'Valid until'), expiry)
    body += item(T('اتصال‌های فعال / سقف هم‌زمان', 'Active connections / limit'), f"{count} / {g['ac'].cap(u) or unlimited}")
    body += item(T('آخرین اتصال', 'Last connection'), g['jal'](last[0]) if last else T('هنوز ثبت نشده', 'None recorded'))
    body += item(T('مصرف دوره (ارسال و دریافت)', 'Data used (upload + download)'), _amount(used))
    body += item(T('سقف دوره', 'Data limit this period'), _amount(limit) if limit else unlimited)
    if limit:
        label = T('مصرف دوره', 'Data used this period')
        body += f'<progress aria-label="{label}" max="{limit}" value="{min(used, limit)}"></progress>'
        body += item(T('باقی‌مانده', 'Data left'), _amount(max(0, limit-used)))
    body += item(T('مصرف از ابتدا', 'All-time usage'), _amount(used+u.get('history', 0)))
    body += item(T('آخرین تغییر مقصد اتصال', 'Server address last changed'), g['jal'](Path('endpoint').stat().st_mtime),
                 T('اگر مقصد عوض شده، فایل تازه را دانلود و دوباره در برنامه وارد کن.',
                   'If the address changed, download a new profile and import it again.'))
    body += item(T('پروتکل پیش‌فرض', 'Default protocol'), protocol(u).upper())
    return body + '</div><small>' + T('مصرف و سقف اتصال بین TCP و UDP مشترک است. نامحدود یعنی بدون سقف شخصی؛ ظرفیت کل شبکه مشترک است.',
        'TCP and UDP share data and connection limits. Unlimited means no individual limit. Network capacity is shared.') + '</small></section>'


def _status(state):
    # Keep the original Persian strings for audit records, independent of locale.
    if not en():
        return _STATUS[state]
    return {'pending': 'Pending review', 'done': 'Completed', 'rejected': 'Rejected'}[state]


def _renewal(g, n, form):
    body = '<section class=box id=renewal><h2>' + T('تمدید اشتراک', 'Renew subscription') + '</h2>'
    request = _requests(g).execute('SELECT state,updated FROM portal_renewal WHERE n=?', (n,)).fetchone()
    if request:
        body += '<div class=row role=status><span>' + T('آخرین درخواست', 'Last request') + ': <strong>'
        body += _status(request[0]) + '</strong></span><bdi dir=ltr>' + esc(g['jal'](request[1])) + '</bdi></div>'
        body += '<small>' + _calendar() + '</small>'
    if not request or request[0] != 'pending':
        if request and time.time() < request[1] + 300:
            body += '<p>' + T('پنج دقیقه پس از پاسخ مدیر می‌توانی درخواست دیگری ثبت کنی.',
                'You can make another request five minutes after the administrator replies.') + '</p>'
        else:
            body += '<p>' + T('درخواست برای مدیر ارسال می‌شود و تاریخ و حجم را خودکار تغییر نمی‌دهد.',
                'This sends a request to the administrator. It does not automatically change your expiry date or data limit.') + '</p>'
            body += form('userRenew') + '<button type=submit>' + T('ثبت درخواست تمدید', 'Request renewal') + '</button></form>'
    return body + '</section>'


def manager_export_allowed(kind, *, owner):
    # Mihomo embeds a working credential; never grant this to limited managers.
    return kind in ('ovpn', 'linux') or (owner and kind == 'mihomo')


def protocol_select(user, *, default=False):
    current = protocol(user)
    label = T('پروتکل پیش‌فرض', 'Default protocol') if default else T('پروتکل این فایل', 'Protocol for this file')
    options = ''.join(f'<option value={p}{" selected" if p == current else ""}>{p.upper()}</option>'
                      for p in ('tcp', 'udp'))
    return f'<label class=protocol>{label}<select name=proto dir=ltr>{options}</select></label>'


def _smart_guide(g, n, form):
    direct = g['direct'](n)
    if direct:
        routes = T('فقط مقصدهای مستقیمی که مدیر تعیین کند با IP اینترنت خودت باز می‌شوند.',
                   'Only destinations on direct routes set by the administrator see your own IP address.')
    else:
        routes = T('مسیر مستقیم برای این اشتراک خاموش است. پروفایل جدید مسیر مستقیم ندارد و برخی مقصدها ممکن است باز نشوند.',
                   'Direct routing is off for this subscription. New profiles have no direct routes, so some destinations may be unavailable.')
    body = '<section class=box><h2>' + T('راهنمای Orvix Smart · Mihomo', 'Orvix Smart · Mihomo setup') + '</h2><p>'
    body += routes + ' ' + T('پس از تغییر رمز، فایل جدید بگیر.', 'Download a new file after changing your password.') + '</p>'
    body += '<details><summary>' + T('آیفون و آیپد', 'iPhone and iPad') + '</summary><p>' + T(
        'در برنامهٔ سازگار با هستهٔ Mihomo و نوع OpenVPN، از بخش پروفایل‌ها فایل را از Files وارد کن. پروفایل اصلی را بدون بازنویسی انتخاب کن، حالت Rule را بزن و مجوز VPN را بده.',
        'In a Mihomo app that supports OpenVPN, go to Profiles and import the file from Files. Select the original profile without overrides, choose Rule mode and allow the VPN connection.') + '</p></details>'
    body += '<details><summary>' + T('اندروید، ویندوز، مک و لینوکس', 'Android, Windows, Mac and Linux') + '</summary><p>' + T(
        'در برنامهٔ مبتنی بر Mihomo با پشتیبانی از OpenVPN، از بخش پروفایل‌ها فایل محلی را وارد و انتخاب کن. حالت Rule و TUN را فعال کن. اگر برنامه نوع OpenVPN را نپذیرفت، فایل عادی را در OpenVPN Connect باز کن.',
        'In a Mihomo app with OpenVPN support, import and select the local file in Profiles. Enable Rule mode and TUN. If the app rejects the OpenVPN type, use the standard profile instead.') + '</p></details></section>'
    try:
        count = g['smart_routes']().count('\n') if direct else 0
    except (OSError, ValueError):
        return body + '<section class=box><h2>' + T('اتصال هوشمند', 'Smart connection') + '</h2><p>' + T(
            'فهرست مسیرها آماده نیست. فایل عادی را دریافت کن.', 'The route list is unavailable. Download the standard file.') + '</p></section>'
    if not count:
        return body
    body += '<section class=box><h2>' + T('هوشمند OpenVPN · فقط لینوکس', 'Smart OpenVPN · Linux only') + '</h2><p>' + T(
        'این فایل با YAML بالای صفحه فرق دارد و فقط با نسخهٔ خط فرمان <bdi>OpenVPN 2.5.11</bdi> در لینوکس آزمایش شده است.',
        'This is not the YAML file above. It has only been tested with the OpenVPN 2.5.11 command line on Linux.') + '</p>'
    body += '<p>' + T(
        'مقصدهای فهرست مسیرهای مستقیم مدیر از اینترنت خودت عبور می‌کنند، نشانی واقعی اینترنتت را می‌بینند و از سهمیهٔ VPN کم نمی‌شوند. تشخیص بر اساس IP است، نه دامنه. شامل IPv6 نیست.',
        'Direct routes set by the administrator use your own internet connection, expose your real IP address to those destinations and do not count toward VPN usage. Matching uses IPv4 addresses, not domains. IPv6 is not included.') + '</p>'
    command = '<bdi dir=ltr>openvpn --config FILE.ovpn</bdi>'
    body += '<p>' + T(
        f'بارگذاری {count:,} مسیر ممکن است چند دقیقه طول بکشد. با دسترسی مدیر، {command} را با مسیر فایل در ترمینال اجرا کن و تا تکمیل اتصال صبر کن. پس از تغییر فهرست، فایل تازه بگیر. برای بازگشت، اتصال را قطع و فایل عادی را اجرا کن.',
        f'Routes to load: {count:,}. This may take a few minutes. In a terminal with administrator privileges, run {command} with your file path and wait for the connection. Download a new file when the list changes. To switch back, disconnect and use the standard file.') + '</p>'
    body += form('userSmart') + '<label>' + T('رمز اشتراک', 'Subscription password')
    body += '<input dir=ltr type=password name=pw required autocomplete=off></label>'
    body += protocol_select(g['users'][n]) + '<button type=submit>'
    return body + T('دانلود هوشمند لینوکس', 'Download smart OVPN for Linux') + '</button></form></section>'


_DOWNLOAD_ICON = ('<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" '
                  'stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'
                  '<path d="M12 3v12m-5-5 5 5 5-5M4 15v5h16v-5"/></svg>')


def _account(h, g, row):
    g['tick']()
    n, csrf = row['n'], row['csrf']
    u = g['users'][n]
    enabled = g['ac'].enabled(u)
    path = _base(h, g) + '/user'

    def form(op):
        return _form(op, csrf, path=path)

    badge = 'badge' if enabled else 'badge inactive'
    body = f'<div class=stack><div class=columns><div class=stack><section class=box><div class="row identity"><h2><bdi dir=ltr>{esc(n)}</bdi></h2><div class=row><span class="{badge}">{_state(u)}</span>'
    body += form('userLogout') + '<button type=submit>' + T('خروج', 'Sign out') + '</button></form></div></div>'
    if enabled:
        body += '<section class=stack id=downloads><h2>' + T('دانلود پروفایل', 'Download profiles') + '</h2>'
        body += form('') + '<label>' + T('رمز اشتراک را دوباره وارد کن', 'Re-enter your password')
        body += '<input dir=ltr required type=password name=pw autocomplete=current-password maxlength=64></label>'
        body += protocol_select(u) + '<div class=actions>'
        body += '<button type=submit class=primary name=op value=userMihomo>' + _DOWNLOAD_ICON + '<span>'
        body += T('دانلود هوشمند <bdi>Mihomo · YAML</bdi>', 'Download smart <bdi>Mihomo · YAML</bdi>') + '</span></button>'
        body += '<button type=submit name=op value=userFile>' + _DOWNLOAD_ICON + '<span>'
        body += T('دانلود عادی <bdi>OpenVPN · OVPN</bdi>', 'Download standard <bdi>OpenVPN · OVPN</bdi>') + '</span></button></div></form>'
        body += '<small>' + T('برای OpenVPN Connect فایل عادی را بگیر. فایل هوشمند Orvix Smart برای برنامهٔ سازگار با Mihomo است و روی آیفون واقعی هنوز آزمایش نشده. هر دو فایل خصوصی‌اند؛ آن‌ها را برای کسی نفرست.',
            'Use the standard file for OpenVPN Connect. Orvix Smart requires a compatible Mihomo app and has not been tested on a physical iPhone. Keep both files private.') + '</small>'
        body += '<a href="#guide">' + T('دانلود برنامه و راهنمای نصب ↓', 'Apps and setup guide ↓') + '</a></section>'
    else:
        body += '<p role=alert>' + T('دانلود فعال نیست. وضعیت اشتراک را بررسی کن.',
                                    'Downloads are unavailable. Check your subscription status.') + '</p>'
    body += '</section>'
    if enabled:
        body += g['dc'].user_ui(n, form, row.pop('dns_saved', False))
    else:
        body += _renewal(g, n, form)
    body += '</div><div class=stack>' + _details(g, n, u, path)
    if enabled:
        body += _renewal(g, n, form)
    body += '</div></div><div class=wideGuide>' + _guide() + '</div>'
    if enabled:
        body += _smart_guide(g, n, form)
    return _page(h, body + '</div>')


def _error(h, message, status, g=None):
    body = '<div class="box message"><p role=alert>' + esc(message) + '</p>'
    if g and h.path == '/user':
        body += f'<a href="{esc(_base(h, g))}/user">' + T('بازگشت به اشتراک', 'Back to my subscription') + '</a>'
    return _page(h, body + '</div>', status)


def _share_page(h):
    # Keep the bearer secret out of request URLs, Referer and proxy access logs.
    body = '<div class="columns entry"><section class=box><h2>' + T('دریافت فایل شخصی', 'One-time profile download') + '</h2>'
    body += '<p>' + T('فقط یک بار می‌توانی فایل را بگیری. تا آمادهٔ ذخیره نیستی دکمه را نزن. اعتبار لینک از زمان ساخت ۱۵ دقیقه است.',
        'This link expires 15 minutes after creation. You can use it only once, so wait until you’re ready to save the file.') + '</p>'
    body += '<form method=post autocomplete=off><input type=hidden name=op value=shareFile><input type=hidden name=grant>'
    body += '<button type=submit class=primary disabled>' + T('دریافت فایل اتصال', 'Download profile') + '</button></form>'
    body += '<p id=warning role=alert>' + T('لینک کامل را با جاوااسکریپت فعال در مرورگر باز کن. اگر زبان را تغییر دادی، لینک اصلی را دوباره باز کن.',
        'Open the full link in a browser with JavaScript enabled. If you changed languages, reopen the original link.') + '</p></section>'
    return _page(h, body + _guide() + '</div>', script='''
    const token=location.hash.slice(1),form=document.forms[0];history.replaceState(null,'',location.pathname);
    if(/^[a-f0-9]{64}$/.test(token)){form.elements.grant.value=token;form.querySelector('button').disabled=false;document.getElementById('warning').hidden=true;form.onsubmit=()=>{form.querySelector('button').disabled=true}}''')


def _digest(token):
    return hashlib.sha256(token.encode()).digest()


def profile(g, n, options):
    """Render an eligible account's download without changing its saved default."""
    user = g['users'].get(n)
    if not user or not g['ac'].enabled(user) or not Path('ccd', n).is_file():
        raise ValueError('Profile unavailable')
    proto = protocol(options, user)
    kind = options.get('format', 'ovpn')
    if kind == 'mihomo':
        return mihomo(n, g['ac'], proto), f'{n}-smart-{proto}.yaml'
    if kind not in ('ovpn', 'linux'):
        raise ValueError('Invalid profile format')
    routes = ''
    if kind == 'linux':
        routes = g['smart_routes']() if g['direct'](n) else ''
        if not routes:
            raise ValueError('Direct routes unavailable')
    host = Path('endpoint').read_text().strip()
    client = 'tcp-client' if proto == 'tcp' else 'udp'
    data = (f'client\ndev tun\nproto {client}\nremote {host}\nnobind\n'
            'remote-cert-tls server\nverify-x509-name orvix-server name\ntls-version-min 1.2\n'
            'allow-compression no\nauth-user-pass\nauth-nocache\n')
    for tag, path in [('ca', 'ca.pem'), ('cert', f'users/{n}.pem'), ('key', f'users/{n}.key'),
                      ('tls-crypt', 'control.key')]:
        data += f'<{tag}>\n' + Path(path).read_text() + f'</{tag}>\n'
    # The panel reply helper appends .ovpn to non-YAML downloads.
    return data + routes, f'{n}-linux-smart-{proto}' if routes else f'{n}-{proto}'


def mihomo(n, ac, proto='tcp'):
    import ipaddress
    host,port_text=Path('endpoint').read_text().split()
    port=int(port_text);endpoint_domain=False
    try:host=str(ipaddress.IPv4Address(host))
    except ipaddress.AddressValueError:
        if len(host)>253 or not re.fullmatch(r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}',host):raise ValueError()
        endpoint_domain=True
    if not 1<=port<=65535:raise ValueError()
    # udp permits UDP traffic inside the VPN. Only proto selects the tunnel transport.
    proxy=dict(name='VPN',type='openvpn',server=host,port=port,proto=validate_protocol(proto),udp=True,username=n,password=ac.mh_secret(n))
    for k,f in [('ca','server.pem'),('cert','users/'+n+'.pem'),('key','users/'+n+'.key'),('tls-crypt','control.key')]:proxy[k]=Path(f).read_text()
    if proxy['ca'].count('BEGIN CERTIFICATE')!=1 or 'PRIVATE KEY' in proxy['ca']:raise ValueError()
    direct_enabled=not Path('auth',n+'.no-direct').exists()
    domains: list[str] = []
    nets=[ipaddress.IPv4Network((r.split()[2], r.split()[3])) for r in ac.routes(n).splitlines()]
    if not direct_enabled:domains=[];nets=[]
    rules=['DOMAIN-SUFFIX,'+x+',DIRECT' for x in domains]+['IP-CIDR,'+str(x)+',DIRECT' for x in nets]+['MATCH,VPN']
    policy = {'+.'+x:['system'] for x in domains}
    dns={'enable':True,'ipv6':False,'enhanced-mode':'fake-ip','nameserver':['udp://1.1.1.1:53#VPN'],'nameserver-policy':policy}
    tun={'enable':True,'stack':'mixed','auto-route':True,'auto-detect-interface':True,'dns-hijack':['any:53','tcp://any:53'],'route-exclude-address':[host+'/32']}
    if endpoint_domain:
        tun.pop('route-exclude-address')
        dns['proxy-server-nameserver']=['system']
        dns['fake-ip-filter']=[host]
        policy[host]=['system']
    config={'mode':'rule','allow-lan':False,'ipv6':False,'log-level':'warning','tun':tun,'dns':dns,'proxies':[proxy]}
    return json.dumps(config)[:-1]+',"rules":['+',\n'.join(map(json.dumps,rules))+']}\n'

def _download(h, g, n, grant=None, *, options=None):
    error = T('فایل در دسترس نیست. وضعیت اشتراک را بررسی کن یا از مدیر لینک تازه بگیر.',
              'This file is unavailable. Check your subscription or ask the administrator for a new link.')
    g['tick']()
    if n not in g['users'] or not g['ac'].enabled(g['users'][n]):
        return _error(h, error, 403, g)
    options = options or {'format': 'ovpn'}
    try:
        data, name = profile(g, n, options)
    except (OSError, ValueError):
        return _error(h, error, 409, g)
    if grant:
        if grant['until'] <= time.monotonic() or grant['version'] != _version(g,n):
            return _error(h, error, 410)
    event = {'mihomo': 'دریافت هوشمند Mihomo', 'linux': 'دریافت هوشمند لینوکس',
             'ovpn': 'دریافت از حساب شخصی'}
    g['ac'].audit(n, 'دریافت با پیوند یک‌بارمصرف' if grant else event[options['format']])
    h.reply(data, name=name)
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
    return _error(h, T('این لینک معتبر نیست. لینک جدید را از مدیر بگیر.',
                       'This link is invalid. Ask the administrator for a new link.'), 404)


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
            return _error(h, T('این لینک معتبر نیست، منقضی شده یا قبلاً استفاده شده است.',
                               'This link is invalid, has expired or has already been used.'), 410)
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
        return _login_page(h, g, T('دوباره وارد حساب شو.', 'Sign in again to continue.'), 401)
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
            return _error(h, T('این انتخاب مجاز نیست یا تنظیمات مدیر تغییر کرده است. صفحه را تازه کن.',
                               'This selection is not allowed or the administrator changed the settings. Refresh your subscription page.'), 400, g)
        g['ac'].audit(row['n'],'تنظیم فیلترهای شخصی');row['dns_saved']=True;h.saved_choices=True
        return _redirect(h,g)
    if op == 'userRenew':
        _request(g,row['n'])
        return _redirect(h,g)
    if op in ('userFile', 'userSmart','userMihomo'):
        n = row['n']
        if not _allow_attempt(n):
            return _error(h, T('دو دقیقه صبر کن و دوباره تلاش کن.', 'Wait two minutes and try again.'), 429, g)
        pw = d.get('pw','')
        if not pw or not g['ac'].check(n,pw) or _version(g,n) != row['version']:
            g['ac'].audit(n, 'تأیید ناموفق رمز برای دانلود')
            return _error(h, T('رمز تأیید نشد. به حساب برگرد و دوباره تلاش کن.',
                               'Password verification failed. Return to your subscription and try again.'), 403, g)
        kind = {'userFile':'ovpn', 'userSmart':'linux', 'userMihomo':'mihomo'}[op]
        return _download(h, g, n, options=dict(format=kind, proto=protocol(d, g['users'][n])))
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
        return answer(T('دسترسی نداری.', 'Access denied.'), 403)
    if n not in g['users'] or not g['validname'](n):
        return answer(T('کاربر پیدا نشد.', 'Subscriber not found.'), 404)
    ac = g['ac']
    peer = 'مدیر: '+me
    if op == 'portalResolve':
        state = d.get('state')
        if state not in ('done','rejected'):
            return answer(T('پاسخ معتبر نیست.', 'Invalid response.'), 400)
        db = _requests(g)
        with db:
            result = db.execute("UPDATE portal_renewal SET state=?,updated=? WHERE n=? AND ticket=? AND state='pending'",(state,int(time.time()),n,d.get('ticket','')))
        if not result.rowcount:
            return answer(T('درخواست تغییر کرده است. صفحه را تازه کن.', 'This request has changed. Refresh the page.'), 409)
        ac.audit(n,'تمدید: '+_STATUS[state],peer=peer)
        return answer(_status(state))


_ADMIN_STYLE = """<style>
#portal .addresses{display:grid;align-items:start;grid-template-columns:minmax(0,1fr);gap:14px;margin-block-end:14px}
#portal .box{min-width:0;margin:0;overflow-wrap:anywhere}
#portal .box>p{margin-block:8px 14px}
#portal :is(input,select,bdi){direction:ltr;unicode-bidi:isolate;max-width:100%;min-width:0}
#portal select{width:100%;display:block;margin:6px 0 12px;font-size:1rem}
#portal [role=status]:not(:empty){display:block;font-weight:600;margin-block-start:8px}
#portal .request,#portal details{border-block-start:1px solid var(--line);padding-block:12px}
#portal details{margin-block-start:16px;padding-block-end:0}
#portal summary{cursor:pointer;min-height:44px;padding-block:8px;font-weight:600;color:var(--a)}
#portal [hidden]{display:none!important}#portal [disabled]{cursor:not-allowed}
#portal :focus-visible{outline:3px solid var(--a);outline-offset:3px}
#portal .request bdi{font-variant-numeric:tabular-nums}#portal form{min-width:0}
@media(min-width:950px){#portal .addresses{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media(max-width:620px){#portal .tools button{flex:1 1 auto}#portal .request form{width:100%}}
</style>"""


def ui(g, csrf, me):
    """Inner HTML; wrap in <section hidden id=portal> in page()."""
    def delivery(field, label, copy):
        return (f'<div data-delivery><input id={field} dir=ltr readonly autocomplete=off aria-label="{label}">'
                f'<div class=tools><button type=button data-copy>{copy}</button>'
                '<button type=button data-send hidden>' + T('اشتراک‌گذاری', 'Share') + '</button></div>'
                '<small role=status></small></div>')

    users = g['users']
    body = _ADMIN_STYLE + '<div class=addresses><div class=box><h2>' + T('ورود کاربران', 'Subscriber sign-in') + '</h2>'
    body += '<p>' + T('کاربر با نام و رمز اشتراک خود وارد می‌شود.',
                      'Subscribers use their own username and password to sign in here.') + '</p>'
    body += delivery('portalAddress', T('نشانی ورود کاربران', 'Subscriber sign-in address'), T('کپی نشانی', 'Copy address'))
    title = T('لینک ثابت اشتراک', 'Stable subscription link')
    body += f'</div><div class=box><h2>{title}</h2><p>' + T(
        'لینک را برای کاربر بفرست و رمز را جداگانه بده. تغییر رمز یا تمدید، لینک را عوض نمی‌کند.',
        'Send the link and password separately. Renewals and password changes do not change this link.') + '</p>'
    if users:
        choices = ''.join(f'<option value="{esc(stable(n))}">{esc(n)}</option>' for n in sorted(users))
        body += '<label>' + T('کاربر', 'Subscriber') + f'<select dir=ltr id=stableSelect>{choices}</select></label>'
        body += delivery('stableAddress', title, T('کپی لینک ثابت', 'Copy stable link'))
        if g['owner'](me):
            options = ''.join(f'<option>{esc(n)}</option>' for n in sorted(users))
            body += '<details><summary>' + T('باطل کردن لینک قبلی و ساخت لینک تازه', 'Replace a stable link') + '</summary><p>'
            body += T('فقط لینک قبلی باطل می‌شود. رمز و دسترسی دستگاه‌های متصل تغییر نمی‌کند.',
                      'This invalidates the old sign-in link. The password and connected devices are unaffected.') + '</p>'
            body += _form('rotateLink', csrf) + '<label>' + T('حساب', 'Account') + f'<select dir=ltr name=n>{options}</select></label>'
            body += '<label>' + T('برای تأیید، نام کاربر را وارد کن', 'Type the username to confirm')
            body += '<input dir=ltr name=confirm required autocomplete=off autocapitalize=none spellcheck=false></label>'
            body += '<button type=submit class=off>' + T('تعویض لینک', 'Replace link') + '</button></form></details>'
    else:
        body += '<p>' + T('هنوز کاربری وجود ندارد.', 'No subscribers yet.') + '</p>'
    body += '</div></div><div class=box><div class=row><h2>' + T('درخواست‌های تمدید', 'Renewal requests') + '</h2>'
    body += '<button type=button id=portalRefresh>' + T('تازه‌سازی صفحه', 'Refresh page') + '</button></div><p>'
    body += T('ابتدا در بخش کاربران اعتبار را ویرایش کن. ثبت پاسخ فقط وضعیت درخواست را تغییر می‌دهد.',
              'Update the subscription in Users first. Responding here only changes the request status.') + ' ' + _calendar() + '</p>'
    rows = [(n,k,t,s) for n,k,t,s in _requests(g).execute("SELECT n,ticket,created,state FROM portal_renewal ORDER BY state='pending' DESC,created DESC") if n in users]
    if not rows:
        body += '<p>' + T('هنوز درخواستی ثبت نشده است.', 'No renewal requests yet.') + '</p>'
    for n, ticket, created, state in rows:
        body += f'<div class="row request"><bdi dir=ltr>{esc(n)}</bdi><bdi dir=ltr>{esc(g["jal"](created))}</bdi>'
        if state == 'pending':
            body += _form('portalResolve', csrf, n) + f'<input type=hidden name=ticket value="{esc(ticket)}"><div class=tools>'
            body += '<button type=submit value=done>' + T('انجام شد', 'Mark complete') + '</button>'
            body += '<button type=submit class=off value=rejected>' + T('رد درخواست', 'Reject request') + '</button></div><p role=status></p></form>'
        else:
            body += '<strong>' + _status(state) + '</strong>'
        body += '</div>'
    return body + '</div>'


def js():
    messages = dict(
        missing=T('فایل کاربر آماده نیست.', 'The subscriber’s file is not ready.'),
        copied=T('کپی شد.', 'Copied.'),
        prompt=T('لینک اشتراک را کپی کن', 'Copy the subscription link'),
        selected=T('نشانی انتخاب شد؛ گزینهٔ کپی را بزن.', 'Address selected. Choose Copy.'),
        failed=T('ارسال انجام نشد. نشانی را کپی کن.', 'Sharing failed. Copy the address instead.'),
        confirm=T('پاسخ برای کاربر ثبت شود؟', 'Save this response for the subscriber?'),
        saving=T('در حال ثبت…', 'Saving…'),
        uncertain=T('ثبت تأیید نشد. صفحه را تازه کن و وضعیت را بررسی کن.', 'Could not confirm the update. Refresh the page and check the request status.'))
    return ';(()=>{const msg=' + json.dumps(messages, ensure_ascii=False) + r""";
const root=document.getElementById('portal');if(!root)return;
const url=location.pathname.replace(/\/$/,'');
root.querySelector('#portalRefresh').onclick=()=>location.reload();
root.querySelector('#portalAddress').value=location.origin+url+'/user';
const publicURL=path=>path?location.origin+'/vpn'+path:'';
const sel=root.querySelector('#stableSelect');
if(sel){
 const address=root.querySelector('#stableAddress'),box=address.closest('[data-delivery]');
 sel.onchange=()=>{
  address.value=publicURL(sel.value);
  box.querySelector('[role=status]').textContent=sel.value?'':msg.missing;
  box.querySelectorAll('button').forEach(b=>b.disabled=!sel.value);
 };
 sel.onchange();
}
document.addEventListener('click',async e=>{
 const b=e.target.closest('[data-stable]');if(!b)return;
 const link=publicURL(b.dataset.stable);if(!link)return;
 try{
  await navigator.clipboard.writeText(link);
  if(!b.hasAttribute('data-copied')){
   const label=b.textContent;b.dataset.copied='';b.textContent=msg.copied;
   setTimeout(()=>{b.textContent=label;delete b.dataset.copied},2000);
  }
 }catch{prompt(msg.prompt,link)}
});
root.querySelectorAll('[data-delivery]').forEach(box=>{
 const input=box.querySelector('input'),status=box.querySelector('[role=status]'),send=box.querySelector('[data-send]');
 box.querySelector('[data-copy]').onclick=async()=>{
  try{await navigator.clipboard.writeText(input.value);status.textContent=msg.copied}
  catch{input.focus();input.select();status.textContent=msg.selected}
 };
 if(navigator.share){
  send.hidden=false;
  send.onclick=async()=>{
   try{await navigator.share({url:input.value})}
   catch(e){if(e.name!=='AbortError')status.textContent=msg.failed}
  };
 }
});
// Link replacement uses the panel's native POST and 303; only renewal replies return JSON.
root.querySelectorAll('.request form').forEach(f=>{
 f.onsubmit=async e=>{
  e.preventDefault();
  const state=e.submitter?.value;
  if(!state||f.hasAttribute('aria-busy')||!confirm(msg.confirm+'\n'+f.elements.n.value))return;
  const data=new URLSearchParams(new FormData(f)),status=f.querySelector('[role=status]');data.set('state',state);
  const controls=f.querySelectorAll('button');controls.forEach(b=>b.disabled=true);
  f.setAttribute('aria-busy','true');status.textContent=msg.saving;
  try{
   const r=await fetch(url,{method:'POST',body:data,cache:'no-store'}),x=await r.json();
   status.textContent=x.message||msg.uncertain;
   if(r.ok&&x.message)f.querySelector('.tools').remove();
  }catch{status.textContent=msg.uncertain}
  finally{controls.forEach(b=>b.disabled=false);f.removeAttribute('aria-busy')}
 };
});
})();"""
