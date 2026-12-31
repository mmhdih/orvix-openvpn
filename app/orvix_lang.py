# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mahdi Habibi and ORVIX contributors
"""Request-local language; never translate account, endpoint or credential values."""
from contextvars import ContextVar
from http.cookies import SimpleCookie, CookieError
import html
import re


_language = ContextVar('orvix_language', default='fa')


def select(headers):
    choice = None
    cookies = SimpleCookie()
    try:
        cookies.load(headers.get('Cookie', ''))
        if 'orvix_lang' in cookies:
            choice = cookies['orvix_lang'].value
    except CookieError:
        pass
    if choice not in ('fa', 'en'):
        quality = 0.0
        choice = 'fa'
        for item in headers.get('Accept-Language', '')[:1024].lower().split(','):
            tag, _, params = item.strip().partition(';')
            language = tag.strip().split('-')[0]
            try:
                q = float(params.strip().removeprefix('q=')) if params else 1.0
            except ValueError:
                continue
            if language in ('fa', 'en') and quality < q <= 1:
                choice, quality = language, q
    _language.set(choice)


def en():
    return _language.get() == 'en'


def T(fa, english):
    return english if en() else fa


def renewal_policy(mode):
    if mode in ('auto', 'http', 'tls-alpn'):
        return T('خودکار · دامنه', 'Automatic · domain')
    if mode == 'private':
        return T('خودکار · مرجع خصوصی', 'Automatic · private CA')
    if mode == 'self-signed':
        return T('خودکار · گواهی خودامضا', 'Automatic · self-signed IP')
    if mode == 'provided':
        return T('دستی · گواهی واردشده', 'Manual · imported')
    return T('نامشخص', 'Unknown')


def switcher():
    target, title, label, direction = T(('en', 'Switch to English', 'English', 'ltr'),
                                         ('fa', 'تغییر زبان به فارسی', 'فارسی', 'rtl'))
    return (f'<button type="button" class="langSwitch" data-orvix-lang="{target}" '
            f'dir="{direction}" lang="{target}" aria-label="{title}" title="{title}">'
            '<svg aria-hidden="true" width="17" height="17" viewBox="0 0 24 24" fill="none" '
            'stroke="currentColor" stroke-width="1.7"><circle cx="12" cy="12" r="9"/>'
            '<ellipse cx="12" cy="12" rx="4" ry="9"/><path d="M3 12h18"/></svg>' + label + '</button>')


_SWITCH = """<script nonce="__NONCE__">(()=>{
 const button=document.querySelector('button[data-orvix-lang]');if(!button)return;
 const isLogs=hash=>/^#logs(?:[/][a-zA-Z][a-zA-Z0-9_-]{1,30})?$/.test(hash);
 try{
  const saved=sessionStorage.getItem('orvixReturn');sessionStorage.removeItem('orvixReturn');
  if(isLogs(saved)&&document.querySelector('[data-tab=logs]')){
   history.replaceState(null,'',saved);window.dispatchEvent(new PopStateEvent('popstate'));
  }
 }catch{}
 button.addEventListener('click',()=>{
  const lang=document.documentElement.lang==='en'?'fa':'en';
  document.cookie='orvix_lang='+lang+'; Path=/vpn/; Max-Age=31536000; Secure; SameSite=Lax';
  const dest=new URL(location.href);const anchor=dest.hash;dest.hash='';
  // GET, never replay a login or an account change by reloading a POST response.
  if(isLogs(anchor)){try{sessionStorage.setItem('orvixReturn',anchor)}catch{}}
  if(anchor)history.replaceState(null,'',dest);
  location.replace(dest.href);
 });
})();</script>"""


_STYLE = """<style>
button.langSwitch{display:inline-flex;align-items:center;justify-content:center;gap:6px;
  padding:6px 11px;min-height:42px;white-space:nowrap;font-size:14px;border:1px solid var(--line,#8495ac);
  border-radius:12px;background:transparent;color:inherit;cursor:pointer;line-height:1.4}
button.langSwitch[lang=fa]{font-family:Vazirmatn,Vazir,v,Tahoma,sans-serif}
button.langSwitch[lang=en]{font-family:system-ui,sans-serif;font-weight:550}
button.langSwitch:focus-visible,footer a:focus-visible{outline:3px solid #2799b1;outline-offset:2px}
@media(hover:hover){button.langSwitch:hover{background:var(--softBg,#398bad1a)}}
button.langSwitch:active{transform:scale(.98)}
html[lang=en] body{font-family:system-ui,-apple-system,sans-serif}
footer.orvixSource{text-align:center;font:13px/1.6 system-ui,sans-serif;padding:10px 12px 18px;color:inherit}
footer.orvixSource a{color:inherit;padding:4px;border:0;background:none;min-height:0;text-decoration:underline;text-underline-offset:3px}
@media(max-width:380px){button.langSwitch{padding:5px 8px}button.langSwitch svg{display:none}}
@media(prefers-reduced-motion:reduce){button.langSwitch:active{transform:none}}
</style>"""


def bind_nonce(markup, value):
    return markup.replace('<script nonce="__NONCE__">', f'<script nonce="{value}">')


def document(markup):
    if not markup.lower().startswith('<!doctype html>'):
        return markup
    lang = T('fa', 'en')
    direction = T('rtl', 'ltr')
    markup = re.sub(r'<html[^>]*>', f'<html lang="{lang}" dir="{direction}">', markup, count=1, flags=re.I)
    if 'data-orvix-lang=' in markup:
        markup = markup.replace('</style>', '</style>'+_STYLE, 1)
        if '</body>' in markup:
            markup = markup.replace('</body>', _SWITCH+'</body>', 1)
        elif '</html>' in markup:
            markup = markup.replace('</html>', _SWITCH+'</html>', 1)
        else:
            markup += _SWITCH
    return markup


_LOGIN = {
    'ورود مدیر':'Admin sign-in', 'تغییر حالت روشن و تاریک':'Switch light or dark theme',
    'ورود به پنل مدیریت':'Admin sign-in', 'برای ادامه، مشخصات حساب مدیر رو وارد کن.':'Use your administrator account to continue.',
    'نام کاربری':'Username', 'رمز عبور':'Password', 'نمایش رمز':'Show password',
    'پنهان کردن رمز':'Hide password', 'کد تأیید دومرحله‌ای':'Verification code',
    'از برنامهٔ رمزساز':'Authenticator app', 'ورود به پنل':'Sign in', 'کد منبع ORVIX':'Source code',
    'مدت اعتبار هر نشست ۷ روز است.':'Sessions last 7 days.',
    '<span dir="rtl">یک پنل، کنترل کامل</span>':'<span dir="ltr">OpenVPN management</span>',
}


def login(template, error):
    if en():
        for source, text in _LOGIN.items():
            template = template.replace(source, text)
    return template.replace('__LANG_SWITCH__', switcher()).replace('__ERROR__', html.escape(error))

EN_EVENTS = {
    'edit': 'Edit account',
    'renew': 'Certificate renewed; download again',
    'reset': 'Reset usage',
    'archive': 'Archive usage',
    'redate': 'Restart period',
    'full': 'Connection limit reached',
    'ads': 'Update filters',
    'route': 'Change panel path',
    'login': 'Administrator sign-in',
    'logout': 'Administrator sign-out',
    'loginfail': 'Failed administrator sign-in',
    'connect': 'Connected',
    'disconnect': 'Disconnected',
    'denied': 'Subscription denied',
    'verified': 'Subscription verified',
    'off': 'Suspend',
    'on': 'Activate',
    'get': 'Download profile',
    'add': 'Create subscription',
    'password': 'Change subscription password',
    'adminpw': 'Change administrator password',
    'invite': 'Awaiting authenticator confirmation',
    'activate': 'Administrator activated',
    'cancel': 'Request cancelled',
    'rename': 'Rename owner',
    'revoke': 'Revoke administrator',
    'delete': 'Delete user',
    'plan': 'Save plan',
    'delplan': 'Delete plan',
    'reissue': 'Reissue certificate',
    'kick': 'End session',
    'kickall': 'End all sessions',
    'direct': 'Subscription routing',
    'routeadd': 'Add route',
    'routedel': 'Remove route',
    'webout': 'Revoke admin session',
    'bulk': 'Batch edit',
    'export': 'Excel export',
    'bulkcreate': 'Batch creation',
    'setendpoint': 'Change profile endpoint',
    'undoendpoint': 'Restore endpoint',
    'درخواست تمدید': 'Renewal requested',
    'ورود ناموفق به اشتراک': 'Failed subscriber sign-in',
    'ورود به اشتراک': 'Subscriber sign-in',
    'دریافت هوشمند Mihomo': 'Mihomo profile download',
    'دریافت با پیوند یک\u200cبارمصرف': 'One-time download',
    'دریافت هوشمند لینوکس': 'Linux smart profile download',
    'دریافت از حساب شخصی': 'OpenVPN profile download',
    'تنظیم فیلترهای شخصی': 'Personal filters updated',
    'تأیید ناموفق رمز برای دانلود': 'Download password rejected',
    'تمدید: انجام شد': 'Renewal completed',
    'تمدید: رد شد': 'Renewal declined',
    'تعویض لینک ورود': 'Login link rotated',
    'تنظیم اختیار فیلترها': 'DNS permissions updated',
}


def event_name(op, labels):
    return EN_EVENTS.get(op, op) if en() else labels.get(op, op)


def digits(value):
    return str(value) if en() else str(value).translate(str.maketrans('0123456789.,', '۰۱۲۳۴۵۶۷۸۹٫٬'))


# Reserved IDs are outside the alphabet allowed for operator-defined names.
BUILTIN_PLANS = {
    '@trial': ('آزمایشی', 'Trial'), '@basic': ('اقتصادی', 'Basic'),
    '@standard': ('استاندارد', 'Standard'), '@family': ('خانوادگی', 'Family'),
    '@premium': ('ویژه', 'Premium'),
}


def display_plan(name):
    return T(*BUILTIN_PLANS[name]) if name in BUILTIN_PLANS else name


def plan_key(title, selected, plans):
    if selected and selected not in plans:
        raise ValueError('Unknown preset')
    if selected and title == display_plan(selected):
        return selected
    for key, labels in BUILTIN_PLANS.items():
        if key in plans and any(title.casefold() == label.casefold() for label in labels):
            raise ValueError('Ambiguous preset title')
    return title


def audit_detail(peer, op):
    if not peer.startswith('مدیر: '):
        return peer
    actor, sep, detail = peer.removeprefix('مدیر: ').partition(' · ')
    if op in ('plan', 'delplan', 'applyplan'):
        detail = display_plan(detail)
    elif not en():
        return peer
    elif detail.startswith('گروهی'):
        detail = 'Batch' + detail[len('گروهی'):]
    elif op == 'direct':
        detail = {'روشن': 'On', 'خاموش': 'Off'}.get(detail, detail)
    elif op in ('kick','kickall','reissue','delete'):
        detail = local_disconnect(detail)
    if actor == 'ترمینال':
        actor = T('ترمینال', 'Terminal')
    return T('مدیر: ', 'Admin: ') + actor + sep + detail


def disconnect_message(result):
    """Persist the same audit text regardless of the operator's locale."""
    status = result['disconnect']
    if status == 'confirmed':
        text = 'قطع نشست‌های انتخاب‌شده تأیید شد.' if result['matched'] else 'نشست مورد نظر دیگر فعال نیست.'
    elif status == 'pending':
        text = 'قطع نشست هنوز تأیید نشده است. وضعیت را دوباره بررسی کن.'
    else:
        text = 'خواندن وضعیت یا اجرای فرمان قطع ناموفق بود. نتیجهٔ قطع را بررسی کن.'
    return text + ' ' + {
        'unchanged': 'دسترسی اشتراک تغییر نکرد؛ اتصال مجدد ممکن است.',
        'suspended': 'صدور انجام نشد؛ اشتراک معلق است. پس از بررسی و صدور موفق، در صورت نیاز آن را فعال کن.',
        'reissued': 'گواهی تازه صادر شد و فایل قبلی دیگر پذیرفته نمی‌شود.',
        'deleted': 'حساب حذف و دسترسی لغو شد.',
    }[result['access']]


def local_disconnect(text):
    if not en():
        return text
    for phrase, translation in _DISCONNECT.items():
        text = text.replace(phrase, translation)
    return text


_DISCONNECT = {
    'قطع نشست\u200cهای انتخاب\u200cشده تأیید شد.': 'Selected sessions ended.',
    'نشست مورد نظر دیگر فعال نیست.': 'The session is no longer active.',
    'قطع نشست هنوز تأیید نشده است. وضعیت را دوباره بررسی کن.': 'Disconnection is not yet confirmed. Check the status again.',
    'خواندن وضعیت یا اجرای فرمان قطع ناموفق بود. نتیجهٔ قطع را بررسی کن.': 'Could not read the status or issue the disconnect command. Verify the sessions.',
    'دسترسی اشتراک تغییر نکرد؛ اتصال مجدد ممکن است.': 'Subscription access has not changed. Reconnection is possible.',
    'صدور انجام نشد؛ اشتراک معلق است. پس از بررسی و صدور موفق، در صورت نیاز آن را فعال کن.': 'No certificate issued. The subscription remains suspended. Verify, reissue and then reactivate if needed.',
    'گواهی تازه صادر شد و فایل قبلی دیگر پذیرفته نمی\u200cشود.': 'A new certificate was issued. The old profile is no longer accepted.',
    'حساب حذف و دسترسی لغو شد.': 'Account deleted and access revoked.',
}
