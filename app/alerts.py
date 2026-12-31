# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mahdi Habibi and ORVIX contributors
"""Optional Telegram service health alerts. Never send account or connection data."""
import getpass
import http.client
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from urllib.parse import urlencode
import warnings

ROOT = Path('/var/lib/orvix/auth')
CONFIG = ROOT/'telegram.json'
LAST = ROOT/'health.json'
TIMER = 'orvix-alerts.timer'


def save(path, obj):
    temp=path.with_suffix('.new')
    temp.write_text(json.dumps(obj))
    temp.chmod(0o600)
    temp.replace(path)


def send(config, text):
    try:
        with_connection = http.client.HTTPSConnection('api.telegram.org',timeout=10)
        try:
            with_connection.request('POST','/bot'+config['token']+'/sendMessage',
                urlencode({'chat_id':config['target'],'text':('[ORVIX · Service health]\n' if config.get('language')=='en' else '[ORVIX · سلامت سرویس‌ها]\n')+text}),
                {'Content-Type':'application/x-www-form-urlencoded'})
            result=with_connection.getresponse()
            if result.status==200 and json.loads(result.read(8192)).get('ok') is True:return
        finally:with_connection.close()
    except Exception:pass
    raise SystemExit('Telegram delivery failed. Check your destination, bot permissions and network.')


def configure():
    if not sys.stdin.isatty():raise SystemExit('Private terminal required.')
    action=input('Telegram service alerts: [e]nable, [d]isable, Enter to cancel: ').strip().lower()
    if action=='d':
        subprocess.run(['systemctl','disable','--now',TIMER],check=True)
        CONFIG.unlink(missing_ok=True);LAST.unlink(missing_ok=True)
        print('Disabled.');return
    if action!='e':return
    warnings.simplefilter('error',getpass.GetPassWarning)
    token=getpass.getpass('Your bot token (hidden): ');target=input('Your numeric chat ID: ').strip()
    if not re.fullmatch(r'\d{5,20}:[a-zA-Z0-9_-]{25,80}',token) or not re.fullmatch('-?[0-9]{1,20}',target):
        raise SystemExit('Invalid token or chat ID format.')
    lang=input('Message language [fa/en] (fa): ').strip().lower() or 'fa'
    if lang not in ('en','fa'):raise SystemExit('Use fa or en.')
    if input('Send a test to this chat and enable service alerts? [y/N] ').lower()!='y':return
    cfg={'token':token,'target':target,'language':lang}
    send(cfg,'Service alert test.' if lang=='en' else 'پیام آزمایشی اعلان وضعیت سرویس‌ها.')
    save(CONFIG,cfg);LAST.unlink(missing_ok=True)
    subprocess.run(['systemctl','enable','--now',TIMER],check=True)
    print('Enabled.')


def monitor():
    if not CONFIG.exists():return
    names=['orvix-vpn','orvix-vpn-udp','orvix-panel','orvix-https','orvix-firewall']+[f'orvix-dns@{i}' for i in range(16)]
    states=subprocess.run(['systemctl','is-active',*names],text=True,capture_output=True,timeout=8).stdout.splitlines()
    if len(states)!=len(names):raise SystemExit('Service status unavailable.')
    failed=[name for name,state in zip(names,states) if state!='active']
    old=json.loads(LAST.read_text()) if LAST.exists() else []
    if failed!=old:
        config=json.loads(CONFIG.read_text())
        if config.get('language')=='en':
            message='Inactive services: '+', '.join(failed) if failed else 'All services are active again.'
        else:
            message='سرویس غیرفعال: '+', '.join(failed) if failed else 'همهٔ سرویس‌ها دوباره فعال‌اند.'
        send(config,message)
        save(LAST,failed)


if __name__=='__main__':
    os.umask(0o077)
    configure() if sys.argv[1:]==['configure'] else monitor()
