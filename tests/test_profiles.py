# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mahdi Habibi and ORVIX contributors
import json
import os
import sqlite3
from pathlib import Path
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from typing import Any
from unittest.mock import patch

APP = Path(__file__).resolve().parents[1] / 'app'
sys.path.insert(0, str(APP))
import orvix_lang as lang
import portal
import transport


class ProtocolTests(unittest.TestCase):
    def test_limited_manager_cannot_request_embedded_credentials(self):
        self.assertFalse(portal.manager_export_allowed('mihomo', owner=False))
        self.assertTrue(portal.manager_export_allowed('mihomo', owner=True))
        for fmt in ('ovpn','linux'):
            self.assertTrue(portal.manager_export_allowed(fmt, owner=False))
        self.assertFalse(portal.manager_export_allowed('other', owner=True))

    def test_only_missing_protocol_falls_back(self):
        self.assertEqual(transport.protocol({}), 'tcp')
        account = {'proto': 'udp'}
        self.assertEqual(transport.protocol({}, account), 'udp')
        self.assertEqual(transport.protocol({'proto': 'tcp'}, account), 'tcp')
        self.assertEqual(account, {'proto': 'udp'})
        for invalid in ('', 'UDP', 'tcp-client', ' udp', 'udp\nremote other', None, True, [1]):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                transport.protocol({'proto': invalid}, account)

    def test_blank_or_ambiguous_protocol_is_not_an_omission(self):
        for data in ('proto=', 'proto=tcp&proto=udp', 'proto=%20', 'proto=udp%0A', 'format='):
            with self.subTest(data=data), self.assertRaises(ValueError):
                transport.form_data(data)
        self.assertEqual(transport.form_data('op=add&proto=udp&until='), {'op':'add', 'proto':'udp'})


class ProfileTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(tmp.name)
        for folder in ('ccd', 'users', 'auth'):
            Path(folder).mkdir()
        for name in ('ccd/Ada', 'ca.pem', 'users/Ada.key', 'users/Ada.pem', 'control.key'):
            Path(name).write_text('fixture: '+name+'\n')
        Path('server.pem').write_text('-----BEGIN CERTIFICATE-----\nserver fixture\n')
        Path('endpoint').write_text('vpn.example.org 23456')
        self.account: dict[str, object] = {'on': True}
        ac = SimpleNamespace(enabled=lambda u: u['on'], mh_secret=lambda n: 'fixture',
                             routes=lambda n: 'push "route 192.0.2.0 255.255.255.0 net_gateway"\n')
        self.g: dict[str, Any] = dict(users={'Ada': self.account}, ac=ac, direct=lambda n: True,
                                      smart_routes=lambda: 'route 192.0.2.0 255.255.255.0 net_gateway\n')

    def test_legacy_default_and_all_overrides_share_endpoint(self):
        data, name = portal.profile(self.g, 'Ada', {})
        self.assertEqual(name, 'Ada-tcp')
        self.assertIn('proto tcp-client\nremote vpn.example.org 23456\n', data)
        for default, override in [('tcp', 'udp'), ('udp', 'tcp')]:
            self.account['proto'] = default
            for kind in ('ovpn', 'linux', 'mihomo'):
                with self.subTest(default=default, kind=kind):
                    opts = {'format': kind, 'proto': override}
                    data, name = portal.profile(self.g, 'Ada', opts)
                    self.assertIn('-'+override, name)
                    if kind == 'mihomo':
                        self.assertTrue(name.endswith('.yaml'))
                        config = json.loads(data)
                        proxy, = config['proxies']
                        self.assertEqual((proxy['server'], proxy['port']), ('vpn.example.org', 23456))
                        self.assertEqual(proxy['proto'], override)
                        self.assertIs(proxy['udp'], True)
                        self.assertIn('server fixture', proxy['ca'])
                        self.assertEqual(config['rules'][-1], 'MATCH,VPN')
                    else:
                        proto = 'tcp-client' if override == 'tcp' else 'udp'
                        self.assertIn('proto '+proto+'\nremote vpn.example.org 23456\n', data)
                        self.assertIn('verify-x509-name orvix-server name\n', data)
                        self.assertIn('<key>\nfixture: users/Ada.key\n</key>', data)
                        self.assertEqual('route 192.0.2.0 ' in data, kind == 'linux')
                    self.assertEqual(self.account['proto'], default)

    def test_reject_invalid_options_and_unavailable_profiles(self):
        for opts in ({'format':'unknown'}, {'proto':'bad'}, {'format':'mihomo', 'proto':''}):
            with self.assertRaises(ValueError):
                portal.profile(self.g, 'Ada', opts)
        self.g['direct'] = lambda n: False
        with self.assertRaises(ValueError):
            portal.profile(self.g, 'Ada', {'format':'linux'})
        self.account['on'] = False
        with self.assertRaises(ValueError):
            portal.profile(self.g, 'Ada', {'format':'mihomo'})
        self.account['on'] = True
        Path('ccd/Ada').unlink()
        with self.assertRaises(ValueError):
            portal.profile(self.g, 'Ada', {'format':'mihomo'})

    @patch.object(portal, '_font', lambda: '')
    def test_subscriber_and_one_time_downloads(self):
        self.account['proto'] = 'udp'
        self.g.update(tick=lambda: None, validname=lambda n: n == 'Ada', prefix='/example')
        self.g['ac'].credential = lambda n: Path('users/Ada.key')
        self.g['ac'].check = lambda n, pw: pw == 'correct'
        self.g['ac'].audit = lambda *args: None
        replies = []
        h = SimpleNamespace(mount='', path='/user', web=False, headers={'Cookie':'orvix-user=test'},
                            reply=lambda data, code=200, name=None: replies.append((data, code, name)))
        grant = dict(n='Ada', version=portal._version(self.g, 'Ada'), base='/example', until=time.monotonic()+60)
        portal._sessions['test'] = dict(grant, csrf='csrf')
        self.addCleanup(portal._sessions.pop, 'test', None)
        self.addCleanup(portal._attempts.clear)
        for op, name in [('userFile','Ada-tcp'), ('userSmart','Ada-linux-smart-tcp'),
                         ('userMihomo','Ada-smart-tcp.yaml')]:
            request = dict(op=op, csrf='csrf', pw='correct', proto='tcp', n='Other')
            portal.post(h, self.g, request)
            self.assertEqual(replies[-1][1:], (200, name))
        portal.post(h, self.g, dict(op='userFile', csrf='csrf', pw='wrong', proto='udp'))
        self.assertEqual(replies[-1][1:], (403, None))
        portal.post(h, self.g, dict(op='userMihomo', csrf='csrf', pw='correct'))
        self.assertEqual(replies[-1][1:], (200, 'Ada-smart-udp.yaml'))
        self.assertEqual(json.loads(replies[-1][0])['proxies'][0]['proto'], 'udp')
        h.path = '/share/download'
        portal._grants[portal._digest('once')] = grant
        portal.post(h, self.g, dict(op='shareFile', grant='once', proto='tcp', format='mihomo'))
        self.assertEqual(replies[-1][1:], (200, 'Ada-udp'))
        self.assertIn('proto udp\n', replies[-1][0])
        portal.post(h, self.g, dict(op='shareFile', grant='once'))
        self.assertEqual(replies[-1][1:], (410, None))

    @patch.object(portal, '_font', lambda: '')
    def test_subscriber_controls_in_both_languages(self):
        self.account.update(proto='udp', used=0, limit=0, end=253402214400)
        ac = self.g['ac']
        ac.db = sqlite3.connect(':memory:')
        self.addCleanup(ac.db.close)
        ac.db.execute('CREATE TABLE last(n TEXT, t INTEGER)')
        ac.cap = lambda u: 1
        self.g.update(tick=lambda: None, online=lambda: {}, jal=str, prefix='/example',
                      dc=SimpleNamespace(user_ui=lambda *args: ''))
        html = []
        h = SimpleNamespace(mount='', reply=lambda body, status: html.append(body))
        self.addCleanup(lang.select, {})
        for locale, label in [('en', 'Protocol for this file'), ('fa', 'پروتکل این فایل')]:
            lang.select({'Cookie': 'orvix_lang='+locale})
            portal._account(h, self.g, dict(n='Ada', csrf='csrf'))
            self.assertEqual(html[-1].count(label), 2)
            self.assertEqual(html[-1].count('<option value=udp selected>UDP</option>'), 2)
            self.assertEqual(html[-1].count('<option value=tcp>TCP</option>'), 2)
