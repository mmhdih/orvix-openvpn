# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mahdi Habibi and ORVIX contributors
import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'setup'))
from plan import choose, caddy, target


class InstallPlan(unittest.TestCase):
    def test_modes(self):
        url = 'admin.example.org'
        for available, port, mode in [({80,443},443,'auto'), ({443},443,'tls-alpn'),
                                      ({80,8443},8443,'http')]:
            self.assertEqual(choose(url, available), (url,port,mode))
            text = caddy(url, port, mode)
            self.assertIn('https://'+url+':'+str(port), text)
            self.assertEqual('disable_http_challenge' in text, mode=='tls-alpn')
            self.assertEqual('disable_tlsalpn_challenge' in text, mode=='http')
            self.assertNotIn('tls internal', text)
        with self.assertRaises(ValueError): choose(url, {8443})
        self.assertEqual(choose(url, {9443}, True)[2], 'provided')

    def test_private_ip(self):
        self.assertEqual(choose('192.0.2.10',{9443})[2],'private')
        with self.assertRaises(ValueError): choose('192.0.2.10',set())

    def test_input(self):
        for value in ['a', '127.0.0.1', '0.0.0.0', 'x.example.org/etc', '::1', 'a b.org',
                      '999.6.1.0', 'a.b.co\n{', 'abc.net:22', 'https://abc.net', '*.*', '..', '-evil.ru']:
            with self.assertRaises(ValueError, msg=value): target(value)
        self.assertEqual(target('PANEL.Example.ORG.'),('panel.example.org',False))
