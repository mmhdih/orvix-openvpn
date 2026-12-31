# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mahdi Habibi and ORVIX contributors
import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'setup'))
from plan import choose, caddy, target


class InstallPlan(unittest.TestCase):
    def test_unsafe_browser_ports_only_rejected_for_panel(self):
        for port in [22, 6667, 6000, 10080]:
            free = {port, 443, 80}
            with self.assertRaisesRegex(ValueError, 'Browsers'):
                choose('panel.example.org', free, panel_port=port)
            self.assertEqual(choose('panel.example.org', free, vpn_port=port)[1], 443)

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

    def test_custom_https_port_does_not_move_acme_challenges(self):
        host = 'admin.example.org'
        for challenges, vpn, mode in [({80, 443}, 1194, 'auto'), ({443}, 1194, 'tls-alpn'),
                                      ({80}, 1194, 'http'), ({80, 443}, 443, 'http'),
                                      ({80, 443}, 80, 'tls-alpn')]:
            with self.subTest(challenges=challenges, vpn=vpn):
                available = challenges | {23456, vpn}
                self.assertEqual(choose(host, available, panel_port=23456, vpn_port=vpn),
                                 (host, 23456, mode))
                text = caddy(host, 23456, mode)
                self.assertIn('https://admin.example.org:23456 {', text)
                self.assertNotIn('https://admin.example.org:443', text)
                self.assertNotIn('https_port', text)
                self.assertIn('auto_https disable_redirects', text)
                self.assertEqual('disable_http_challenge' in text, mode == 'tls-alpn')
                self.assertEqual('disable_tlsalpn_challenge' in text, mode == 'http')
        with self.assertRaisesRegex(ValueError, '--cert-dir'):
            choose(host, {443, 23456}, panel_port=23456, vpn_port=443)
        self.assertEqual(choose(host, {443, 23456}, True, panel_port=23456, vpn_port=443),
                         (host, 23456, 'provided'))
        self.assertIn('auto_https off', caddy(host, 23456, 'provided'))

    def test_port_conflicts_and_limits(self):
        host = 'admin.example.org'
        for bad in (0, -1, 65536, 5354, *range(15440, 15455)):
            available = {bad, 80, 443, 1194}
            with self.assertRaises(ValueError, msg=str(bad)):
                choose(host, available, panel_port=bad)
            with self.assertRaises(ValueError, msg=str(bad)):
                choose(host, available, vpn_port=bad)
        for panel, vpn in ((80, 1194), (1194, 1194), (9999, 1194), (443, 9999)):
            with self.assertRaises(ValueError, msg=str((panel, vpn))):
                choose(host, {80, 443, 1194}, panel_port=panel, vpn_port=vpn)
        self.assertEqual(choose(host, {80, 443, 8443}, vpn_port=443), (host, 8443, 'http'))
        self.assertEqual(choose(host, {80, 1, 65535}, panel_port=65535, vpn_port=1),
                         (host, 65535, 'http'))

    def test_same_origin_forms_keep_their_origin(self):
        for mode in ['auto', 'http', 'tls-alpn', 'provided', 'private']:
            text = caddy('admin.example.org', 8448, mode)
            self.assertIn('Referrer-Policy same-origin', text)
            self.assertNotIn('Referrer-Policy no-referrer', text)

    def test_private_ip(self):
        self.assertEqual(choose('192.0.2.10',{9443})[2],'self-signed')
        self.assertEqual(choose('192.0.2.10',{9443},True)[2],'provided')
        conf = caddy('192.0.2.10', 9443, 'self-signed')
        self.assertIn('auto_https off', conf)
        self.assertIn('tls /etc/orvix/ip-tls/current/fullchain.pem /etc/orvix/ip-tls/current/key.pem', conf)
        self.assertNotIn('issuer acme', conf)
        with self.assertRaises(ValueError): choose('192.0.2.10',set())

    def test_input(self):
        for value in ['a', '127.0.0.1', '0.0.0.0', 'x.example.org/etc', '::1', 'a b.org',
                      '999.6.1.0', 'a.b.co\n{', 'abc.net:22', 'https://abc.net', '*.*', '..', '-evil.ru']:
            with self.assertRaises(ValueError, msg=value): target(value)
        self.assertEqual(target('PANEL.Example.ORG.'),('panel.example.org',False))
