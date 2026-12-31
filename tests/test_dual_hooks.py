# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mahdi Habibi and ORVIX contributors
"""Run OpenVPN hooks in disposable state; never invoke the host firewall."""
import json
import sqlite3
import subprocess as sp
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class Hooks(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        for name in ('auth', 'ccd', 'logs'):
            (self.base/name).mkdir()
        (self.base/'ccd/alice').touch()
        self.alice = dict(id=7, on=True, limit=100000, used=0, cap=2, waiting=True,
                          days=1, end=253402214400)
        self.accounts()
        (self.base/'settings.json').write_text('{"enabled":true}')
        # No password checks are needed for the post-authentication callbacks.
        (self.base/'bcrypt.py').touch()
        for name in ('access.py', 'dnschoices.py', 'verify-ip'):
            text = (ROOT/'app'/name).read_text()
            text = text.replace('/var/lib/orvix-dns', str(self.base)).replace('/var/lib/orvix', str(self.base))
            text = text.replace('/opt/orvix/app', str(self.base)).replace('/usr/sbin/nft', str(self.base/'nft'))
            path = f'import sys; sys.path.insert(0, {str(self.base)!r})\n'
            (self.base/name).write_text(path + text)
        nft = self.base/'nft'
        nft.write_text('#!/bin/sh\ncat > batch\ntest ! -f fail\n')
        nft.chmod(0o700)
        self.db = sqlite3.connect(self.base/'logs/events.db')
        self.addCleanup(self.db.close)

    def accounts(self, **changes):
        self.alice.update(changes)
        (self.base/'accounts.json').write_text(json.dumps({'alice': self.alice}))

    def hook(self, proto, kind='client-connect', peer='192.0.2.1', port=10101, expected=0):
        args = ['access.py', proto]
        if kind == 'init':
            args = ['access.py', 'init', proto]
        elif kind == 'client-connect':
            args.append('push')
        env = dict(common_name='alice', username='alice', script_type=kind,
                   trusted_ip=peer, trusted_port=str(port))
        result = sp.run([sys.executable, '-IB', *args], env=env, cwd=self.base, capture_output=True, text=True)
        self.assertEqual(result.returncode, expected, result.stderr)
        if not expected and kind == 'client-connect':
            return (self.base/'push').read_text()

    def test_shared_cap_and_endpoint_identity(self):
        self.assertIn('ifconfig-push 10.93.0.7 ', self.hook('tcp'))
        self.assertIn('ifconfig-push 10.93.1.7 ', self.hook('udp'))
        self.hook('udp', peer='192.0.2.2', expected=1)
        self.hook('udp', 'client-disconnect', peer='192.0.2.2')
        self.hook('tcp', peer='192.0.2.3', expected=1)
        self.hook('tcp', 'client-disconnect')
        self.assertIn('ifconfig-push 10.93.1.2 ', self.hook('udp', peer='192.0.2.2'))
        self.assertEqual(self.db.execute('select proto,peer,port from leases order by peer').fetchall(),
                         [('udp', '192.0.2.1', 10101), ('udp', '192.0.2.2', 10101)])

    def test_restart_rebuilds_the_other_transport_with_original_expiry(self):
        self.hook('udp')
        self.hook('tcp')
        batch = (self.base/'batch').read_text()
        self.assertEqual(batch.count('quota name "u7" drop'), 4)
        self.hook('tcp', 'init')
        batch = (self.base/'batch').read_text()
        self.assertNotIn('10.93.0.7 ', batch)
        self.assertRegex(batch, r'10\.93\.1\.7 timeout 86[0-9]{3}s')
        self.assertEqual(batch.count('quota name "u7" drop'), 2)
        self.hook('tcp')
        self.hook('udp', 'init')
        self.assertEqual(self.db.execute('select proto from leases').fetchall(), [('tcp',)])
        self.assertRegex((self.base/'batch').read_text(), r'10\.93\.0\.7 timeout 86[0-9]{3}s')

    def test_rejected_connection_never_activates_or_consumes_a_slot(self):
        self.accounts(used=self.alice['limit'])
        self.hook('udp', expected=1)
        self.accounts(used=0)
        self.hook('other', expected=1)
        self.hook('tcp', peer='', expected=1)
        (self.base/'fail').touch()
        self.hook('udp', expected=1)
        self.assertEqual(self.db.execute('select * from leases').fetchall(), [])
        self.assertEqual(self.db.execute('select * from activated').fetchall(), [])
        (self.base/'fail').unlink()
        self.hook('tcp')
        self.hook('udp')
        self.assertEqual(self.db.execute('select n from activated').fetchall(), [('alice',)])

    def test_failed_connect_audit_rolls_back_activation_and_lease(self):
        self.hook('tcp', 'init')
        self.db.execute("CREATE TRIGGER reject BEFORE INSERT ON events WHEN NEW.op='connect' "
                        "BEGIN SELECT RAISE(ABORT, 'no writes'); END")
        self.hook('udp', expected=1)
        self.assertEqual(self.db.execute('select * from leases').fetchall(), [])
        self.assertEqual(self.db.execute('select * from activated').fetchall(), [])
        self.assertNotIn('10.93.1.7', (self.base/'batch').read_text())

    def test_racing_transports_share_one_slot(self):
        from concurrent.futures import ThreadPoolExecutor
        self.accounts(cap=1)
        self.hook('tcp', 'init')
        def attempt(proto):
            return sp.run([sys.executable, '-IB', 'access.py', proto, proto+'.push'],
                          env=dict(common_name='alice', username='alice', script_type='client-connect',
                                   trusted_ip='192.0.2.1', trusted_port='10101'),
                          cwd=self.base, capture_output=True, text=True)
        with ThreadPoolExecutor(2) as pool:
            results = list(pool.map(attempt, ('tcp', 'udp')))
        self.assertCountEqual([r.returncode for r in results], [0, 1])
        self.assertFalse(any(r.stderr for r in results))
        self.assertCountEqual(self.db.execute('select op from events').fetchall(), [('connect',), ('full',)])

    def test_verify_ip_rejects_the_other_transport_even_for_same_cn(self):
        self.hook('tcp')
        self.hook('udp')
        for proto, ip, allowed in [('tcp', '10.93.0.7', True), ('udp', '10.93.1.7', True),
                                   ('udp', '10.93.0.7', False), ('tcp', '10.93.1.7', False),
                                   ('udp', '10.93.1.8', False), ('bad', '10.93.0.7', False)]:
            with self.subTest(proto=proto, ip=ip):
                result = sp.run([sys.executable, '-IB', 'verify-ip', proto, 'add', ip, 'alice'],
                                cwd=self.base, capture_output=True)
                self.assertEqual(result.returncode, 0 if allowed else 1, result.stderr)

    def test_dns_selectors_apply_to_both_gateways_including_mask_15(self):
        self.hook('tcp')
        self.hook('udp')
        for mode, port in [('no', 15440), ('on', 5354)]:
            modes = dict.fromkeys(('ads','ir','cn','ru'), mode)
            (self.base/'auth/dnschoices.json').write_text(json.dumps(dict(modes=modes, users={})))
            self.hook('tcp', 'client-disconnect')
            self.hook('tcp')
            batch = (self.base/'batch').read_text().splitlines()
            for dev, net in [('tunorvix', '10.93.0'), ('tunorvixudp', '10.93.1')]:
                rules = [line for line in batch if 'iifname "'+dev+'"' in line and 'ip saddr '+net+'.7 ' in line]
                self.assertTrue(any('th dport 53 ' in line and f'dnat ip to {net}.1:{port}' in line for line in rules))
                self.assertTrue(any('ct status dnat' in line and f'th dport {port} jump accounts' in line for line in rules))


class Templates(unittest.TestCase):
    def test_independent_servers_and_management_sockets(self):
        guard = (ROOT/'setup/orvix-firewall.service').read_text()
        for proto, suffix, dev, net in [('tcp', '', 'tunorvix', '10.93.0'),
                                        ('udp', '-udp', 'tunorvixudp', '10.93.1')]:
            service = 'orvix-vpn'+suffix+'.service'
            unit = (ROOT/'setup'/service).read_text()
            conf = (ROOT/'setup'/('server'+suffix+'.conf.in')).read_text().splitlines()
            directory = 'orvix-management'+suffix
            self.assertIn(service, guard)
            self.assertIn('Requires=orvix-firewall.service', unit)
            self.assertIn('RuntimeDirectory='+directory+'\n', unit)
            self.assertIn('RuntimeDirectoryMode=0700', unit)
            self.assertIn('access.py init '+proto+'\n', unit)
            self.assertIn('--config /etc/orvix/server'+suffix+'.conf\n', unit)
            self.assertIn('management /run/'+directory+'/openvpn.sock unix', conf)
            self.assertIn('status /var/lib/orvix/logs/live'+suffix+'.csv 2', conf)
            self.assertIn('port @VPNPORT@', conf)
            self.assertIn('proto tcp4-server' if proto=='tcp' else 'proto udp4', conf)
            self.assertEqual('multihome' in conf, proto == 'udp')
            self.assertIn('dev '+dev, conf)
            self.assertIn('server '+net+'.0 255.255.255.0 nopool', conf)
            self.assertIn('push "dhcp-option DNS '+net+'.1"', conf)
            self.assertIn('learn-address "/opt/orvix/app/verify-ip '+proto+'"', conf)
            for kind in ('client-connect', 'client-disconnect', 'auth-user-pass-verify'):
                self.assertTrue(any(line.startswith(kind+' ') and 'access.py '+proto+'"' in line for line in conf))

    def test_dns_listener_and_firewall_isolation(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location('dnschoices', ROOT/'app/dnschoices.py')
        dns = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(dns)
        with tempfile.TemporaryDirectory() as work:
            dns.ROOT = Path(work)
            (dns.ROOT/'country.conf').write_text(''.join('local=/'+d+'/\n' for domains in dns.GROUPS.values() for d in domains.split()))
            for mask in range(16):
                config = dns.config(mask).splitlines()
                self.assertIn('bind-dynamic', config)
                self.assertIn('listen-address=10.93.0.1', config)
                self.assertIn('listen-address=10.93.1.1', config)
        fw = (ROOT/'app/firewall.nft.in').read_text()
        for dev, net in [('tunorvix', '10.93.0.0/24'), ('tunorvixudp', '10.93.1.0/24')]:
            self.assertIn(f'iifname "{dev}" ip saddr != {net} drop', fw)
            self.assertIn(f'oifname "{dev}" ip daddr != {net} drop', fw)
            self.assertIn(f'iifname "{dev}" oifname "@WAN@" ip saddr {net} masquerade', fw)
