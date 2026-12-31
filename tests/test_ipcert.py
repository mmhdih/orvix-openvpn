# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mahdi Habibi and ORVIX contributors
"""Use real OpenSSL, temporary state and no host service manager."""
import os
import socket
import ssl
import stat
import subprocess as sp
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'setup'))
import ipcert


class IPCertificate(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.state = Path(work.name) / 'state'
        self.etc = Path(work.name) / 'etc'
        self.state.mkdir()
        self.etc.mkdir()
        self.ip = '192.0.2.10'
        (self.state/'authority').write_text(self.ip)
        (self.state/'mode').write_text('self-signed\n')
        self.store = self.etc/'ip-tls'
        self.current = self.store/'current'
        self.cert = self.current/'fullchain.pem'
        self.key = self.current/'key.pem'
        (self.etc/'Caddyfile').write_text(f'    tls {self.cert} {self.key}\n')
        for name, value in [('STATE', self.state), ('ETC', self.etc), ('WEB_GROUP', os.getgid()),
                            ('SYSTEMCTL', '/bin/false')]:
            change = patch.object(ipcert, name, value)
            change.start()
            self.addCleanup(change.stop)

    def test_init_creates_a_single_ip_server_leaf_and_matched_private_key(self):
        ipcert.maintain(init=True)
        self.assertTrue(self.current.is_symlink())
        self.assertEqual(self.cert.read_text().count('BEGIN CERTIFICATE'), 1)
        ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(self.cert, self.key)
        info = sp.check_output(['openssl', 'x509', '-in', self.cert, '-text', '-noout'], text=True)
        for field in ('IP Address:192.0.2.10', 'CA:FALSE', 'TLS Web Server Authentication'):
            self.assertIn(field, info)
        self.assertNotIn('Certificate Sign', info)
        self.assertNotIn('Client Authentication', info)
        for path in (self.store, self.current, self.cert, self.key):
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o750 if path.is_dir() else 0o640)
            self.assertEqual(path.stat().st_gid, os.getgid())
            self.assertEqual(path.stat().st_uid, os.geteuid())

    def test_timer_ignores_all_other_modes_even_with_a_raw_ip(self):
        for mode in ('auto', 'http', 'tls-alpn', 'provided', 'private', ''):
            with self.subTest(mode=mode):
                (self.state/'mode').write_text(mode)
                ipcert.maintain()
                self.assertFalse(self.store.exists())
        with self.assertRaises(ValueError):
            ipcert.maintain(init=True)

    def test_rejects_invalid_authority_or_mismatched_caddyfile_before_writing(self):
        for authority in ('example.org', '::1', '192.0.2.10:', '192.0.2.10:0',
                          '192.0.2.10:65536', '192.0.2.10:44:3', '192.0.2.10/path'):
            with self.subTest(authority=authority), self.assertRaises(ValueError):
                (self.state/'authority').write_text(authority)
                ipcert.maintain(init=True)
        (self.state/'authority').write_text(self.ip)
        (self.etc/'Caddyfile').write_text('tls internal')
        with self.assertRaises(ValueError):
            ipcert.maintain()
        self.assertFalse(self.store.exists())

    def test_no_regeneration_or_reload_when_more_than_thirty_days_remain(self):
        (self.state/'authority').write_text('192.0.2.10:8443\n')
        ipcert.maintain(init=True)
        self.shorten(31)
        before = self.cert.read_bytes(), self.key.read_bytes()
        ipcert.maintain()
        self.assertEqual((self.cert.read_bytes(), self.key.read_bytes()), before)

    def shorten(self, days):
        self.cert.write_bytes(sp.check_output(['openssl', 'x509', '-in', self.cert,
                                               '-signkey', self.key, '-days', str(days)]))

    def test_generation_failure_leaves_old_pair_in_place(self):
        ipcert.maintain(init=True)
        self.shorten(10)
        old = self.current.readlink(), self.cert.read_bytes(), self.key.read_bytes()
        (self.etc/'openssl').symlink_to('/bin/false')
        with patch.dict(os.environ, PATH=str(self.etc)), self.assertRaises(sp.CalledProcessError):
            ipcert.maintain()
        self.assertEqual((self.current.readlink(), self.cert.read_bytes(), self.key.read_bytes()), old)
        self.assertEqual(list(self.store.glob('leaf-*')), [self.current.resolve()])

    def test_renewal_retries_failed_signal_and_verifies_the_same_new_leaf(self):
        with socket.create_server(('127.0.0.1', 0)) as listener:
            listener.settimeout(5)
            (self.state/'authority').write_text(f'{self.ip}:{listener.getsockname()[1]}')
            ipcert.maintain(init=True)
            self.shorten(30)
            old = self.current.resolve()
            with self.assertRaises(sp.CalledProcessError) as result:
                ipcert.maintain()
            self.assertEqual(result.exception.cmd[1:], ['kill', '--kill-who=main', '--signal=SIGUSR1',
                                                      'orvix-https.service'])
            self.assertNotEqual(self.current.resolve(), old)
            new = self.cert.read_bytes(), self.key.read_bytes()
            self.assertNotEqual(new[0], (old/'fullchain.pem').read_bytes())
            self.assertNotEqual(new[1], (old/'key.pem').read_bytes())

            # A client that trusted only the old self-signed leaf must re-pin.
            verify = sp.run(['openssl', 'verify', '-trusted', old/'fullchain.pem',
                             '-verify_ip', self.ip, self.cert], capture_output=True)
            self.assertNotEqual(verify.returncode, 0)

            def serve(directory):
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                context.load_cert_chain(directory/'fullchain.pem', directory/'key.pem')
                with listener.accept()[0] as client:
                    client.settimeout(5)
                    context.wrap_socket(client, server_side=True).close()

            def graceful_reload():
                # A successful signal is not confirmation that Caddy reloaded.
                with self.assertRaises(ssl.SSLError):
                    serve(old)
                serve(self.current)

            with patch.object(ipcert, 'SYSTEMCTL', '/bin/true'), ThreadPoolExecutor(1) as pool:
                served = pool.submit(graceful_reload)
                ipcert.maintain()
                served.result()
        self.assertFalse(old.exists())
        ipcert.maintain()  # No further signal or probe: listener closed, systemctl would fail.
        self.assertEqual((self.cert.read_bytes(), self.key.read_bytes()), new)

    def test_changed_ip_renews_even_if_not_near_expiry(self):
        ipcert.maintain(init=True)
        before = self.cert.read_bytes()
        (self.state/'authority').write_text('192.0.2.20:9443')
        with self.assertRaises(sp.CalledProcessError):  # systemctl is deliberately unavailable
            ipcert.maintain()
        self.assertNotEqual(self.cert.read_bytes(), before)
        sp.run(['openssl', 'verify', '-trusted', self.cert, '-verify_ip', '192.0.2.20', self.cert],
               check=True, capture_output=True)

    def test_does_not_delete_or_replace_unmanaged_state(self):
        ipcert.maintain(init=True)
        leaf = self.current.resolve()
        backup = self.store/'leaf-backup'
        backup.mkdir()
        (backup/'notes').write_text('unmanaged')
        ipcert.maintain()
        self.assertTrue((backup/'notes').is_file())
        self.current.unlink()
        self.current.symlink_to(backup)
        with self.assertRaises(ValueError):
            ipcert.maintain()
        self.assertTrue(leaf.exists())
