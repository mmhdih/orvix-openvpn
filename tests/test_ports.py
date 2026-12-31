# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mahdi Habibi and ORVIX contributors
"""Exercise the installer dialogue without touching real services or public ports."""
import io
import os
import socket
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'setup'))
import install


class PortDialogue(unittest.TestCase):
    def run_cli(self, argv=(), answers=(), busy=(), after_confirmation=()):
        self.output = io.StringIO()
        self.prompts = []
        responses = iter(answers)

        def reply(prompt):
            nonlocal busy
            self.prompts.append(prompt)
            if '[y/N]' in prompt:
                busy = set(busy).union(after_confirmation)
            return next(responses)

        def available(port, kind=socket.SOCK_STREAM):
            return port not in busy and (port, kind) not in busy

        old_mask = os.umask(0o077)
        try:
            with (patch.object(sys, 'argv', ['install.py', *argv]), patch.dict(os.environ),
                  patch('os.geteuid', return_value=0), patch('builtins.open'), patch('fcntl.flock'),
                  patch('builtins.input', reply), patch('socket.getaddrinfo', return_value=[]),
                  patch.object(install, 'check', return_value='ens3'),
                  patch.object(install, 'free', side_effect=available), patch.object(install, 'write'),
                  patch.object(install, 'dependencies') as deps,
                  patch.object(install, 'configure') as configure, patch.object(install, 'verify'),
                  redirect_stdout(self.output), redirect_stderr(self.output)):
                self.dependencies = deps
                self.configure = configure
                install.main()
        finally:
            os.umask(old_mask)

    def test_default_order_and_fallbacks(self):
        self.run_cli(answers=['Panel.Example.org', '', '', 'y'])
        self.assertEqual(len(self.prompts), 4)
        for expected, prompt in zip(('domain or IPv4', 'HTTPS panel port [443]',
                                     'OpenVPN TCP + UDP port [1194]', '[y/N]'), self.prompts):
            self.assertIn(expected, prompt)
        self.configure.assert_called_once_with('ens3', 'panel.example.org', 443, 'auto', 1194, None)
        self.run_cli(answers=['192.0.2.10', '', '', 'yes'], busy={443, 8443, 1194, 1195})
        self.configure.assert_called_once_with('ens3', '192.0.2.10', 9443, 'self-signed', 21194, None)

    def test_local_ca_is_opt_in_and_not_for_domains(self):
        self.run_cli(['--ip-ca'], ['192.0.2.10', '', '', 'yes'])
        self.configure.assert_called_once_with('ens3', '192.0.2.10', 443, 'private', 1194, None)
        with self.assertRaisesRegex(SystemExit, 'IPv4'):
            self.run_cli(['--ip-ca'], ['panel.example.org', '', ''])
        self.dependencies.assert_not_called()

    def test_custom_flags_skip_only_their_own_questions(self):
        self.run_cli(['--panel-port', '22000', '--vpn-port=22222'], ['panel.example.org', 'y'])
        self.assertEqual(len(self.prompts), 2)
        self.configure.assert_called_once_with('ens3', 'panel.example.org', 22000, 'auto', 22222, None)
        self.run_cli(['--vpn-port', '443'], ['panel.example.org', '', 'y'])
        self.assertIn('HTTPS panel port [8443]', self.prompts[1])
        self.configure.assert_called_once_with('ens3', 'panel.example.org', 8443, 'http', 443, None)
        self.run_cli(['--panel-port', '1194'], ['panel.example.org', '', 'y'], busy={80})
        self.assertIn('OpenVPN TCP + UDP port [1195]', self.prompts[1])
        self.configure.assert_called_once_with('ens3', 'panel.example.org', 1194, 'tls-alpn', 1195, None)

    def test_interactive_retries_and_no_silent_substitution(self):
        self.run_cli(answers=['panel.example.org', '0', '5354', '80', '22444', '24444',
                              '24444', '65536', '15454', '22444', '23000', 'y'], busy={22444})
        self.configure.assert_called_once_with('ens3', 'panel.example.org', 24444, 'auto', 23000, None)
        with self.assertRaisesRegex(SystemExit, 'Cancelled'):
            self.run_cli(answers=['192.0.2.10', '24999', '23456', ''])
        self.dependencies.assert_not_called()

    def test_check_reports_custom_tcp_ports_without_prompt_or_installation(self):
        self.run_cli(['--check', '--panel-port', '24567', '--vpn-port', '80'],
                     busy={1194, 1195, 21194, 8443, 9443, 10443})
        self.assertEqual(self.prompts, [])
        self.assertIn('HTTPS panel: TCP 24567 | OpenVPN: TCP + UDP 80', self.output.getvalue())
        self.assertIn('[443]', self.output.getvalue())
        self.dependencies.assert_not_called()

    def test_udp_conflict_at_selection_and_confirmation(self):
        conflict = (1194, socket.SOCK_DGRAM)
        self.run_cli(['--check'], busy={conflict})
        self.assertIn('TCP + UDP 1195', self.output.getvalue())
        with self.assertRaisesRegex(SystemExit, 'UDP 1194'):
            self.run_cli(['--check', '--vpn-port', '1194'], busy={conflict})
        with self.assertRaisesRegex(SystemExit, 'UDP 1194'):
            self.run_cli(answers=['panel.example.org', '', '', 'y'], after_confirmation={conflict})
        self.dependencies.assert_not_called()

    def test_invalid_flags_fail_without_prompt_or_installation(self):
        for flag in ('--panel-port', '--vpn-port'):
            for value in ('0', '-1', '65536', '1_194', '۲۲۲۲', '+20', '5e3', '5354', '15440', '22444'):
                with self.subTest(flag=flag, value=value), self.assertRaises(SystemExit):
                    self.run_cli(['--check', flag, value], busy={22444})
                self.assertEqual(self.prompts, [])
                self.dependencies.assert_not_called()
        for args in (['--panel-port', '80'], ['--panel-port', '443', '--vpn-port', '443']):
            with self.assertRaises(SystemExit):self.run_cli(args)
            self.assertEqual(self.prompts, [])
            self.dependencies.assert_not_called()

    def test_reserved_dns_listeners_are_checked_for_tcp_and_udp(self):
        for conflict in [(5354, socket.SOCK_DGRAM), (15448, socket.SOCK_STREAM)]:
            with self.assertRaisesRegex(SystemExit, str(conflict[0])):
                self.run_cli(['--check'], busy={conflict})
            self.dependencies.assert_not_called()

    def test_no_install_on_late_conflict_or_missing_validation_path(self):
        for late in (80, 443, 23456, 1194, 5354):
            with self.assertRaisesRegex(SystemExit, str(late)):
                self.run_cli(answers=['panel.example.org', '23456', '', 'y'], after_confirmation={late})
            self.dependencies.assert_not_called()
        with self.assertRaisesRegex(SystemExit, '--cert-dir'):
            self.run_cli(['--vpn-port', '443'], ['panel.example.org', '23456'], busy={80})
        self.dependencies.assert_not_called()

    def test_shows_actual_public_challenges_for_renewal(self):
        for busy, expected, disabled in [({80}, 'TLS-ALPN-01 on TCP 443', 'HTTP-01'),
                                         ({443}, 'HTTP-01 on TCP 80', 'TLS-ALPN-01')]:
            self.run_cli(answers=['panel.example.org', '23456', '', 'y'], busy=busy)
            output = self.output.getvalue()
            self.assertIn(expected, output)
            self.assertIn('renewal', output)
            self.assertNotIn(disabled, output)
