# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mahdi Habibi and ORVIX contributors
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'app'))
import vpn_sessions as vs


class DualTransport(unittest.TestCase):
    def test_outage_preserves_only_fresh_rows_and_targeted_controls(self):
        for healthy, other in [('tcp', 'udp'), ('udp', 'tcp')]:
            with self.subTest(healthy=healthy), tempfile.TemporaryDirectory() as temp:
                now = int(time.time())
                sources = {proto: Path(temp)/proto for proto in ('tcp', 'udp')}
                row = f'CLIENT_LIST,Ada,192.0.2.2:123,10.93.0.2,,10,11,start,{now},Ada,0,0'
                status = f'TIME,now,{now}\nHEADER,CLIENT_LIST,Common Name\n{row}\nEND\n'
                sources[healthy].write_text(status)
                sources[other].write_text(status.replace('END\n',''))
                self.assertIsNone(vs.sample(sources=sources)[0])
                rows, meta = vs.snapshot(sources=sources)
                self.assertEqual(meta['sessionState'], 'partial')
                self.assertEqual(meta['available'], healthy.upper())
                self.assertEqual([r[-1] for r in rows['Ada']], [healthy])
                target = vs.identity(rows['Ada'][0])
                calls = []
                def manage(proto, cmd, deadline):
                    if proto == other:
                        raise OSError('offline')
                    if cmd == 'status 2':
                        return [] if calls else [row.split(',')]
                    calls.append((proto,cmd))
                self.assertEqual(vs.disconnect('Ada',target,False,manage,set)['disconnect'],'confirmed')
                self.assertEqual(calls,[(healthy,'client-kill 0')])
                self.assertEqual(vs.disconnect('Ada','',True,manage,set)['disconnect'],'failed')

    def test_selected_kick_never_targets_the_other_daemon(self):
        rows = {proto: [['CLIENT_LIST','Ada','192.0.2.8:3077',f'10.93.{i}.2','','0','0','start','120','Ada','0']]
                for i, proto in enumerate(('tcp', 'udp'))}
        calls = []
        def manage(proto, cmd, deadline):
            if cmd == 'status 2':
                return rows[proto]
            calls.append((proto, cmd))
            rows[proto].clear()
        def leases():
            return {row[3] for group in rows.values() for row in group}
        selected = vs.identity([*rows['udp'][0], 'udp'])
        outcome = vs.disconnect('Ada', selected, False, manage, leases)
        self.assertEqual(outcome['disconnect'], 'confirmed')
        self.assertEqual(calls, [('udp', 'client-kill 0')])
        self.assertEqual(leases(), {'10.93.0.2'})
        outcome = vs.disconnect('Ada', '', True, manage, leases)
        self.assertEqual(outcome['disconnect'], 'confirmed')
        self.assertEqual(calls[-1], ('tcp', 'client-kill 0'))
        self.assertFalse(leases())

    def test_identical_ids_on_separate_daemons_do_not_collide(self):
        with tempfile.TemporaryDirectory() as temp:
            now = int(time.time())
            sources = {proto:Path(temp)/proto for proto in ('tcp','udp')}
            for i, path in enumerate(sources.values()):
                path.write_text(f'TIME,now,{now}\nHEADER,CLIENT_LIST,Common Name\n'
                                f'CLIENT_LIST,Ada,192.0.2.8:3077,10.93.{i}.2,,123,456,start,{now},Ada,0,0\nEND\n')
            rows, meta = vs.sample(sources=sources)
            self.assertEqual(meta['sessionState'], 'fresh')
            self.assertEqual(len(rows['Ada']), 2)
            self.assertEqual({r[-1] for r in rows['Ada']}, {'tcp','udp'})
            self.assertEqual(len({vs.identity(r) for r in rows['Ada']}), 2)
            sources['udp'].write_text('HEADER,CLIENT_LIST,Common Name\n')
            rows, meta = vs.sample(sources=sources)
            self.assertIsNone(rows)
            self.assertEqual(meta['sessionState'], 'invalid')
            sources['udp'].unlink()
            self.assertEqual(vs.sample(sources=sources)[1]['sessionState'], 'missing')
