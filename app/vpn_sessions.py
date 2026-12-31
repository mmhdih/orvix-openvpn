# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mahdi Habibi and ORVIX contributors
"""Combine OpenVPN status-v2 files without conflating daemon-local client IDs."""
import csv
import os
import time
from pathlib import Path

SOURCES = {'tcp': Path('logs/live.csv'), 'udp': Path('logs/live-udp.csv')}
SOCKETS = {'tcp': '/run/orvix-management/openvpn.sock',
           'udp': '/run/orvix-management-udp/openvpn.sock'}
MAX_AGE = 15


def identity(row):
    # A restarted daemon can recycle client IDs, including within one second.
    return ':'.join((row[-1], row[10], row[8], row[3], row[2]))


def sample(barrier=0, *, sources=SOURCES):
    stamp = None
    sessions = {}

    def result(state):
        age = max(0, int(time.time() - stamp)) if stamp is not None else None
        meta = dict(sessionState=state, sessionAge=age, sessionAt=stamp, sessionMaxAge=MAX_AGE)
        return (sessions if state == 'fresh' else None), meta

    try:
        for proto, path in sources.items():
            with path.open() as stream:
                before = os.fstat(stream.fileno())
                lines = stream.read().splitlines()
                after = os.fstat(stream.fileno())
            now = time.time()
            if before.st_mtime_ns != after.st_mtime_ns or before.st_size != after.st_size:
                return result('invalid')
            if not lines or lines[-1] != 'END' or after.st_mtime > now:
                return result('invalid')
            header = False
            epoch = None
            for row in csv.reader(lines, strict=True):
                if not row:
                    continue
                if row[:2] == ['HEADER', 'CLIENT_LIST']:
                    header = True
                if row[0] == 'TIME':
                    epoch = int(row[2])
                if row[0] == 'CLIENT_LIST':
                    if len(row) <= 10 or not all(row[i].isdigit() for i in (5, 6, 8, 10)):
                        return result('invalid')
                    sessions.setdefault(row[1], []).append([*row, proto])
            if not header or not epoch or epoch > now:
                return result('invalid')
            stamp = min(epoch, after.st_mtime, stamp if stamp is not None else now)
            if now - stamp > MAX_AGE or after.st_mtime <= barrier:
                return result('stale')
        return result('fresh')
    except OSError:
        return result('missing')
    except (ValueError, IndexError, csv.Error):
        return result('invalid')


def snapshot(barrier=0, *, sources=SOURCES):
    """Keep partial rows for the admin list, never for account-wide totals."""
    rows, meta = sample(barrier, sources=sources)
    if rows is None and len(sources) == 2:
        for proto, path in sources.items():
            subset, info = sample(barrier, sources={proto: path})
            if subset is not None:
                return subset, dict(info, sessionState='partial', available=proto.upper())
    return rows, meta


def disconnect(name, which, drain, manage, leased_ips):
    """An acknowledgement alone does not confirm a disconnect or release."""
    deadline = time.monotonic() + 2.5
    result = dict(disconnect='failed', matched=0, sent=0, access='unchanged')

    protocols = SOCKETS.keys()
    if which and not drain:
        selected = which.partition(':')[0]
        if selected not in SOCKETS:
            return result
        protocols = (selected,)

    def current():
        rows = [row + [proto] for proto in protocols
                for row in manage(proto, 'status 2', deadline) if row[1] == name]
        return {identity(row): row for row in rows}

    try:
        targets = {key: row for key, row in current().items() if not which or key == which}
        result['matched'] = len(targets)
        addresses = {r[3] for r in targets.values()}
        for row in targets.values():
            manage(row[-1], 'client-kill ' + str(int(row[10])), deadline)
            result['sent'] += 1
        result['disconnect'] = 'pending'
        while True:
            live = current()
            leases = leased_ips()
            remaining = (live or leases) if drain else (targets.keys() & live.keys() or addresses & leases)
            if not remaining:
                result['disconnect'] = 'confirmed'
                break
            if time.monotonic() + .1 >= deadline:
                break
            time.sleep(.1)
    except (OSError, ValueError, IndexError, csv.Error):
        if result['sent'] < result['matched']:
            result['disconnect'] = 'failed'
    return result
