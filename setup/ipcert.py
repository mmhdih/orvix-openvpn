# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mahdi Habibi and ORVIX contributors
"""Install and renew ORVIX's self-signed IPv4 server leaf, never a CA."""
import argparse
import fcntl
import ipaddress
import os
import re
import secrets
import shutil
import socket
import ssl
import subprocess as sp
import time
from pathlib import Path

ETC = Path('/etc/orvix')
STATE = Path('/var/lib/orvix')
WEB_GROUP = 'orvix-web'
SYSTEMCTL = '/usr/bin/systemctl'
RENEW_SECONDS = 30 * 86400
GENERATION = re.compile(r'leaf-[0-9a-f]{24}')


def usable(directory, ip):
    cert = directory/'fullchain.pem'
    try:
        ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(cert, directory/'key.pem', password='')
    except OSError:
        return False
    for args in (['x509', '-in', cert, '-noout', '-checkend', str(RENEW_SECONDS)],
                 ['verify', '-trusted', cert, '-purpose', 'sslserver', '-verify_ip', ip, cert]):
        if sp.run(['openssl', *args], stdout=sp.DEVNULL, stderr=sp.DEVNULL).returncode:
            return False
    return True


def publish(store, ip, init):
    # Keep the staging directory private until both PEMs have been checked.
    leaf = store/('leaf-' + secrets.token_hex(12))
    leaf.mkdir(mode=0o700)
    link = leaf/'current.new'
    try:
        cert, key = leaf/'fullchain.pem', leaf/'key.pem'
        sp.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
                '-nodes', '-sha256', '-days', '365', '-subj', '/CN='+ip, '-config', '/dev/null',
                '-addext', 'subjectAltName=IP:'+ip, '-addext', 'basicConstraints=critical,CA:FALSE',
                '-addext', 'keyUsage=critical,digitalSignature', '-addext', 'extendedKeyUsage=serverAuth',
                '-keyout', key, '-out', cert], check=True)
        if not usable(leaf, ip):
            raise RuntimeError('Generated TLS key or certificate failed verification')
        # Publish the retry marker with the pair, before any possible signal.
        if not init:
            (leaf/'pending').touch(mode=0o600)
        for path in (key, cert, leaf):
            shutil.chown(path, group=WEB_GROUP)
            path.chmod(0o750 if path == leaf else 0o640)
        link.symlink_to(leaf.name)
        link.replace(store/'current')
    except Exception:
        shutil.rmtree(leaf)
        raise


def reload_caddy(cert, ip, port):
    # With admin off and caddy run --config (no --resume), USR1 forces
    # a graceful reload even though the Caddyfile itself has not changed.
    sp.run([SYSTEMCTL, 'kill', '--kill-who=main', '--signal=SIGUSR1', 'orvix-https.service'], check=True)
    expected = ssl.PEM_cert_to_DER_cert(cert.read_text())
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_verify_locations(cafile=str(cert))
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(('127.0.0.1', port), timeout=2) as sock:
                with context.wrap_socket(sock, server_hostname=ip) as tls:
                    if tls.getpeercert(binary_form=True) == expected:
                        return
        except OSError:
            pass  # The previous certificate may still be live during reload.
        time.sleep(0.25)
    raise RuntimeError('Caddy did not serve the new IP certificate; reload remains pending')


def maintain(*, init=False):
    if (STATE/'mode').read_text().strip() != 'self-signed':
        if init:
            raise ValueError('Not in self-signed mode')
        return
    host, sep, port = (STATE/'authority').read_text().strip().partition(':')
    ip = str(ipaddress.IPv4Address(host))
    if sep and not (port.isascii() and port.isdecimal() and 1 <= int(port) <= 65535):
        raise ValueError('Invalid HTTPS port')
    store = ETC/'ip-tls'
    current = store/'current'
    if not init:
        directive = ['tls', str(current/'fullchain.pem'), str(current/'key.pem')]
        if not any(line.split() == directive for line in (ETC/'Caddyfile').read_text().splitlines()):
            raise ValueError('Caddyfile does not use the managed IP certificate')
    store.mkdir(mode=0o700, exist_ok=True)
    fd = os.open(store, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        shutil.chown(store, group=WEB_GROUP)
        store.chmod(0o750)
        if current.is_symlink():
            target = current.readlink()
            if not GENERATION.fullmatch(str(target)) or (store/target).is_symlink():
                raise ValueError('Unexpected IP certificate link')
        elif current.exists():
            raise ValueError('Expected a managed IP certificate link')
        if not usable(current, ip):
            if init and current.is_symlink():
                raise ValueError('Already initialized; run without --init to renew')
            publish(store, ip, init)
        pending = current/'pending'
        if pending.exists():
            if init:
                raise ValueError('Run without --init to finish the pending reload')
            reload_caddy(current/'fullchain.pem', ip, int(port or '443'))
            pending.unlink()
        live = store/current.readlink()
        for old in store.glob('leaf-*'):
            if old != live and GENERATION.fullmatch(old.name) and old.is_dir() and not old.is_symlink():
                shutil.rmtree(old)
    finally:
        os.close(fd)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(allow_abbrev=False, description=__doc__)
    parser.add_argument('--init', action='store_true', help='Provision before the first Caddy start')
    args = parser.parse_args()
    os.umask(0o077)
    maintain(init=args.init)