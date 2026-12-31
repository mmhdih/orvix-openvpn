# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mahdi Habibi and ORVIX contributors
"""First installation on a dedicated Debian or Ubuntu VM. Run as root via install.sh."""
import argparse
import base64
import fcntl
import hashlib
import ipaddress
import json
import os
import platform
import pwd
import re
import secrets
import shutil
import socket
import ssl
import subprocess as sp
import sys
import tarfile
import tempfile
import time
from pathlib import Path as P

SRC = P(__file__).resolve().parent
sys.path.insert(0, str(SRC))
from plan import ACME_PORTS, DNS_PORTS, PANEL_DEFAULTS, VPN_DEFAULTS, choose, target, caddy, listener_port

APP = P('/opt/orvix')
ETC = P('/etc/orvix')
STATE = P('/var/lib/orvix')
DNS = P('/var/lib/orvix-dns')
HTTPS = P('/var/lib/orvix-https')
ROOT = HTTPS/'data/caddy/pki/authorities/local/root.crt'
IP_CERT = ETC/'ip-tls/current/fullchain.pem'
UNITS = P('/etc/systemd/system')
SYSCTL = P('/etc/sysctl.d/80-orvix.conf')
CLI = P('/usr/local/bin/orvix')
ARCH = {'x86_64':'amd64','aarch64':'arm64'}
DIGESTS = {'amd64':'5b8cb7faf8726a2028ad96a66e54e6e81e8f361bc6175e5d22bbd997cc5177fb',
           'arm64':'5e377cff994fc9362a6fcf695c53f226cfca3a3ef85bd3a3687cf252d6310165'}
DNS_UNITS = [f'orvix-dns@{i}.service' for i in range(16)]
NETWORK = ipaddress.ip_network('10.93.0.0/23')
TUNNELS = {'tunorvix': 'orvix-vpn', 'tunorvixudp': 'orvix-vpn-udp'}


def run(*cmd, **kwargs):
    return sp.run(cmd, check=True, **kwargs)


def out(*cmd):
    return sp.check_output(cmd,text=True).strip()


def must(test, why):
    if not test:
        raise SystemExit('STOP: '+why)


def write(path, text, mode=0o600, group=None):
    path.write_text(text)
    if group:
        shutil.chown(path,group=group)
    path.chmod(mode)


def free(port, kind=socket.SOCK_STREAM):
    try:
        with socket.socket(socket.AF_INET,kind) as s:
            s.bind(('0.0.0.0',port))
        if socket.has_ipv6 and P('/proc/net/if_inet6').exists():
            with socket.socket(socket.AF_INET6,kind) as s:
                s.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_V6ONLY,1)
                s.bind(('::',port))
    except OSError:
        return False
    return True


def require_ports(panel, vpn, mode=None):
    # Repeat checks after the prompt and package installation, before enabling services.
    for port in {panel, vpn, *ACME_PORTS.get(mode, ())} - {None}:
        must(free(port), f'TCP {port} is unavailable. No other service will be stopped.')
    if vpn is not None:
        must(free(vpn, socket.SOCK_DGRAM), f'OpenVPN needs UDP {vpn} as well as TCP. Choose a free port.')
    for port in DNS_PORTS:
        must(free(port) and free(port, socket.SOCK_DGRAM),
             f'ORVIX DNS needs TCP and UDP {port}. Use a dedicated VM.')


def tls_guidance(mode):
    if mode == 'provided':
        return 'External certificate: you must renew it, update both installed files and restart orvix-https.'
    if mode == 'private':
        return 'IP mode uses a private CA. A domain is recommended for public trust.'
    if mode == 'self-signed':
        return ('Self-signed IP certificate. No public trust. Verify the SHA-256 fingerprint over SSH '
                'before signing in and after automatic renewal. Use a domain for public trust.')
    methods = {80:'HTTP-01 on TCP 80', 443:'TLS-ALPN-01 on TCP 443'}
    challenges = ' or '.join(methods[p] for p in ACME_PORTS[mode])
    return ('Point A and any AAAA to this VM. For issuance and automatic renewal, keep public '
            + challenges + ' reachable. A custom panel port cannot replace an ACME port.')


def select_port(*, panel, other=None, interactive=True):
    label = 'HTTPS panel port' if panel else 'OpenVPN TCP + UDP port'
    defaults = PANEL_DEFAULTS if panel else VPN_DEFAULTS
    while True:
        default = next((p for p in defaults if p != other and free(p) and
                        (panel or free(p, socket.SOCK_DGRAM))), None)
        if not interactive:
            flag = '--panel-port' if panel else '--vpn-port'
            must(default, f'No free default for {label}. Specify {flag}.')
            return default
        hint = f' [{default}]' if default else ' (no free default)'
        value = input(label+hint+': ').strip()
        try:
            port = listener_port(value or default, panel=panel)
            if port == other:
                raise ValueError('HTTPS and OpenVPN must use different TCP ports.')
            if not free(port):
                raise ValueError(f'TCP {port} is unavailable. No other service will be stopped.')
            if not panel and not free(port, socket.SOCK_DGRAM):
                raise ValueError(f'UDP {port} is unavailable. Choose a free port for both TCP and UDP.')
            return port
        except ValueError as e:
            print(e)


def check():
    osinfo = platform.freedesktop_os_release()
    osid = osinfo.get('ID'); version = osinfo.get('VERSION_ID')
    print('ORVIX Community 0.1.0-alpha.3 |',osinfo.get('PRETTY_NAME'),platform.machine(),flush=True)
    must(version in {'debian':('12','13'),'ubuntu':('22.04','24.04','26.04')}.get(osid,()),
         'Use Debian 12/13 or Ubuntu 22.04/24.04/26.04. See README for tested releases.')
    must(platform.machine() in ARCH,'Requires amd64 or arm64.')
    must(P('/run/systemd/system').is_dir(),'A full systemd VM is required.')
    must(P('/dev/net/tun').is_char_device(), 'Enable TUN at the provider first.')
    with open('/dev/net/tun','rb+',buffering=0) as tun:
        fcntl.ioctl(tun,0x800454cf,bytearray(4))
    must(shutil.disk_usage('/').free>800*1024**2,'Need 800 MiB free.')
    must(shutil.which('ip'),'Install iproute2 first.')
    for path in [APP,ETC,STATE,DNS,HTTPS,CLI,SYSCTL,*UNITS.glob('orvix*')]:
        must(not os.path.lexists(path),f'{path} exists. No upgrades or overwrites. See docs/operations.md.')
    for name in ('orvix-web','orvix-dns'):
        for kind in ('passwd','group'):
            must(sp.run(['getent',kind,name],stdout=sp.DEVNULL).returncode==2,f'{name} already exists.')
    for interface in TUNNELS:
        must(not P('/sys/class/net',interface).exists(),f'{interface} exists.')
    def running():
        for f in P('/proc').glob('[0-9]*/comm'):
            try:
                if f.read_bytes().strip()==b'openvpn':return True
            except ProcessLookupError:continue
            except FileNotFoundError:continue
        return False
    must(not list(P('/etc/openvpn').rglob('*.conf')) and not running(),
         'OpenVPN configuration or process detected. Use a fresh VM; existing VPNs are not imported.')
    if shutil.which('nft'):
        must('table inet orvix' not in out('nft','list','tables'),'nftables name conflict.')
    if shutil.which('ufw'):
        status=sp.check_output(['ufw','status'],env=dict(os.environ,LC_ALL='C'),text=True)
        must('Status: inactive' in status,'Active UFW policy detected. Do not disable it. Use a dedicated VM.')
    for service in ('firewalld','docker','netfilter-persistent'):
        must(sp.run(['systemctl','is-active','--quiet',service]).returncode!=0,
             f'{service} is active. Do not disable your firewall; use a dedicated VM.')
    routes = json.loads(out('ip','-4','-j','route','show','table','all'))
    for route in routes:
        dst=route.get('dst','default')
        if dst not in ('default','0.0.0.0/0'):
            must(not ipaddress.ip_network(dst,strict=False).overlaps(NETWORK),f'Route overlaps {NETWORK}.')
    dev=json.loads(out('ip','-4','-j','route','get','1.1.1.1'))[0]['dev']
    must(re.fullmatch(r'[a-zA-Z0-9_.-]{1,15}',dev),'Unrecognized egress interface.')
    print('Egress:',dev)
    return dev


def dependencies():
    env=dict(os.environ,DEBIAN_FRONTEND='noninteractive')
    run('apt-get','-o','Acquire::Retries=3','update',env=env)
    run('apt-get','install','-y','--no-install-recommends','openvpn','openssl','nftables','dnsmasq-base',
        'python3-venv','python3-bcrypt','python3-cryptography','python3-openpyxl','qrencode','tzdata',
        'ca-certificates','curl','iproute2',env=env)
    must(re.match(r'OpenVPN 2\.[567]\.',out('openvpn','--version')),'Unsupported OpenVPN build.')
    must('table inet orvix' not in out('nft','list','tables'),'nftables name conflict.')
    arch=ARCH[platform.machine()]
    with tempfile.TemporaryDirectory() as work:
        f=P(work)/'download.tgz'
        run('curl','--proto','=https','--proto-redir','=https','--max-time','180','--retry','3','-fsSL',
            f'https://github.com/caddyserver/caddy/releases/download/v2.11.9/caddy_2.11.9_linux_{arch}.tar.gz','-o',f)
        must(hashlib.sha256(f.read_bytes()).hexdigest()==DIGESTS[arch],'Caddy digest mismatch.')
        with tarfile.open(f) as a:
            data=a.extractfile('caddy').read()
    APP.mkdir(mode=0o755)
    APP.chmod(0o755)
    (APP/'caddy').write_bytes(data);(APP/'caddy').chmod(0o755)
    run('python3','-I','-m','venv','--system-site-packages',APP/'venv')
    run(APP/'venv/bin/python','-I','-m','pip','--isolated','install','--disable-pip-version-check',
        '--only-binary=:all:','--require-hashes','-r',SRC.parent/'requirements.txt')
    run(APP/'venv/bin/python','-I','-c','import jdatetime,bcrypt,openpyxl; from cryptography.hazmat.primitives.twofactor.totp import TOTP')


def pki():
    def openssl(*args):
        run('openssl',*args,cwd=STATE,stdout=sp.DEVNULL)
    ec=['-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1','-nodes']
    openssl('req','-x509',*ec,'-days','3650','-keyout','ca.key','-out','ca.pem','-subj','/CN=ORVIX '+secrets.token_hex(10),
            '-addext','basicConstraints=critical,CA:TRUE,pathlen:0','-addext','keyUsage=critical,keyCertSign,cRLSign')
    openssl('req','-new',*ec,'-keyout','server.key','-out','server.req','-subj','/CN=orvix-server')
    ext='basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyAgreement\nextendedKeyUsage='
    write(STATE/'server.ext',ext+'serverAuth\n');write(STATE/'ext',ext+'clientAuth\n')
    openssl('x509','-req','-in','server.req','-CA','ca.pem','-CAkey','ca.key','-days','1095','-out','server.pem','-extfile','server.ext')
    openssl('verify','-purpose','sslserver','-CAfile','ca.pem','server.pem')
    run('openvpn','--genkey','secret',STATE/'control.key')
    import bcrypt
    passwd=secrets.token_urlsafe(21); totp=secrets.token_bytes(20)
    (STATE/'auth/panel.hash').write_bytes(bcrypt.hashpw(passwd.encode(),bcrypt.gensalt(12)))
    (STATE/'auth/totp.key').write_bytes(totp);(STATE/'auth/mh-key').write_bytes(secrets.token_bytes(32))
    write(STATE/'first-login','admin\n'+passwd+'\n'+base64.b32encode(totp).decode()+'\n')


def configure(dev,host,port,mode,vpn,provided):
    for user in ('orvix-web','orvix-dns'):
        run('useradd','--system','--user-group','--home-dir','/nonexistent','--no-create-home','--shell','/usr/sbin/nologin',user)
    ETC.mkdir();ETC.chmod(0o755)
    for d in (STATE,DNS):d.mkdir(mode=0o700)
    shutil.chown(DNS,group='orvix-dns');DNS.chmod(0o750)
    for name in ('auth','ccd','users','logs','temp'):(STATE/name).mkdir()
    for folder in ('app','setup'):
        p=APP/folder;p.mkdir()
        for item in (SRC.parent/folder).iterdir():
            if item.is_file():shutil.copyfile(item,p/item.name)
    for f in ['requirements.txt','LICENSE','NOTICE']:
        shutil.copyfile(SRC.parent/f,APP/f)
    (APP/'app/verify-ip').chmod(0o700);(APP/'app/orvix').chmod(0o700)
    CLI.parent.mkdir(parents=True,exist_ok=True)
    CLI.symlink_to(APP/'app/orvix')
    write(APP/'firewall',(SRC/'firewall').read_text(),0o700)
    write(ETC/'firewall.nft',(APP/'app/firewall.nft.in').read_text().replace('@WAN@',dev))
    run('nft','-c','-f',ETC/'firewall.nft')
    for filename in ('server.conf', 'server-udp.conf'):
        write(ETC/filename,(SRC/(filename+'.in')).read_text().replace('@VPNPORT@',str(vpn)))
    authority=host+('' if port==443 else ':'+str(port))
    write(STATE/'authority',authority);write(STATE/'endpoint',f'{host} {vpn}')
    write(STATE/'panel-path','/'+secrets.token_urlsafe(18));write(STATE/'accounts.json','{}')
    write(STATE/'mode',mode)
    if mode == 'self-signed':
        run('/usr/bin/python3','-IB',APP/'setup/ipcert.py','--init')
    if provided:
        (ETC/'tls').mkdir();shutil.chown(ETC/'tls',group='orvix-web');(ETC/'tls').chmod(0o750)
        for name in ('fullchain.pem','key.pem'):
            write(ETC/'tls'/name,(provided/name).read_text(),0o640,'orvix-web')
    write(ETC/'Caddyfile',caddy(host,port,mode),0o640,'orvix-web')
    pki()
    sys.path.insert(0,str(APP/'app'))
    import dnschoices as dc
    write(DNS/'country.conf',''.join(f'local=/{domain}/\n' for group in dc.GROUPS.values() for domain in group.split()))
    write(DNS/'list.txt','doubleclick.net\ngoogleadservices.com\ngooglesyndication.com\nadnxs.com\nscorecardresearch.com\n')
    run('python3','-IB',APP/'app/shield.py','init')
    # Files recreated by the controller must inherit the DNS group, not the proxy group.
    DNS.chmod(0o2750)
    shutil.chown(DNS/'servers.conf',group='orvix-dns')
    for i in range(16):
        conf=ETC/f'dns-{i}.conf';write(conf,dc.config(i),0o640,'orvix-dns')
        run('dnsmasq','--test','--conf-file='+str(conf),stderr=sp.PIPE)
    for unit in [*SRC.glob('orvix-*.service'),*SRC.glob('orvix-*.timer')]:
        write(UNITS/unit.name,unit.read_text(),0o644)
    previous=out('sysctl','-n','net.ipv4.ip_forward');write(STATE/'initial-forward',previous)
    run('systemctl','daemon-reload')
    require_ports(port,vpn,mode)
    run('systemctl','start','orvix-firewall')
    services = ['orvix-panel', *TUNNELS.values(), 'orvix-https']
    if mode == 'self-signed':
        services.append('orvix-ipcert.timer')
    run('systemctl','enable','--now',*services)
    time.sleep(3)
    services.extend(['orvix-firewall', *DNS_UNITS])
    states=out('systemctl','is-active',*services).splitlines()
    must(states==['active']*len(services),'Service startup incomplete. See systemctl --failed.')
    for interface, unit in TUNNELS.items():
        must(P('/sys/class/net',interface).exists(),f'OpenVPN interface unavailable. Check journalctl -u {unit}.')
    write(SYSCTL,'net.ipv4.ip_forward=1\n',0o644);run('sysctl','-p',SYSCTL)


def verify(timeout):
    import http.client
    host,sep,port=(STATE/'authority').read_text().partition(':');port=int(port or '443')
    url='https://'+(STATE/'authority').read_text()+'/vpn'+(STATE/'panel-path').read_text()
    mode=(STATE/'mode').read_text().strip()
    trust={'private': ROOT, 'self-signed': IP_CERT}.get(mode)
    end=time.monotonic()+timeout
    while True:
        try:
            ctx=ssl.create_default_context(cafile=str(trust) if trust else None)
            conn=http.client.HTTPSConnection(host,port,timeout=4,context=ctx)
            conn._create_connection=lambda *a,**kw:socket.create_connection(('127.0.0.1',port),4)
            conn.request('GET','/vpn'+(STATE/'panel-path').read_text())
            response=conn.getresponse()
            if response.status==200 and b'ORVIX' in response.read():break
        except (OSError,http.client.HTTPException):pass
        if time.monotonic()>=end:
            raise SystemExit(f'HTTPS NOT READY on TCP {port}. {tls_guidance(mode)} '
                             'See journalctl -u orvix-https. Run sudo /opt/orvix/check; do not reinstall.')
        time.sleep(3)
    print('HTTPS login verified locally:',url)
    if mode == 'self-signed':
        print(tls_guidance(mode))
        print('Public certificate (never copy key.pem):',IP_CERT)
        run('openssl','x509','-in',IP_CERT,'-noout','-fingerprint','-sha256','-enddate')
    elif mode == 'private':
        print('IP mode: PRIVATE CA, not public trust. Transfer ONLY this public root over authenticated SSH:',ROOT)
        run('openssl','x509','-in',ROOT,'-noout','-fingerprint','-sha256')
    print('Allow TCP for HTTPS, and both TCP and UDP for the VPN port at your provider. Use sudo orvix for terminal management.')
    if (STATE/'first-login').exists():
        print('Private terminal only: sudo orvix enroll')
        print('Lines: login, password, TOTP secret. Enroll the secret in your authenticator (SHA1 / 6 digits / 30s).')
        print('After saving securely and testing sign-in: sudo rm /var/lib/orvix/first-login')


def prompt_host():
    while True:
        value=input('Admin panel domain or IPv4 (also the initial VPN endpoint): ')
        try:
            host,ip=target(value)
            if not ip:
                socket.getaddrinfo(host,None,socket.AF_INET,socket.SOCK_STREAM)
            return host
        except (ValueError,OSError) as e:print('Check address and DNS:',e)


def arguments():
    parser = argparse.ArgumentParser(allow_abbrev=False, description='ORVIX Community installer for a dedicated VM.',
                                     epilog='Select distinct, free TCP ports. ORVIX DNS reserves 5354 and 15440-15454.')
    actions = parser.add_mutually_exclusive_group()
    actions.add_argument('--check', action='store_true', help='Check prerequisites and local ports without installing')
    actions.add_argument('--verify', action='store_true', help='Verify HTTPS on an installed system')
    parser.add_argument('--panel-port', metavar='PORT', help='HTTPS TCP port (1-65535 except 80, reserved and browser-blocked ports); skip its prompt')
    parser.add_argument('--vpn-port', metavar='PORT', help='OpenVPN TCP + UDP port (1-65535); skip its prompt')
    certs = parser.add_mutually_exclusive_group()
    certs.add_argument('--cert-dir', type=P, help='Trusted fullchain.pem and key.pem, managed externally')
    certs.add_argument('--ip-ca', action='store_true', help='For IPv4 use a private CA instead of a self-signed server certificate')
    args = parser.parse_args()
    if args.verify and (args.ip_ca or any(v is not None for v in (args.panel_port, args.vpn_port, args.cert_dir))):
        parser.error('--verify uses the installed configuration, not installation options.')
    try:
        if args.panel_port is not None:
            args.panel_port = listener_port(args.panel_port, panel=True)
        if args.vpn_port is not None:
            args.vpn_port = listener_port(args.vpn_port)
    except ValueError as e:
        parser.error(str(e))
    if args.panel_port is not None and args.panel_port == args.vpn_port:
        parser.error('HTTPS and OpenVPN must use different TCP ports.')
    return args


def main():
    os.umask(0o077)
    os.environ['PATH']='/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'
    args=arguments()
    must(os.geteuid()==0,'Root required.')
    if args.verify:return verify(10)
    if not args.check:
        lock=open('/run/orvix-install.lock','a');fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    dev=check()
    require_ports(args.panel_port,args.vpn_port)
    if not args.check:host=prompt_host()
    port=args.panel_port or select_port(panel=True,other=args.vpn_port,interactive=not args.check)
    vpn=args.vpn_port or select_port(panel=False,other=port,interactive=not args.check)
    available={p for p in {80,443,port,vpn} if free(p)}
    if args.check:
        must({port,vpn} <= available,'Selected ports are no longer available. Run the check again.')
        challenges=(available & {80,443}) - {vpn}
        require_ports(port,vpn)
        print(f'HTTPS panel: TCP {port} | OpenVPN: TCP + UDP {vpn} | Locally available ACME ports:',sorted(challenges))
        if not challenges:print('No public ACME port available. Use --cert-dir or an IP.')
        return
    try:
        host,port,mode=choose(host,available,bool(args.cert_dir),panel_port=port,vpn_port=vpn)
    except ValueError as e:raise SystemExit('STOP: '+str(e))
    if args.ip_ca:
        must(mode == 'self-signed', '--ip-ca requires an IPv4 address, not a domain.')
        mode = 'private'
    if args.cert_dir:
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(args.cert_dir/'fullchain.pem',args.cert_dir/'key.pem',password='')
        run('openssl','x509','-in',args.cert_dir/'fullchain.pem','-noout','-checkend','3600')
    print(f'Admin: HTTPS {host}:{port} ({mode}) | OpenVPN: TCP + UDP {vpn} | pools: {NETWORK}')
    print(tls_guidance(mode))
    print('Dedicated VM only. Installs packages, creates local keys, enables forwarding and ORVIX services.')
    print('Does not open cloud firewall ports. Take a VM snapshot before continuing.')
    must(input('Install on this dedicated VM? [y/N] ').lower() in ('y','yes'),'Cancelled.')
    require_ports(port,vpn,mode)
    dependencies()
    write(APP/'check','#!/bin/sh\nexec /usr/bin/python3 -IB /opt/orvix/setup/install.py --verify\n',0o700)
    configure(dev,host,port,mode,vpn,args.cert_dir)
    verify(150)


if __name__=='__main__':
    main()
