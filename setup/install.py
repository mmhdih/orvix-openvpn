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
from plan import choose, target, caddy

APP = P('/opt/orvix')
ETC = P('/etc/orvix')
STATE = P('/var/lib/orvix')
DNS = P('/var/lib/orvix-dns')
HTTPS = P('/var/lib/orvix-https')
ROOT = HTTPS/'data/caddy/pki/authorities/local/root.crt'
UNITS = P('/etc/systemd/system')
SYSCTL = P('/etc/sysctl.d/80-orvix.conf')
CLI = P('/usr/local/bin/orvix')
ARCH = {'x86_64':'amd64','aarch64':'arm64'}
DIGESTS = {'amd64':'5b8cb7faf8726a2028ad96a66e54e6e81e8f361bc6175e5d22bbd997cc5177fb',
           'arm64':'5e377cff994fc9362a6fcf695c53f226cfca3a3ef85bd3a3687cf252d6310165'}
DNS_UNITS = [f'orvix-dns@{i}.service' for i in range(16)]
NETWORK = ipaddress.ip_network('10.93.0.0/24')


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


def free(port):
    try:
        with socket.socket() as s:
            s.bind(('0.0.0.0',port))
        if socket.has_ipv6 and P('/proc/net/if_inet6').exists():
            with socket.socket(socket.AF_INET6) as s:
                s.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_V6ONLY,1)
                s.bind(('::',port))
    except OSError:
        return False
    return True


def check():
    osinfo = platform.freedesktop_os_release()
    osid = osinfo.get('ID'); version = osinfo.get('VERSION_ID')
    print('ORVIX Community |',osinfo.get('PRETTY_NAME'),platform.machine(),flush=True)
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
    must(not P('/sys/class/net/tunorvix').exists(),'tunorvix exists.')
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
    ports={p for p in (80,443,8443,9443,10443) if free(p)}
    vpn=next((p for p in (1194,1195,21194) if free(p)),None)
    must(vpn,'No free VPN TCP port.')
    print('Egress:',dev,'| VPN: TCP',vpn,'| Locally available web ports:',sorted(ports))
    return dev,ports,vpn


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
    write(ETC/'server.conf',(SRC/'server.conf.in').read_text().replace('@VPNPORT@',str(vpn)))
    authority=host+('' if port==443 else ':'+str(port))
    write(STATE/'authority',authority);write(STATE/'endpoint',f'{host} {vpn}')
    write(STATE/'panel-path','/'+secrets.token_urlsafe(18));write(STATE/'accounts.json','{}')
    write(STATE/'mode',mode)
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
    run('systemctl','start','orvix-firewall')
    run('systemctl','enable','--now','orvix-panel','orvix-vpn','orvix-https')
    time.sleep(3)
    states=out('systemctl','is-active','orvix-firewall','orvix-panel','orvix-vpn','orvix-https',*DNS_UNITS).splitlines()
    must(states==['active']*(4+len(DNS_UNITS)),'Service startup incomplete. See systemctl --failed.')
    must(P('/sys/class/net/tunorvix').exists(),'OpenVPN interface unavailable. Check journalctl -u orvix-vpn.')
    write(SYSCTL,'net.ipv4.ip_forward=1\n',0o644);run('sysctl','-p',SYSCTL)


def verify(timeout):
    import http.client
    host,sep,port=(STATE/'authority').read_text().partition(':');port=int(port or '443')
    url='https://'+(STATE/'authority').read_text()+'/vpn'+(STATE/'panel-path').read_text()
    private=(STATE/'mode').read_text()=='private'
    end=time.monotonic()+timeout
    while True:
        try:
            ctx=ssl.create_default_context(cafile=str(ROOT) if private else None)
            conn=http.client.HTTPSConnection(host,port,timeout=4,context=ctx)
            conn._create_connection=lambda *a,**kw:socket.create_connection(('127.0.0.1',port),4)
            conn.request('GET','/vpn'+(STATE/'panel-path').read_text())
            response=conn.getresponse()
            if response.status==200 and b'ORVIX' in response.read():break
        except (OSError,http.client.HTTPException):pass
        if time.monotonic()>=end:
            raise SystemExit('HTTPS NOT READY. Check A/AAAA and public 80/443, then journalctl -u orvix-https. Caddy keeps retrying ACME. Run sudo /opt/orvix/check; do not reinstall.')
        time.sleep(3)
    print('HTTPS login verified locally:',url)
    if private:
        print('IP mode: PRIVATE CA, not public trust. Transfer ONLY this public root over authenticated SSH:',ROOT)
        run('openssl','x509','-in',ROOT,'-noout','-fingerprint','-sha256')
    print('Open the HTTPS and VPN TCP ports at the provider. Use sudo orvix for terminal management.')
    if (STATE/'first-login').exists():
        print('Private terminal only: sudo orvix enroll')
        print('Lines: login, password, TOTP secret. Enroll the secret in your authenticator (SHA1 / 6 digits / 30s).')
        print('After saving securely and testing sign-in: sudo rm /var/lib/orvix/first-login')


def main():
    os.umask(0o077)
    os.environ['PATH']='/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'
    must(os.geteuid()==0,'Root required.')
    args=argparse.ArgumentParser()
    args.add_argument('--check',action='store_true');args.add_argument('--verify',action='store_true')
    args.add_argument('--cert-dir',type=P,help='Trusted fullchain.pem and key.pem, managed externally')
    args=args.parse_args()
    if args.verify:return verify(10)
    if not args.check:
        lock=open('/run/orvix-install.lock','a');fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    dev,ports,vpn=check()
    if args.check:return
    while True:
        value=input('Admin panel domain or IPv4 (also the initial VPN endpoint): ')
        try:
            host,ip=target(value)
            try:host,port,mode=choose(value,ports,bool(args.cert_dir))
            except ValueError as e:raise SystemExit(str(e))
            if not ip:
                socket.getaddrinfo(host,443,socket.AF_INET,socket.SOCK_STREAM)
            break
        except (ValueError,OSError) as e:print('Check address and DNS:',e)
    if args.cert_dir:
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(args.cert_dir/'fullchain.pem',args.cert_dir/'key.pem',password='')
        run('openssl','x509','-in',args.cert_dir/'fullchain.pem','-noout','-checkend','3600')
    print(f'Admin: HTTPS {host}:{port} ({mode}) | OpenVPN: TCP {vpn} | pool: {NETWORK}')
    if mode=='private':print('IP mode uses a private CA. A domain is recommended for public trust.')
    if mode in ('auto','http','tls-alpn'):print('Point A and any AAAA to this machine. ACME uses public TCP 80 and/or 443, not arbitrary ports.')
    print('Dedicated VM only. Installs packages, creates local keys, enables forwarding and ORVIX services.')
    print('Does not open cloud firewall ports. Take a VM snapshot before continuing.')
    must(input('Install on this dedicated VM? [y/N] ').lower() in ('y','yes'),'Cancelled.')
    dependencies()
    write(APP/'check','#!/bin/sh\nexec /usr/bin/python3 -IB /opt/orvix/setup/install.py --verify\n',0o700)
    configure(dev,host,port,mode,vpn,args.cert_dir)
    verify(150)


if __name__=='__main__':
    main()
