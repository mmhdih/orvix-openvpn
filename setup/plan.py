# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mahdi Habibi and ORVIX contributors
"""Validate operator input and build a Caddy site. Pure functions, no host changes."""
import ipaddress
import re

PANEL_DEFAULTS = (443, 8443, 9443, 10443)
VPN_DEFAULTS = (1194, 1195, 21194)
DNS_PORTS = (5354, *range(15440, 15455))
# HTTPS may pass a socket test and still be unusable in a browser.
# https://fetch.spec.whatwg.org/#port-blocking
BROWSER_BLOCKED = frozenset({
    1, 7, 9, 11, 13, 15, 17, 19, 20, 21, 22, 23, 25, 37, 42, 43, 53, 69, 77, 79, 87, 95,
    101, 102, 103, 104, 109, 110, 111, 113, 115, 117, 119, 123, 135, 137, 139, 143, 161, 179,
    389, 427, 465, 512, 513, 514, 515, 526, 530, 531, 532, 540, 548, 554, 556, 563, 587, 601,
    636, 989, 990, 993, 995, 1719, 1720, 1723, 2049, 3659, 4045, 4190, 5060, 5061, 6000, 6566,
    6665, 6666, 6667, 6668, 6669, 6679, 6697, 10080,
})
ACME_PORTS = {'auto': (80, 443), 'tls-alpn': (443,), 'http': (80,)}


def target(value):
    host = value.strip().lower().removesuffix('.')
    try:
        ip = ipaddress.IPv4Address(host)
    except ValueError:
        if (len(host) > 253 or not re.fullmatch(
                r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}', host)
                or host.endswith(('.local', '.localhost', '.internal', '.invalid', '.test', '.onion'))):
            raise ValueError('Enter an ASCII domain or IPv4 only, without protocol, port or path.')
        return host, False
    if ip.is_unspecified or ip.is_loopback or ip.is_multicast or ip.is_reserved or ip.is_link_local:
        raise ValueError('Enter a reachable IPv4 address.')
    return str(ip), True


def listener_port(value, *, panel=False):
    if not re.fullmatch(r'[0-9]{1,5}', str(value)) or not 1 <= int(value) <= 65535:
        raise ValueError('Enter a decimal TCP port from 1 to 65535.')
    port = int(value)
    if port in DNS_PORTS:
        raise ValueError(f'Port {port} is reserved for ORVIX DNS.')
    if panel and port == 80:
        raise ValueError('TCP 80 is the HTTP port, not an HTTPS panel port.')
    if panel and port in BROWSER_BLOCKED:
        raise ValueError(f'Browsers block HTTPS on TCP {port}. Choose a different panel port.')
    return port


def choose(value, free, external=False, *, panel_port=None, vpn_port=None):
    host, ip = target(value)
    if vpn_port is not None:
        vpn_port = listener_port(vpn_port)
        if vpn_port not in free:
            raise ValueError(f'OpenVPN TCP port {vpn_port} is unavailable.')
    available = free - {vpn_port}
    if panel_port is None:
        port = next((p for p in PANEL_DEFAULTS if p in available), None)
    else:
        port = listener_port(panel_port, panel=True)
    if port not in available:
        raise ValueError('No available HTTPS port. No other service will be stopped.')
    if external:
        mode = 'provided'
    elif ip:
        mode = 'self-signed'
    elif {80, 443} <= available:
        mode = 'auto'
    elif 443 in available:
        mode = 'tls-alpn'
    elif 80 in available:
        mode = 'http'
    else:
        hint = ' Choose another VPN port.' if vpn_port in (80, 443) else ''
        raise ValueError('ACME requires public TCP 80 or 443; a custom panel port cannot replace them.'
                         + hint + ' Alternatives: a DNS-01 certificate with --cert-dir or an IP with a private CA.')
    return host, port, mode


def caddy(host, port, mode):
    if mode == 'private':
        tls = 'tls internal'
    elif mode == 'self-signed':
        tls = 'tls /etc/orvix/ip-tls/current/fullchain.pem /etc/orvix/ip-tls/current/key.pem'
    elif mode == 'provided':
        tls = 'tls /etc/orvix/tls/fullchain.pem /etc/orvix/tls/key.pem'
    else:
        flags = {'auto': '', 'tls-alpn': 'disable_http_challenge', 'http': 'disable_tlsalpn_challenge'}
        tls = ('tls {\n        issuer acme {\n            dir https://acme-v02.api.letsencrypt.org/directory\n            '
               + flags[mode] + '\n        }\n    }')
    # Keep the issuer's standard challenge ports independent of the HTTPS site.
    # Caddy serves challenges itself; do not proxy the panel on another port.
    return f"""{{
    admin off
    default_sni {host}
    auto_https {'off' if mode in ('provided', 'self-signed') else 'disable_redirects'}
    skip_install_trust
    servers {{
        protocols h1 h2
        timeouts {{
            read_header 8s
            read_body 15s
        }}
    }}
}}
https://{host}:{port} {{
    {tls}
    header {{
        -Server
        Referrer-Policy same-origin
        X-Content-Type-Options nosniff
        X-Frame-Options DENY
    }}
    request_body {{
        max_size 16KB
    }}
    handle /vpn/* {{
        reverse_proxy unix//run/orvix-web/admin.sock
    }}
    handle {{
        respond 404
    }}
}}
"""
