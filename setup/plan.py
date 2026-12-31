# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mahdi Habibi and ORVIX contributors
"""Validate operator input and build a Caddy site. Pure functions, no host changes."""
import ipaddress
import re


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


def choose(value, free, external=False):
    host, ip = target(value)
    port = next((p for p in (443, 8443, 9443, 10443) if p in free), None)
    if not port:
        raise ValueError('No available HTTPS port. No other service will be stopped.')
    if external:
        mode = 'provided'
    elif ip:
        mode = 'private'
    elif 80 in free and port == 443:
        mode = 'auto'
    elif port == 443:
        mode = 'tls-alpn'
    elif 80 in free:
        mode = 'http'
    else:
        raise ValueError('Ports 80 and 443 are in use. Supply a DNS-01 certificate with --cert-dir or use an IP.')
    return host, port, mode


def caddy(host, port, mode):
    if mode == 'private':
        tls = 'tls internal'
    elif mode == 'provided':
        tls = 'tls /etc/orvix/tls/fullchain.pem /etc/orvix/tls/key.pem'
    else:
        flags = {'auto': '', 'tls-alpn': 'disable_http_challenge', 'http': 'disable_tlsalpn_challenge'}
        tls = ('tls {\n        issuer acme {\n            dir https://acme-v02.api.letsencrypt.org/directory\n            '
               + flags[mode] + '\n        }\n    }')
    return f"""{{
    admin off
    default_sni {host}
    auto_https disable_redirects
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
        Referrer-Policy no-referrer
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
