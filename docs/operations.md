# Deployment and recovery

## Before installation

Take a restorable snapshot. Use a single-tenant VM with an IPv4 default route and an unused `10.93.0.0/23` (`10.93.0.0/24` for TCP and `10.93.1.0/24` for UDP). This installer enables system-wide IPv4 forwarding and adds its own `inet orvix` table, not a whole-machine firewall. Protect SSH and limit inbound connections at your provider. Check existing rules and routing. Never flush the global ruleset or disable a firewall to make this work. Preflight checks are conservative, not a proof of isolation. The `--check` mode checks local prerequisites and conflicts; it cannot test inbound internet access. It does not modify services.

The bilingual web panel is privileged. Its data, CA and credentials are in `/var/lib/orvix`, separate from `/opt/orvix/app`. Its admin socket is shared only with the dedicated HTTPS proxy group. The local control socket is root-only. Caddy runs as `orvix-web`. The proxy, VPN, DNS and controller form one trust boundary. This alpha is inappropriate for a shared or untrusted host.

## Browser sign-in on alpha.1

If the form loads but a same-site login returns 403, inspect the POST in the browser's network inspector. When the request has `Origin: null` **and** `/etc/orvix/Caddyfile` contains `Referrer-Policy no-referrer`, change only that line to `Referrer-Policy same-origin`. Back up the file first. Validate with `sudo /opt/orvix/caddy adapt --config /etc/orvix/Caddyfile --adapter caddyfile >/dev/null` before `sudo systemctl restart orvix-https`. This briefly interrupts web access. Run `sudo /opt/orvix/check`, reload and test browser sign-in. If the proxy fails, restore your backup and restart it. Do not disable origin or CSRF checks. This corrects the header only, not the whole installation. Fresh alpha.2 installations already use the corrected policy.

## HTTPS

Leave `orvix-https` enabled. Caddy stores its keys and renewal state in `/var/lib/orvix-https/data`. It manages domain certificates and the optional private CA mode. The default IPv4 certificate has a separate renewal timer. Do not delete this directory, replace the private trust root, or rerun the installer to renew. The dashboard reports the configured renewal policy separately from service health. For imported PEM files use the manual instructions below.

- When both validation ports are free locally, the ACME client may choose either method first. It can switch on validation failure. Do not rely on validation through a CDN. Keep the selected challenge available for renewal. DNS must point to the correct host, including AAAA if present. Outbound TCP 443 and correct system time are required.
- A domain site and TCP VPN may share a hostname but not the same port. Caddy never takes over another service. An unrelated program on port 80 is left alone. If 443 is already taken, a website at `https://host:8443` can still use HTTP-01 via public TCP 80. Do not put the management site on plain HTTP.
- When both public validation paths are unavailable: obtain a certificate with your DNS provider using DNS-01. From a reviewed checkout run `sudo bash install.sh --local --cert-dir /root/mycert`. The directory must contain `fullchain.pem` and a matching unencrypted `key.pem`. Protect them (root-only). The installer copies them, not your DNS credentials. You are responsible for renewing the certificate and updating both files under `/etc/orvix/tls` with group `orvix-web` and mode `0640`; restart `orvix-https` and run the check below. No DNS provider is contacted by this installer. The issuing provider may publish the hostname in Certificate Transparency logs.
- **IPv4 without a domain**: the installer generates a self-signed server certificate for this IP, independent of the VPN CA. Use `sudo /opt/orvix/check` over authenticated SSH and compare its SHA-256 fingerprint with the browser certificate before submitting credentials. Do not bypass a mismatch. If a client needs a certificate file, transfer only `/etc/orvix/ip-tls/current/fullchain.pem` via authenticated SSH. Never transfer `key.pem`. `orvix-ipcert.timer` renews the certificate automatically; verify the new fingerprint and replace any pinned copies after renewal. Browser warnings are expected without configured trust. A domain is easier for public users.
- **Alternative**: `sudo bash install.sh --local --ip-ca` with an IPv4 address uses a private CA instead. Over a trusted SSH session transfer **only** `/var/lib/orvix-https/data/caddy/pki/authorities/local/root.crt`. Verify its SHA-256 fingerprint against the installer before trusting it. Use an isolated trust store; a trusted private root can issue for other hosts. Never distribute `root.key`. Use a domain for public users.

```bash
sudo /opt/orvix/check
sudo systemctl status orvix-panel orvix-vpn orvix-vpn-udp orvix-https orvix-firewall
sudo journalctl -u orvix-https -n 30 --no-pager
```

`HTTPS NOT READY` is not a successful public deployment. Check DNS, NAT, ACME logs, CAA, provider filtering and the HTTPS listener. Caddy keeps retrying in automatic mode. Do not repeatedly install. Never paste private paths or raw logs into a public issue.

## TCP and UDP

Use one VPN port number, open for both protocols. TCP and UDP have separate OpenVPN services and independent session IDs. Both use the same account database, validity dates, quota and connection limit. Changing the preferred transport does not invalidate a file. Reimport the new profile on the device. When one status sample is stale, totals are unknown, not zero. The active sessions tab labels the partial view and still allows disconnecting individual sessions on the healthy protocol. Disconnect-all and certificate reissue require both management sockets. Limited web managers may export OVPN files but not Mihomo profiles, which contain an embedded credential. If a profile works over TCP but not UDP, check the provider firewall and forwarding rules for UDP and check `systemctl status orvix-vpn-udp`.

## Subscriber choices

DNS upstreams are Cloudflare and Quad9. There are 16 DNS selectors for the four independent switches and a small local starter list. Optional expanded list: after reviewing the [HaGeZi project](https://github.com/hagezi/dns-blocklists), run `sudo /usr/bin/python3 -IB /opt/orvix/app/shield.py refresh`. This explicitly contacts GitHub. No automatic third-party blocklist download at installation. Ad rules may miss ads served alongside content. Existing client caches, direct routes and encrypted DNS can bypass DNS filtering. New direct routes affect new connections; reimport generated smart files. Review system resolver behavior in your client. This is not an IPv6 kill switch.

Telegram is **off** until `sudo orvix telegram` is confirmed. Choose `fa` or `en` for notifications independently of the web language. The optional timer compares service states every two minutes and reports changes, not individual users, addresses or visits. The local credential is in `/var/lib/orvix/auth/telegram.json`. If the VM goes offline or Telegram is unreachable it cannot notify you. No telemetry is sent to the project. Ordinary package and certificate requests still leave the VM.

## Backups and rollback

Back up the whole dedicated VM to protected encrypted storage. A useful restore also needs `/etc/orvix`, `/var/lib/orvix`, `/var/lib/orvix-dns`, `/var/lib/orvix-https`, `/opt/orvix`, ORVIX units, service identities, the CLI link and forwarding settings. Never commit any of these from a running server. Shut down or quiesce writers before capturing data. Verify a restored copy in an isolated network, not simultaneously under the original hostname. Automatic backup and cross-server migration are not included.

If setup fails midway, the installer refuses to overwrite a partial installation. Prefer restoring your pre-install snapshot. For emergency isolation on this dedicated VM stop **both** `orvix-vpn` and `orvix-vpn-udp` first, then `orvix-https` and `orvix-panel`; block external access at the provider. Do not remove filtering from beneath a running tunnel. Never remove system OpenVPN packages, overwrite an existing PKI or flush unrelated nftables tables. There is no in-place updater or automatic uninstall. Caddy is checksum-pinned (2.11.9) rather than managed by apt. Track security releases separately. The VPN server certificate (3 years), CA (10 years), client certificates (740 days), subscriber expiration and HTTPS renewal are distinct. Monitor expiry proactively.
