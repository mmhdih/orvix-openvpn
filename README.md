<p align="center"><img src="docs/orvix.svg" width="76" alt="ORVIX"></p>
<h1 align="center">ORVIX · OpenVPN management panel</h1>
<p align="center">Self-hosted VPN accounts, quotas and a subscriber portal on Debian and Ubuntu.<br>پنل فارسی مدیریت OpenVPN با نصب تک‌دستوری و فیلترهای اختیاری</p>
<p align="center"><a href="docs/fa.md">راهنمای نصب فارسی</a> · <a href="docs/operations.md">Operations</a> · <a href="SECURITY.md">Security</a> · <a href="LICENSE">AGPL-3.0-only</a></p>

![ORVIX web panel sign-in with password and TOTP, captured on a disposable VM](docs/login.png)

## Install with one command

**Community 0.1.0-alpha.1** · Start with a fresh, dedicated **Debian 12** or **Ubuntu 24.04 LTS** VM with IPv4, systemd, TUN, Python 3, iproute2 and curl. Take a VM snapshot first. Avoid servers already used for hosting, Docker or another VPN. Preview release, not a security audit.

```bash
curl -fsSL https://raw.githubusercontent.com/mmhdih/orvix-openvpn/main/install.sh | bash
```

This downloads and runs code as root via sudo. Review [install.sh](install.sh) and [the installer](setup/install.py) before trusting it. The launcher verifies the extracted runtime files against the SHA-256 manifest embedded in the script. This is **not** independent signature verification. Prefer a reviewed checkout for repeatable installs:

```bash
sudo bash install.sh --local --check
sudo bash install.sh --local
```

1. Use an interactive SSH terminal. Enter the **domain or IPv4** for the panel, without `https://`, port or path. This is also the initial VPN endpoint; you can change the endpoint separately. A DNS-only A record pointing to this VM is recommended. Correct or remove stale AAAA records. Don't proxy the VPN endpoint through an HTTP CDN.
2. Review the proposed ports. At the provider, allow the displayed VPN TCP port (normally 1194) and HTTPS port (normally 443). For a public certificate leave TCP 80 or 443 reachable directly as described below. Confirm with `y`. ORVIX installs OpenVPN and dependencies, generates unique keys and enables forwarding. It does not replace existing VPN configurations or edit cloud firewall rules.
3. Wait for `HTTPS login verified locally`. In a private terminal run `sudo orvix enroll`. Save the generated address and password, scan the authenticator QR code, sign in and **delete the temporary credentials** with `sudo rm /var/lib/orvix/first-login`. Never share the QR code. An IP address requires an extra trust step below.
4. Create a user from the web dashboard or `sudo orvix`. Share only that subscriber's link; send their credentials separately. Each subscriber can download profiles and choose DNS filters. Keep the private admin path out of screenshots and support requests.

### HTTPS and automatic renewal

| Input and available ports | Behavior |
|---|---|
| Domain, TCP 80 and 443 free | Caddy negotiates Let's Encrypt HTTP-01 or TLS-ALPN-01 and can retry with the other method if validation fails. |
| Domain, 80 already occupied | The site runs on 443 and uses TLS-ALPN-01 only. No existing web server is stopped. |
| Domain, 443 occupied, 80 free | HTTP-01 on 80, HTTPS on the first free port in 8443, 9443, 10443. |
| Both unavailable | Provide a certificate obtained via DNS-01 with `--cert-dir` or use an IP. No silent downgrade to HTTP. |
| IPv4 address | HTTPS with a per-installation private CA. Transfer **only** its public root via authenticated SSH and verify the fingerprint before trusting it. A browser won't trust it automatically. |

A free local port need not be reachable externally. The panel port is not an arbitrary ACME validation port. Automatic renewal applies to certificates managed by Caddy. See [certificate operations](docs/operations.md), [Let's Encrypt challenge types](https://letsencrypt.org/docs/challenge-types/) and [Caddy automatic HTTPS](https://caddyserver.com/docs/automatic-https).

## What you get

- A Persian RTL web UI, Jalali dates and Tehran time, English terminal menu, TOTP, limited user managers and session revocation. [Mobile sign-in](docs/mobile.png).
- Per-account traffic quotas, concurrent connections, duration or first-use activation, plans, usage charts, bulk actions, event history and Excel exports. A zero/blank limit means no plan cap, not infinite server capacity.
- Password-protected subscriber portal with revocable stable links, OpenVPN `.ovpn`, experimental Mihomo YAML and application guides. Treat downloaded files as credentials. Changing an endpoint does not update already downloaded files.
- **Optional** ad/tracker and IR/CN/RU DNS lists. All four start off; each user can choose independently unless a manager locks a setting. No preset country-wide IP blocking or direct routes. DNS rules do not cover encrypted DNS or all domains in a country.
- Optional service health alerts with **your own** Telegram bot. Run `sudo orvix telegram` to opt in. No bot, relay, private domain or cloud account required for installation.

## Tested scope

| Platform | Verification |
|---|---|
| Debian 12 amd64 · OpenVPN 2.6.14 | Fresh KVM guest, HTTPS in IP mode, login, profiles, VPN traffic, filtered DNS, cold boot and reconnect. |
| Ubuntu 24.04 LTS amd64 · OpenVPN 2.6.19 | Fresh KVM guest, bundled installer, HTTPS in IP mode, login, profiles, VPN traffic and filtered DNS. |
| Ubuntu 22.04 / 26.04, Debian 13, arm64 | Installer candidates only; not certified by those tests. |

A local Pebble ACME test covered both challenges including a failed HTTP-01 validation followed by TLS-ALPN-01. This is different from live issuance for your DNS. See [test notes](docs/testing.md). No in-place upgrade or migration, public IPv6 VPN server, high availability or multi-server controller in this release.

[Contributing](CONTRIBUTING.md) · [Report a security concern](SECURITY.md) · [Third-party notices](NOTICE)

Copyright © 2026 Mahdi Habibi ([@mmhdih](https://github.com/mmhdih)) and ORVIX contributors. Original code and artwork: [GNU AGPL v3 only](LICENSE). Vazirmatn: [SIL OFL 1.1](app/OFL.txt). Independent project, not endorsed by OpenVPN.
