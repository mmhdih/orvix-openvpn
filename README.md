<p align="center"><img src="docs/orvix.svg" width="76" alt="ORVIX"></p>
<h1 align="center">ORVIX · OpenVPN management panel</h1>
<p align="center">Self-hosted VPN accounts, quotas and a subscriber portal in English and Persian on Debian and Ubuntu.<br>پنل دوزبانهٔ مدیریت OpenVPN با نصب تک‌دستوری و فیلترهای اختیاری</p>
<p align="center"><a href="docs/fa.md">راهنمای نصب فارسی</a> · <a href="docs/operations.md">Operations</a> · <a href="SECURITY.md">Security</a> · <a href="LICENSE">AGPL-3.0-only</a></p>

![ORVIX English dashboard in dark mode with a disposable test account](docs/dashboard.png)

[Screenshots · تصاویر پنل](#screenshots) · [English sign-in](docs/login.png) · [ورود فارسی](docs/login-fa.png) · [داشبورد فارسی](docs/dashboard-fa.png) · [Mobile](docs/mobile.png)

## Install with one command

**Community 0.1.0-alpha.3** · Start with a fresh, dedicated **Debian 12** or **Ubuntu 24.04 LTS** VM with IPv4, systemd, TUN, Python 3, iproute2 and curl. Take a VM snapshot first. Avoid servers already used for hosting, Docker or another VPN. Preview release, not a security audit.

```bash
curl -fsSL https://raw.githubusercontent.com/mmhdih/orvix-openvpn/main/install.sh | bash
```

This downloads and runs code as root via sudo. Review [install.sh](install.sh) and [the installer](setup/install.py) before trusting it. The launcher verifies the extracted runtime files against the SHA-256 manifest embedded in the script. This is **not** independent signature verification. Prefer a reviewed checkout for repeatable installs:

```bash
sudo bash install.sh --local --check
sudo bash install.sh --local
```

1. Use an interactive SSH terminal. Enter the **domain or IPv4** for the panel, without `https://`, port or path. This is also the initial VPN endpoint; you can change the endpoint separately. A DNS-only A record pointing to this VM is recommended. Correct or remove stale AAAA records. Don't proxy the VPN endpoint through an HTTP CDN.
2. Enter the **HTTPS panel port**, then the **OpenVPN port (TCP and UDP)**. Press Enter to accept each suggestion. The first free defaults are `443`, `8443`, `9443`, `10443` for HTTPS and `1194`, `1195`, `21194` for OpenVPN. Allow TCP on the panel port and **both TCP and UDP on the VPN port** at your provider. For a public certificate leave TCP 80 or 443 reachable directly as described below. Confirm with `y`. ORVIX installs OpenVPN and dependencies, generates unique keys and enables forwarding. It does not replace existing VPN configurations or edit cloud firewall rules.
3. Wait for `HTTPS login verified locally`. In a private terminal run `sudo orvix enroll`. Save the generated address and password, scan the authenticator QR code, sign in and **delete the temporary credentials** with `sudo rm /var/lib/orvix/first-login`. Never share the QR code. An IP address requires an extra trust step below.
4. Create a user from the web dashboard or `sudo orvix`. Share only that subscriber's link; send their credentials separately. Each subscriber can download profiles and choose DNS filters. Keep the private admin path out of screenshots and support requests.

### Choose your own ports

Use two different port numbers from 1 to 65535. The VPN port must be free on both TCP and UDP. The HTTPS panel rejects port 80 and ports blocked by browsers, such as 6000. DNS reserves 5354 and 15440–15454. For example, from a reviewed checkout:

```bash
sudo bash install.sh --local --check --panel-port 8448 --vpn-port 12197
sudo bash install.sh --local --panel-port 8448 --vpn-port 12197
```

Each flag skips its own port prompt. The installer still asks for the hostname and confirmation. The initial profiles use the chosen VPN port. If OpenVPN takes 80 or 443, that port is no longer an option for certificate validation.

### Choose TCP or UDP for each configuration

Set the default protocol when creating or editing a subscriber. Select **UDP** or **TCP** again at download time to export another file for the same account. TCP is the initial default. Changing the selection does not disconnect a device or disable the other protocol. Reimport the downloaded file to use it.

For example, a laptop can use TCP and a phone can use UDP on the same subscription. If the connection limit is one, the second device must wait. Both transports share the data allowance, expiration date, DNS preferences and session limit. The session list identifies the actual protocol in use.

### HTTPS and automatic renewal

| Input and available ports | Behavior |
|---|---|
| Domain, TCP 80 and 443 free | Caddy negotiates Let's Encrypt HTTP-01 or TLS-ALPN-01 and can retry with the other method if validation fails. |
| Domain, 80 occupied, 443 free | TLS-ALPN-01 on 443. HTTPS stays on your selected port. No existing web server is stopped. |
| Domain, 443 occupied, 80 free | HTTP-01 on 80, HTTPS on your selected port (default fallback: 8443, 9443, 10443). |
| Both unavailable | Provide a certificate obtained via DNS-01 with `--cert-dir` or use an IP. No silent downgrade to HTTP. |
| IPv4 address, no domain | Self-signed HTTPS certificate for this IP, generated locally and renewed by `orvix-ipcert.timer`. No public CA or validation port needed. |
| IPv4 with `--ip-ca` | Optional Caddy private CA, for clients managed with a dedicated trust store. |

**Self-signed means encrypted, not automatically trusted.** Before login, compare the certificate’s SHA-256 fingerprint with `sudo /opt/orvix/check` over trusted SSH. Repeat after renewal: the fingerprint changes. Do not ignore a mismatch. Use a domain for publicly trusted HTTPS.

A free local port need not be reachable externally. The panel port is not an arbitrary ACME validation port. Caddy renews the certificates it issues while the HTTPS service is running. Keep the challenge ports reachable for domain renewal. Imported certificates remain manual. The network screen shows the configured renewal policy, not proof of a future renewal. See [certificate operations](docs/operations.md), [Let's Encrypt challenge types](https://letsencrypt.org/docs/challenge-types/) and [Caddy automatic HTTPS](https://caddyserver.com/docs/automatic-https).

## What you get

- English (LTR) and Persian (RTL) sign-in, dashboard, subscriber portal and Excel reports. The browser language sets the initial view; switch with **English** or **فارسی**. Dates stay Jalali in Tehran time. English terminal menu, TOTP, limited user managers and session revocation. [Mobile sign-in](docs/mobile.png).
- Per-account traffic quotas, concurrent connections, duration or first-use activation, plans, usage charts, bulk actions, event history and Excel exports. A zero/blank limit means no plan cap, not infinite server capacity.
- Password-protected subscriber portal with revocable stable links, OpenVPN `.ovpn`, experimental Mihomo YAML and application guides. Treat downloaded files as credentials. Changing an endpoint does not update already downloaded files.
- **Optional** ad/tracker and IR/CN/RU DNS lists. All four start off; each user can choose independently unless a manager locks a setting. No preset country-wide IP blocking or direct routes. DNS rules do not cover encrypted DNS or all domains in a country.
- Optional service health alerts with **your own** Telegram bot. Run `sudo orvix telegram` to choose English or Persian and opt in. No bot, relay, private domain or cloud account required for installation.

## Screenshots

These are real screens from a disposable installation with fictional subscribers. Atlas has a UDP default and two active connections. The admin can export a TCP file without changing that default.

| Choose a protocol for one file | Monitor both connections |
|---|---|
| ![Admin exporting a standard TCP profile for Atlas](docs/download.png) | ![Atlas connected over TCP and UDP, with separate disconnect controls](docs/sessions.png) |
| **Service health and self-signed HTTPS** | **Plans and shared limits** |
| ![Network health including both VPN services and certificate renewal](docs/network.png) | ![Subscription plans with shared data and connection limits](docs/plans.png) |
| **Subscriber downloads · English** | **پرتال مشترک · فارسی** |
| ![Choose the protocol before downloading OpenVPN or Mihomo](docs/subscriber.png) | ![انتخاب پروتکل فایل در پرتال فارسی](docs/subscriber-fa.png) |

<details>
<summary>Creating a profile and downloading on mobile · ساخت پروفایل و دانلود در موبایل</summary>

<p align="center"><img src="docs/create-fa.png" width="42%" alt="ساخت اشتراک با پروتکل پیش‌فرض UDP"> <img src="docs/mobile-portal.png" width="39%" alt="دانلود پروفایل در موبایل"></p>

</details>

## Tested scope

The matrix summarizes the Community preview series. See [version-specific tests](docs/testing.md) for what was rechecked in alpha.3.

| Platform | Verification |
|---|---|
| Debian 12 amd64 · OpenVPN 2.6.14 | Fresh KVM guest, HTTPS in IP mode, login, profiles, VPN traffic, filtered DNS, cold boot and reconnect. |
| Ubuntu 24.04 LTS amd64 · OpenVPN 2.6.19 | Fresh KVM guest, bundled installer, HTTPS in IP mode, login, profiles, VPN traffic and filtered DNS. |
| Ubuntu 22.04 / 26.04, Debian 13, arm64 | Installer candidates only; not certified by those tests. |

A local Pebble ACME test covered both challenges including a failed HTTP-01 validation followed by TLS-ALPN-01. This is different from live issuance for your DNS. See [test notes](docs/testing.md). No in-place upgrade or migration, public IPv6 VPN server, high availability or multi-server controller in this release.

[Contributing](CONTRIBUTING.md) · [Report a security concern](SECURITY.md) · [Third-party notices](NOTICE)

Copyright © 2026 Mahdi Habibi ([@mmhdih](https://github.com/mmhdih)) and ORVIX contributors. Original code and artwork: [GNU AGPL v3 only](LICENSE). Vazirmatn: [SIL OFL 1.1](app/OFL.txt). Independent project, not endorsed by OpenVPN.
