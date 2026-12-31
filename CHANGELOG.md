# Changelog

## 0.1.0-alpha.3 — TCP and UDP profiles

- Set a default transport per account and choose TCP or UDP for each export. Both listeners use the selected VPN port, with shared account limits, DNS preferences and distinct sessions.
- Check UDP availability as well as TCP before installation. Reserve `10.93.0.0/23` for both tunnel networks.
- Generate a self-signed server certificate for an IPv4 address by default. Verify its fingerprint after automatic renewal. Use `--ip-ca` to request the earlier Caddy private CA behavior. Domain and externally supplied certificates retain their existing policies.
- Expanded screenshot gallery. Fresh installations only; do not run the installer over an older deployment.

## 0.1.0-alpha.2 — English and Persian

- Choose English (LTR) or Persian (RTL) on the admin and subscriber screens. Localized Excel headings and sheet direction. The CLI stays English. Telegram health alerts have an independent language setting.
- Revised controls, small-screen layouts, dark/light appearance and text alignment. Subscription limits, account identifiers and Jalali/Tehran deadlines retain their meanings.
- The installation wizard asks separately for HTTPS and OpenVPN TCP ports. Automation can pass `--panel-port` and `--vpn-port`.
- Show the configured HTTPS renewal policy alongside service health. Caddy continues to renew its own certificates; imported files stay manual.
- Fix browser sign-in behind Caddy: the previous referrer policy could turn the form's Origin into `null`, resulting in HTTP 403. Keep exact origin and CSRF validation. See [existing preview installations](docs/operations.md#browser-sign-in-on-alpha1).

Fresh dedicated VMs only. This is not an in-place upgrade.

## 0.1.0-alpha.1 — Community preview

First standalone public-source candidate. Dedicated Debian and Ubuntu installer, Caddy HTTPS, per-install PKI and TOTP, OpenVPN accounts with quotas, subscriber portal, optional filters, English CLI, opt-in Telegram service changes, Persian documentation and screenshots.

For fresh VMs only. Take a snapshot first. [Installation](README.md) · [Coverage and limitations](docs/testing.md)
