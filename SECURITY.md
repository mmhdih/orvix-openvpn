# Security policy

This is a preview for dedicated VMs, not a security-audited production release. Do not reuse an existing OpenVPN installation. The Python controller is privileged: access to it affects the entire VPN. Keep the host patched, control HTTPS access at your provider and keep TOTP enabled. If a subscription portal is exposed to users, the administrative endpoint is on the same origin.

Use GitHub private vulnerability reporting if available. Otherwise open a minimal issue asking for a private contact channel. Never post exploit details, real account information, private management URLs, tokens, keys, `.ovpn`/YAML profiles, QR codes, screenshots with secrets or unredacted logs. Stop using and revoke any shared client credential. Treat an exposed signing key as a full PKI compromise.

This software installs a single IPv4 VPN. DNS rules are optional, not an anonymity guarantee, complete tracking protection or a device kill switch. No external VPN relay, customer data or Telegram account is bundled. See [operations](docs/operations.md) before using it.
