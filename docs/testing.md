# Alpha verification notes

Tests used newly generated credentials, isolated guest disks and an OpenVPN client in a separate network namespace. These are development checks, not a security certification or a public availability test.

## 0.1.0-alpha.3

- Fresh Debian 12 amd64 KVM guest, OpenVPN 2.6.14. Installed with an IPv4 address, HTTPS port 8448 and TCP + UDP port 12197. Verified the exact self-signed certificate over SSH, IP SAN, wrong-IP rejection and the login response. Replaced the on-disk leaf with a two-day test certificate and started the renewal unit. Caddy served a new fingerprint with over 364 days of validity without changing its PID. This accelerates expiry; it does not simulate a year of timer executions.
- Chromium: TOTP sign-in, three test accounts, private subscriber sign-in and downloads of UDP and TCP OpenVPN and Mihomo files. The saved default remained UDP after exporting TCP. Checked both languages, light/dark themes and widths of 360, 768 and 1440 CSS pixels. Mihomo files were checked structurally; the actual tunnels below used OpenVPN on Linux.
- A multi-interface test initially caught UDP responses sourced from the wrong address. Enabled `multihome` in the UDP server template and repeated the connection. Two client namespaces using one subscription reached the internet over TCP and UDP concurrently, including DNS over both UDP and TCP and an HTTPS request on each tunnel. A third connection was refused at the shared limit of two. Disconnecting only UDP in the panel left TCP working.
- With UDP stopped and the status sample expired, Chromium showed a partial list, unknown totals and a TCP session that could still be disconnected. A limited web manager could download a UDP OVPN file but the YAML option was absent and a direct request for it returned HTTP 403.
- After a full power-off and cold boot all 22 checked units (including the renewal timer) were active. The renewed certificate persisted. Both earlier OpenVPN profiles reconnected, passed DNS and HTTPS probes, and appeared separately in the panel.

## 0.1.0-alpha.2

- Cold boot on a second Debian 12 VM installed with the standalone installer: all 20 units active, private HTTPS certificate retained and an existing subscriber reconnected using OpenVPN.

- Fresh Debian 12 amd64 VM, OpenVPN 2.6.14: rejected occupied TCP 22, accepted HTTPS 8448 and VPN 12197. Verified the private CA locally, all 20 services active. A real Chromium form reproduced a 403 with the old proxy policy. With the corrected policy, the admin signed in using TOTP, created a subscriber, and the subscriber downloaded both profile types in each language. Confirmed the selected port in both files and a real OpenVPN handshake on TCP 12197. A handshake alone is not an internet throughput test.

- Both languages, light and dark themes. Admin dashboard: 12 sections, including dialogs and live status, tested at 390, 768 and 1440 CSS pixels. Subscriber portal: 180 test combinations, from 320 to 1440 CSS pixels. These were Chromium checks, not tests on every phone.
- Checked Excel workbook direction, headings and sample data. Checked the format of optional Telegram alert headers without sending a message.
- In separate network namespaces, Caddy 2.11.9 and Pebble 2.10.3 served the panel on 27543, validated via either 80 or 443 and successfully switched methods when one validation path was blocked. Restarting Caddy with its state intact reused the certificate.
- For an accelerated renewal check the lab CA issued 55-second certificates, with the Caddy renewal scan interval reduced to two seconds only in the lab. On HTTPS port 8448 the verified certificate changed to a new serial and later expiry **before** the first certificate expired. No failed one-second probes were observed after initial issuance. Caddy was not restarted. This is not evidence of public issuance for a specific domain.

## Earlier baseline · 0.1.0-alpha.1

| Path | Observed result |
|---|---|
| Fresh Debian 12 amd64 and Ubuntu 24.04 amd64 | Installed OpenVPN from distro packages. Panel, HTTPS, firewall, VPN and 16 DNS selectors active. |
| IP-mode HTTPS | Certificate chain checked against installation-specific CA, unauthenticated private endpoint returned 401, wrong origin 403, TOTP login succeeded. |
| Account lifecycle | Created a quota-limited disposable account, signed into the portal and downloaded both profiles. Validated Mihomo structure, not phone compatibility. |
| Routing | OpenVPN client acquired a tunnel address. Internet HTTP response over the VPN. DNS returned NXDOMAIN for a selected suffix and an ad domain; control query returned addresses. |
| Debian cold boot | Service startup, retained account, fresh login and VPN traffic worked after reboot. |
| Web proxy | Local Pebble CA issued via TLS-ALPN-01 on 443 and HTTP-01 on 80 with the panel on 8443. A failed HTTP-01 challenge also fell back to TLS-ALPN-01. No production hostname used. |
| Existing install | Repeated setup refused to overwrite state. |

To reproduce on your own disposable machine, first run these from a reviewed copy:

```bash
python3 -IB -m unittest discover -s tests -v
python3 -IB tests/integrity.py
bash -n install.sh
bash -n setup/firewall
sudo bash install.sh --local --check
```

Then follow [the installation steps](../README.md). Check the login using `sudo /opt/orvix/check`, confirm the expected origin externally, enroll the TOTP secret and create a test account. Connect from another device with an imported OpenVPN file. Compare its public address before and after connecting. Check a DNS control and a selected suffix, then repeat with the option off. Verify the second account is unaffected. Test a controlled reboot and restore. Do not use production keys as test fixtures. Test client platform and application versions individually.

Not covered by these checks: public Let's Encrypt issuance and renewal, Telegram delivery, real DNS-provider credentials, ARM hosts, in-place migration, high concurrency, multi-host operation or disaster recovery.
