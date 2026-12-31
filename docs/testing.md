# Alpha verification notes

Tests used newly generated credentials, isolated guest disks and an OpenVPN client in a separate network namespace. These are development checks, not a security certification or a public availability test.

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
