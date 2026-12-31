# Contributing

Use a disposable full VM. Use generated test keys and fictional accounts. Keep terminal prompts in English. Test the web panel and subscriber portal in both English (LTR) and Persian (RTL), including on narrow screens. Do not translate user data, internal identifiers, or protocol values. Never import a running panel directory into a fork. Do not use server configuration, live profiles, connection logs or tokens as fixtures.

Run `python3 -IB -m unittest discover -s tests -v`, `bash -n install.sh`, `bash -n setup/firewall` and `python3 -IB tests/integrity.py`. After intentionally changing a shipped file, inspect the diff and regenerate the embedded manifest with `python3 -IB tests/integrity.py --write`. Check a cold boot, account creation, an OpenVPN handshake and HTTPS login on a clean VM. Include the distro, CPU, OpenVPN version and observed behavior in your pull request. Contributions are licensed under AGPL-3.0-only; respect third-party notices.
