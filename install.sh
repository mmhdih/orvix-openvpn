#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mahdi Habibi and ORVIX contributors
# This function is invoked only after the entire script has been read.
orvix_install() {
    set -euo pipefail
    export PATH=/usr/sbin:/usr/bin:/sbin:/bin
    umask 077
    if (( EUID != 0 )); then
        if [[ ${1:-} == --local ]]; then echo 'Run sudo bash install.sh --local from a trusted checkout.' >&2; exit 1; fi
        command -v sudo >/dev/null || { echo 'Run from a root terminal.' >&2; exit 1; }
        exec sudo -- /bin/bash -c "$(declare -f orvix_install); orvix_install \"\$@\"" bash "$@"
    fi
    if [[ ${1:-} == --local ]]; then
        shift
        cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
        exec /usr/bin/python3 -IB setup/install.py "$@"
    fi
    [[ -x /usr/bin/python3 ]] || { echo 'Install python3 and iproute2 first.' >&2; exit 1; }
    stage=$(mktemp -d /var/tmp/orvix.XXXXXXXXXX)
    trap 'rm -rf -- "$stage"' EXIT
    cd "$stage"
    curl --proto '=https' --proto-redir '=https' --retry 3 --max-time 120 --max-filesize 8388608 -fsSL \
        https://codeload.github.com/mmhdih/orvix-openvpn/tar.gz/refs/heads/main -o src.tgz
    /usr/bin/python3 -IB - <<'PY'
from pathlib import Path
import hashlib, tarfile
files = """d8a6cc31abc16b6748c7a21f21611f5a1ec33f67d22ca23d7da1c19b95496bee  LICENSE
ea8c8aa267758aaf81aa9922b8c000797b9856688b16f34c68684b62b4b2c3de  NOTICE
e6f4ce7b6c830d5a25a4f8ac777c267cd7d3c180bc2a7150ca57cbb9b280c4b7  app/OFL.txt
c4c8da153c268c1547b444aafea44b62d6b53f85bc3728a90093e7b29e4ed152  app/access.py
28ce8b30cc4112d9dbf047e65ea87f0e26ad872e3c6e0cae7d7c596280f07130  app/alerts.py
540a2fed291293f8303be35baab6ff4ade36aebfc176a7e8c542249669ab18ea  app/dnschoices.py
22e7243e785ab9ac684fb3cfd7eb5353e31d7e6c1386091c80491a2be05e829f  app/export-v2.py
e18b4afe57782ac106a7e202a354b855eb6f3835fd900c2773e49b2d573af352  app/firewall.nft.in
4e3fa217d38fdafc1fea4414ceb58ca5e662cf0ab5fa735a8c8c20e8b42cad92  app/font.woff2
190b9668e23fe490e130ca8b1ad1d35f6549d8a7c4986f2f26855ac528e3f668  app/login.html
ddbb1b002650f89186c0953078db5180b98860c5098f66262178d8527b64bfe3  app/orvix
2a3f80a696f987e5f696f13dc19e335b379faa20f6063035c7b2eb18825cb446  app/orvix_lang.py
eb17ad48b4b4e490ba7c5e1c5504e91fade0e79267a9afa19b8b7293ea96f49f  app/panel.py
9fde12d67e0aba32c30cf97ba92af60a57cd92cf958ff642c07f20dd16500b3c  app/portal.py
8dc57bbe0e4aac9b309813002587735748d8f33136517ffea8ea82ec62a87acb  app/shield.py
b688054ab7a8eee28d8c41a42828f63df6f86034c0b894ec9dee069a8e62bd1b  app/transport.py
32c31ae61d0831a43b0ce14e3015a30e8039f9c954fba03cc1c8921581ec689d  app/verify-ip
c5853ee07ec38d6321b8213e14490b3f0e65e4a514e7691557d5d4cf3be20f38  app/vpn_sessions.py
3ca8a8bb492f30451d2e2e5490f456444bb17d96327fe53990b28bd65c94deaf  requirements.txt
b017c21e735d82a982d006b999df8a978afaeff18f681c00b80e71bc21ba75b6  setup/firewall
d99e32bd8a1c437ab04d67bde42dfa31b30cd0cdd4df98f721e30066c6127e82  setup/install.py
0affdd531da1cba693d72ab69016cf5f47d65f390587217dfb331b9727f27341  setup/ipcert.py
b59c2f662eed5bea5eba2a870e1c8eb2d7336f310d3891039dc37c4b2ab7592e  setup/orvix-alerts.service
f34d6f86cf882cc877e99f7cedd3f036e967a18f0beca8d811341718f99f5589  setup/orvix-alerts.timer
bf1a1d5a507a80a3f832d549be2adf98287cb36a36f1674db3cd8de38e2cb3b3  setup/orvix-dns@.service
5772dd4d28ca15722d8711a91e41b4846337ddf29c4feb48eaaca6efca23ca7e  setup/orvix-firewall.service
347897ee74f66eaea23afe7aab079ba4c2685a3372d091c86af623947dd11001  setup/orvix-https.service
20f9cf6c5e058093d38b10faf4631c5dd8e2f7d819f111efcbc75fdfb3a8abb8  setup/orvix-ipcert.service
74bebe87bc5ac70b865a725274f1db8519f8cebd593cc618097d7fe7e27b7946  setup/orvix-ipcert.timer
eee10860fdb534ab24bb2e76009f98a31393bd8070c3be35de3c0ac3f2bc692d  setup/orvix-panel.service
a1163e754978008eb78e8ff1c4ace8d36155bb095e7736873fbc844ad22e9d40  setup/orvix-vpn-udp.service
57be74f30d72b44f8d5894beff298129d470c96f0967aaa16966a7db16faf5e9  setup/orvix-vpn.service
4d893ff188abfc1c841f031d59afce1f828e63b531604d964532087c464ea7f6  setup/plan.py
2c9ad4682dc31c8fd4e6c00e1600ca9203d512a890ebb8bbbb044ba8df011d1e  setup/server-udp.conf.in
095c859f5c452dc45a3ea90a50b6f0155858eb4c8d54555a0ba8b2e253c53b3d  setup/server.conf.in"""
with tarfile.open('src.tgz','r:gz') as tar:
    for line in files.splitlines():
        digest,name = line.split('  ')
        entry = tar.getmember('orvix-openvpn-main/'+name)
        if not entry.isfile() or entry.size > 1024*1024:raise SystemExit('Unexpected archive entry.')
        data=tar.extractfile(entry).read()
        if hashlib.sha256(data).hexdigest()!=digest:raise SystemExit('Checksum mismatch. Stop and review the current release.')
        path=Path(name);path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(data)
PY
    case "${1:-}" in
        --check|--help|--verify) /usr/bin/python3 -IB setup/install.py "$@" ;;
        *) /usr/bin/python3 -IB setup/install.py "$@" </dev/tty ;;
    esac
}
orvix_install "$@"
