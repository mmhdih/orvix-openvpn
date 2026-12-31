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
cef0cf7c6d26f17a2b984e9dbbfae383718874e7e55c7d3162c3d7899a33102c  app/access.py
554056c9a01a5f27d2faa5ac0e4bc30470fadc8db3601479a898c2dd2c10a4ff  app/alerts.py
af5e9eb9017800f1d07d652eafa30ead5770a1f93c39900c687cf8c9225f879f  app/dnschoices.py
22e7243e785ab9ac684fb3cfd7eb5353e31d7e6c1386091c80491a2be05e829f  app/export-v2.py
68d33580ef2b0d142c5bdb3f3ffbaf5105628898928010c868ed0db3b83fdeef  app/firewall.nft.in
4e3fa217d38fdafc1fea4414ceb58ca5e662cf0ab5fa735a8c8c20e8b42cad92  app/font.woff2
190b9668e23fe490e130ca8b1ad1d35f6549d8a7c4986f2f26855ac528e3f668  app/login.html
4e00e511ebfa06de37e128ac195f3d27a5097b2110831eac3a24591d2e76ba09  app/orvix
50edaf53af4fcddeab572a175da3b497b91febc94a79fd35cca4ff01bf6da6d5  app/orvix_lang.py
7f4679261fe353f04357d8bbee870d4c398224db7609bbde469ec74e8d51b652  app/panel.py
e2370db2217f933c36bfc007449eb81552407be4508be85d7bcb8a0d431d813d  app/portal.py
8dc57bbe0e4aac9b309813002587735748d8f33136517ffea8ea82ec62a87acb  app/shield.py
9216c46072b1de76dd4b6d26a6d7dbe3445c1d69d3e7426f49281b76c03667c0  app/verify-ip
3ca8a8bb492f30451d2e2e5490f456444bb17d96327fe53990b28bd65c94deaf  requirements.txt
b017c21e735d82a982d006b999df8a978afaeff18f681c00b80e71bc21ba75b6  setup/firewall
464df6d82b3c1e786a7de51029665f89c41cc7f10ff4ef83e6b35fed375eed6a  setup/install.py
b59c2f662eed5bea5eba2a870e1c8eb2d7336f310d3891039dc37c4b2ab7592e  setup/orvix-alerts.service
f34d6f86cf882cc877e99f7cedd3f036e967a18f0beca8d811341718f99f5589  setup/orvix-alerts.timer
bf1a1d5a507a80a3f832d549be2adf98287cb36a36f1674db3cd8de38e2cb3b3  setup/orvix-dns@.service
3549b14a8adef8854964aa24973d7ef172f7fdc9e0a6fe456da1a721608a92f0  setup/orvix-firewall.service
347897ee74f66eaea23afe7aab079ba4c2685a3372d091c86af623947dd11001  setup/orvix-https.service
eee10860fdb534ab24bb2e76009f98a31393bd8070c3be35de3c0ac3f2bc692d  setup/orvix-panel.service
19a5ddd36a9a26c192e8139b79c44bf17d52fdb0ecffd074ebfc51a7f71281a1  setup/orvix-vpn.service
3cc425e64f96716a8574b54a5f7ddc1731658d3e354aa7af3c21464ea7ee20e5  setup/plan.py
48f279912cbf0c346663db936b3b54284ca6111143a68851347ed7044786822b  setup/server.conf.in"""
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
