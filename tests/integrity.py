# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mahdi Habibi and ORVIX contributors
import hashlib
from pathlib import Path
import sys

root=Path(__file__).resolve().parents[1]
script=root/'install.sh'
text=script.read_text()
before,old,after=text.split('"""')
paths=[root/name for name in ('LICENSE','NOTICE','requirements.txt')]
for folder in ['app','setup']:
    for path in (root/folder).iterdir():
        if path.name=='__pycache__':continue
        if path.is_symlink() or not path.is_file():raise SystemExit('Unexpected file: '+str(path))
        if path.suffix not in {'.py','.woff2','.txt','.in','.html','.service','.timer'} and path.name not in ('orvix','verify-ip','firewall'):
            raise SystemExit('Review unexpected file: '+str(path))
        if path.suffix=='.py' or path.name in ('orvix','verify-ip'):compile(path.read_text(),str(path),'exec')
        paths.append(path)
manifest='\n'.join(hashlib.sha256(p.read_bytes()).hexdigest()+'  '+p.relative_to(root).as_posix() for p in sorted(paths))
if '--write' in sys.argv:
    script.write_text(before+'"""'+manifest+'"""'+after)
elif manifest!=old:raise SystemExit('Release manifest mismatch.')
print('Checked',len(paths),'runtime files.')
