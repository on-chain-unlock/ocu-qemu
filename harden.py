"""Factory transform for this Buildroot profile only."""
import re,stat,subprocess,tempfile
from pathlib import Path
def clean(r):
    for n,e in list(r.entries.items()):
        if (n.endswith('.ta') or n.startswith(('usr/lib/tee-supplicant/plugins/','usr/bin/optee_example_','usr/bin/tpm2','etc/init.d/S30test-')) or
            (n.startswith('usr/bin/') and e.data.startswith(b'\x7fELF')) or
            n in ('usr/sbin/pcscd','bin/su','sbin/getty','bin/login','bin/setpriv','usr/bin/passwd')):
            if e.h[4]!=1:raise ValueError('Review hardlink '+n)
            del r.entries[n]
        elif stat.S_ISREG(e.h[1]):e.h[1]&=~0o6000
    def account(name):
        p='etc/'+name
        lines=[]
        for line in r.regular(p).data.decode().splitlines():
            f=line.split(':')
            if f[0]=='test':continue
            if f[0]=='ocu' or (name!='shadow' and f[2]=='1100'):raise ValueError('Reserved account conflict')
            if name=='shadow':f[1]='!'
            if name=='passwd':f[-1]='/bin/false'
            if name=='group':f[-1]=','.join(x for x in f[-1].split(',') if x!='test')
            lines.append(':'.join(f))
        lines.append(dict(passwd='ocu:x:1100:1100:OCU:/opt/ocu:/bin/false',group='ocu:x:1100:',shadow='ocu:!:::::::')[name])
        r.replace(p,('\n'.join(lines)+'\n').encode())
    for name in ('group','passwd','shadow'):account(name)
    if b'tee:x:101:102:' not in r.regular('etc/passwd').data:raise ValueError('Unexpected tee account')
    r.replace('etc/issue',b'OCU laboratory - interactive login disabled\n')
    r.replace('etc/inittab',b'::sysinit:/bin/false\n')
    e=r.regular('usr/sbin/tee-supplicant')
    # Replace only the verified build-time library search string, keeping ELF offsets.
    with tempfile.TemporaryDirectory() as d:
        p=Path(d)/'supp'
        def dynamic():
            p.write_bytes(e.data)
            return subprocess.check_output(['readelf','-dW',p])
        orig=dynamic()
        match=re.findall(rb'\(RPATH\).*?\[([^\]]+)\]',orig)
        if match!=[b'/usr/lib']:
            if len(match)!=1 or not match[0].endswith(b'/libteec:') or e.data.count(match[0])!=1:raise ValueError('Unexpected RPATH')
            e.data=e.data.replace(match[0],b'/usr/lib'.ljust(len(match[0]),b'\0'))
            if dynamic()!=orig.replace(match[0],b'/usr/lib'):raise ValueError('Unexpected ELF change')
    for n,e in r.entries.items():
        if re.search(rb'/home/[a-zA-Z0-9._-]+/|OCU-Lab|-----BEGIN [A-Z ]*PRIVATE KEY-----',e.data):
            raise ValueError('Review residual content '+n)
