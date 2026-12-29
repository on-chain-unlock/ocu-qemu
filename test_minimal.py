import kit as k, stat, tempfile, subprocess, re
from pathlib import Path
src=Path('images/factory.cpio.gz')
r=k.Root(src)
k.check_base(r)
assert not any(n.endswith('.ta') for n in r.entries)
for n,e in r.entries.items():
    if stat.S_ISREG(e.h[1]):assert not e.h[1]&0o6000,n
    assert not re.search(rb'/home/[a-zA-Z0-9._-]+/|OCU-Lab|-----BEGIN [A-Z ]*PRIVATE KEY-----',e.data),n
assert all(x.split(b':')[1].startswith((b'!',b'*')) for x in r.regular('etc/shadow').data.splitlines())
pw=r.regular('etc/passwd').data
assert b'ocu:x:1100:1100:' in pw and b'tee:x:101:102:' in pw
assert all(x.endswith(b':/bin/false') for x in pw.splitlines())
assert b'getty' not in r.regular('etc/inittab').data
with tempfile.TemporaryDirectory() as t:
    p=Path(t)/'supp'
    p.write_bytes(r.regular(k.SUP).data)
    assert b'[/usr/lib]' in subprocess.check_output(['readelf','-dW',p])
    k.template(src,Path(t)/'new.gz')
    assert k.Root(Path(t)/'new.gz').regular(k.b.SDK).data==b'empty'
print('PASS factory account locks, UID, RPATH, marker scan, no set-id or preinstalled TAs')
init=Path('qemu/init').read_text()
assert all(x in init for x in ('check_identity()','check_identity "$sp" 101','check_identity "$p" 1100','/etc/ocu-load app','/etc/ocu-load supp'))
assert 'nnp_transition' in Path('qemu/policy.py').read_text()
print('PASS init identity checks present')
