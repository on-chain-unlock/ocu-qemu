import os,struct,tempfile,zipfile
from unittest.mock import patch
import kit as k
P=k.P
with tempfile.TemporaryDirectory() as td:
    t=P(td)
    base=t/'out-br/images/rootfs.cpio.gz'
    base.parent.mkdir(parents=True)
    r=k.Root.__new__(k.Root)
    r.entries={}
    for i,n in enumerate([k.SUP,'etc/os-release'],1):
        r.entries[n]=k.Entry(n,[i,0o100755,0,0,1,0,1,0,0,0,0,0,0],b'x')
    r.write(base)
    fake=bytearray(90)
    fake[:6]=b'\x7fELF\x02\x01'
    struct.pack_into('<HH',fake,16,3,183)
    fake.extend(b'rpmb-emu.bin')
    with patch.object(k.b,'cmd',return_value=bytes(fake)) as call, patch('harden.clean') as transform:
        k.distribution(t,t,t/'demo.zip')
        assert transform.call_count==1 and call.call_count==1 and call.call_args.args[-1]==k.SUP
    with zipfile.ZipFile(t/'demo.zip') as z:
        assert len(z.namelist())==2+len(k.FILES)
        z.extractall(t)
    c=t/'OCU-Kit/images/factory.cpio.gz'
    k.check_base(k.Root(c))
    k.template(c,t/'target')
    result=k.Root(t/'target')
    assert result.regular(k.SUP).data==fake
    assert result.regular(k.b.SDK).data==b'empty'
    try:k.check_base(result)
    except ValueError:pass
    else:raise AssertionError
    (t/'deployment-mode').write_text('provision')
    (t/k.BOOT).mkdir(parents=True)
    (t/k.BOOT).parent.joinpath('BOOT_READY').touch()
    d=t/'integrated-v1/state/data'
    d.mkdir(parents=True)
    (d/'vault.enc').touch()
    try:k.runtime(t,t/'forbidden.zip')
    except ValueError:pass
    else:raise AssertionError
    assert not (t/'forbidden.zip').exists()
    print('PASS synthetic ZIP, isolated supplicant input, clean base, refusal of used state')
