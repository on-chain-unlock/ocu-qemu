"""Offline cross-template test. No kernel compilation or external image tools."""
import tempfile, os, struct, zlib, secrets
from pathlib import Path
from types import SimpleNamespace
import build as b
from rootfs import Root, Entry
s=b.snapshot
def image(path,values):
    r=Root.__new__(Root)
    r.entries={n:Entry(n,[i,0o100700,0,0,1,0,len(v),0,0,0,0,0,0],v)
               for i,(n,v) in enumerate(values.items(),1)}
    r.write(path)
def deny(fn):
    try:fn()
    except ValueError:return
    raise AssertionError('Expected rejection')
with tempfile.TemporaryDirectory() as d:
    d=Path(d)
    source=d/'old'
    boot=source/s.BOOT
    boot.mkdir(parents=True)
    (boot.parent/'.lock').touch()
    fw=d/'out/bin'
    fw.mkdir(parents=True)
    for n in s.BL:
        (boot/n).write_bytes(os.urandom(16))
        (fw/n).symlink_to(boot/n)
    state=source/'integrated-v1/state'
    (state/'data').mkdir(parents=True)
    (state/'secure').mkdir()
    for n in ('vault.enc','vault.checkpoint','device.ref','grandpa.sync'):
        (state/'data'/n).write_bytes(os.urandom(32))
    data=struct.pack('<II',1,5)+os.urandom(262176)
    (state/'secure/rpmb-emu.bin').write_bytes(data+struct.pack('<I',zlib.crc32(data)))
    slots=b.slots
    clean=b'\x7fELF'+slots.MARK+b'\0'+b''.join(tag+ph.ljust(w,b'@')+b'\0' for tag,ph,w in slots.SLOTS.values())
    vals=dict(serial_number=b'Z'+secrets.token_hex(4).encode()[1:],device_key=secrets.token_hex(12).encode(),
        rpc_url=b'https://unit.invalid',collection_id=b'1')
    cfg='opt/ocu/test.cfg'
    supp='usr/sbin/tee-supplicant'
    old={'etc/passwd':b'ocu:x:1100:1100:OCU:/opt/ocu:/bin/false',b.SDK:slots.inject(clean,vals,True),b.TA:os.urandom(32),b.APP:b'previous',cfg:b'prior',supp:b'rpmb-emu.bin','etc/os-release':b'old'}
    new={**old,b.TA:b'different',b.SDK:b'placeholder',cfg:b'different','etc/os-release':b'new'}
    image(d/'prior',old)
    image(d/'target',new)
    raw=s.capture(source,(d/'prior').read_bytes(),lambda *_:None)
    pw=secrets.token_hex(24).encode()
    s.save(d/'backup',raw,pw)
    (d/'password').write_bytes(pw)
    (d/'password').chmod(0o600)
    (d/'sdk').write_bytes(clean+b'next')
    (d/'parent').write_bytes(b'next parent')
    a=SimpleNamespace(mode='update',profile='qemu',base=d/'target',previous=d/'backup',password_file=d/'password',optee_root=d,sdk=d/'sdk')
    assert b.recover(a,d)==(vals,True)
    result=b.assemble_lab(a,d/'parent')
    result.replace(b.SDK,slots.inject(result.regular(b.SDK).data,vals,True))
    result.write(d/'result')
    result=Root(d/'result')
    for k,v in {b.APP:b'next parent',cfg:old[cfg],b.TA:old[b.TA],'etc/os-release':b'new'}.items():
        assert result.regular(k).data==v
    assert slots.extract(result.regular(b.SDK).data)==(vals,True)
    assert s.scan(d/'state')==s.scan(state)
    for extra in ({supp:b'rpmb-emu.bin changed'},{'opt/ocu/Data/vault.enc':b'foreign'}):
        image(a.base,{**new,**extra})
        deny(lambda:b.assemble_lab(a,d/'parent'))
    print('PASS distinct CPIO templates, previous identity, TA, state, new OS and parent, emulator and foreign state guards')
    import resume
    from unittest.mock import patch
    dest=d/'interrupted'
    boot2=dest/s.BOOT
    boot2.mkdir(parents=True)
    (boot2.parent/'.lock').touch()
    (dest/'BUILD_FAILED').touch()
    prep=dest/'prepared'
    prep.mkdir()
    (prep/'manifest.json').write_bytes(b'test')
    (prep/'ocu-rootfs.cpio.gz').write_bytes((d/'result').read_bytes())
    (dest/'resume.sha512').write_text(b.sha(d/'backup')+' '+b.sha(prep/'manifest.json'))
    for n in s.BL:(boot2/n).write_bytes((fw/n).read_bytes())
    integrated=dest/'integrated-v1/prepared'
    integrated.mkdir()
    for n in ('rootfs.squashfs','rootfs.verity'):
        for folder in (integrated,boot2):(folder/n).write_bytes(b'simulated')
    def fake_run(cmd,**kwargs):
        if cmd[0]=='bash':(boot2.parent/'BOOT_READY').touch()
    with patch.object(b,'run',fake_run),patch.object(b,'check_image'),patch.object(b,'cmd',return_value=old[b.TA]):
        def finish():resume.resume(d,d/'backup',dest,d/'password')
        deny(lambda:resume.resume(d,d/'parent',dest,d/'password'))
        finish()
        assert s.scan(dest/'integrated-v1/state')==s.scan(state)
        assert not (dest/'BUILD_FAILED').exists()
        deny(finish)
    print('PASS simulated kernel resume, backup binding, state recovery and repeat refusal')


current=(b.here/'qemu/init').read_bytes()
legacy=current[:current.index(b'# QEMU RTC synchronization')]+current[current.index(b'cd /opt/ocu\n'):]
legacy=legacy[:legacy.index(b'ticks=0\n')]+b'while kill -0 "$p" 2>/dev/null; do sleep 5; done\n'+legacy[legacy.index(b"echo 'OCU: parent exited'"):]
b.check_init(legacy,predecessor=True)
deny(lambda:b.check_init(legacy))
for previous in (False,True):
    b.check_init(current,predecessor=previous)
    for altered in (legacy+b' ',current+b' ',b''):
        deny(lambda:b.check_init(altered,predecessor=previous))
print('PASS reviewed predecessor only for capture, strict target and modified init rejection')
