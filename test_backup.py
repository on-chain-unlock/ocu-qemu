import os, tempfile, struct, zlib, fcntl
from pathlib import Path
import snapshot as s
def reject(fn):
    try:fn()
    except (ValueError,OSError):return
    raise AssertionError('Expected refusal')
with tempfile.TemporaryDirectory() as td:
    old=Path(td)
    boot=old/s.BOOT
    boot.mkdir(parents=True)
    (boot.parent/'.lock').touch()
    fw=old/'out/bin'
    fw.mkdir(parents=True)
    for n in s.BL:
        (boot/n).write_bytes(os.urandom(16))
        (fw/n).symlink_to(boot/n)
    state=old/'integrated-v1/state'
    (state/'data').mkdir(parents=True)
    (state/'secure').mkdir()
    for n in ('vault.enc','vault.checkpoint','device.ref','grandpa.sync','policy-ownership-1.enc'):
        p=state/'data'/n
        p.write_bytes(os.urandom(17))
        os.setxattr(p,'user.virtfs.uid',bytes(4))
        p.chmod(0o400)
    b=struct.pack('<II',1,12)+os.urandom(32)+bytes(262144)
    disk=state/'secure/rpmb-emu.bin'
    disk.write_bytes(b+struct.pack('<I',zlib.crc32(b)))
    original=s.scan(state)
    capture=lambda:s.capture(old,b'template',lambda *_:None)
    with (boot.parent/'.lock').open('rb') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        reject(capture)
    raw=capture()
    pw=os.urandom(32)
    dest=old/'backup'
    s.save(dest,raw,pw)
    reject(lambda:s.load(dest,os.urandom(32)))
    template,meta=s.restore(s.load(dest,pw),old,old)
    assert template==b'template' and original==s.scan(old/'state')==s.scan(state)
    damaged=bytearray(dest.read_bytes());damaged[-1]^=1
    dest.write_bytes(damaged)
    reject(lambda:s.load(dest,pw))
    (fw/s.BL[0]).unlink()
    (fw/s.BL[0]).write_bytes(b'changed')
    tmp=old/'second';tmp.mkdir()
    reject(lambda:s.restore(raw,tmp,old))
    disk.write_bytes(bytes(262188))
    reject(capture)
    disk.unlink()
    reject(capture)
    print('PASS snapshot, lock, xattrs, encryption, tampering, firmware and missing/corrupt RPMB')
