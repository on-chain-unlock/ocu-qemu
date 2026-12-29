import os,subprocess,tempfile,hashlib,json,secrets,runpy
from pathlib import Path as P
import build as b
from types import SimpleNamespace as NS
def fails(f):
    try:f()
    except (ValueError,subprocess.CalledProcessError):return
    raise AssertionError('Expected rejection')
with tempfile.TemporaryDirectory() as t:
    d=P(t)
    slots=b.slots
    clean=b'\x7fELF'+slots.MARK+b'\0'+b''.join(tag+ph.ljust(w,b'@')+b'\0' for tag,ph,w in slots.SLOTS.values())
    vals=dict(serial_number=b'Z'+secrets.token_hex(4).encode()[1:],device_key=secrets.token_hex(12).encode(),
        rpc_url=b'https://unit.invalid',collection_id=b'1')
    fails(lambda:slots.inject(clean,dict(vals,serial_number=b'c0000000'),True))
    for enabled in (True,False):
        x=slots.inject(clean,vals,enabled)
        (d/'old').write_bytes(x)
        assert slots.extract(b.previous(d/'old',d))==(vals,enabled)
        fails(lambda:slots.inject(x,vals,enabled))
    print('PASS slots, migration and pristine guard')
