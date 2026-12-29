"""OCU CoreSDK 2.0.0 labeled configuration. No temporary credential files."""
import hashlib
import re
from urllib.parse import urlsplit

SLOTS = {
    'serial_number': (b'OCUCFG1|SERIAL|', b'@@SERIAL_NUMBER@@', 64),
    'device_key': (b'OCUCFG1|KEY|', b'@@DEVICE_KEY@@', 128),
    'collection_id': (b'OCUCFG1|COLLECTION|', b'@@COLLECTION_ID@@', 32),
    'rpc_url': (b'OCUCFG1|RPC|', b'@@RPC_URL@@', 128),
}
MARK = b'__XOR_ACTIVE__'

def validate(field, value):
    if not isinstance(value, bytes) or not value or value.startswith(b'@') or len(value)>SLOTS[field][2] or any(b<33 or b>126 for b in value):
        raise ValueError(f'{field}: invalid configuration')
    if field=='collection_id' and (not re.fullmatch(rb'[0-9]{1,10}',value) or not 1<=int(value)<=0xffffffff):
        raise ValueError('collection_id: invalid uint32')
    if field=='rpc_url':
        u=urlsplit(value.decode('ascii'))
        if u.scheme!='https' or not u.hostname or u.username or u.password or u.fragment:
            raise ValueError('rpc_url: expected HTTPS endpoint without embedded credentials')
    return value

def unique(data, label):
    if data.count(label)!=1:
        raise ValueError('missing or ambiguous labeled SDK slot')
    return data.index(label)+len(label)

def layout(data):
    pos=unique(data,MARK)
    if pos>=len(data) or data[pos] not in (0,1): raise ValueError('invalid XOR marker')
    spans={}
    for k,(tag,_,width) in SLOTS.items():
        off=unique(data,tag)
        if off+width>=len(data) or data[off+width]!=0:
            raise ValueError(f'{k}: invalid slot width')
        spans[k]=(off,width)
    intervals=sorted([(pos,pos+1)]+[(s,s+w) for s,w in spans.values()])
    if any(a[1]>b[0] for a,b in zip(intervals,intervals[1:])): raise ValueError('overlapping slots')
    return pos,bool(data[pos]),spans

def transform(value,field,direction):
    mask=hashlib.sha256(field.encode('ascii')).digest()[:16]
    return bytes((b-1+direction*mask[i%16])%255+1 for i,b in enumerate(value))

def extract(data,rpc_fallback=None):
    _,active,spans=layout(data)
    result={}
    for k,(off,width) in spans.items():
        raw=data[off:off+width]
        if raw==SLOTS[k][1].ljust(width,b'@'):
            if k=='rpc_url' and rpc_fallback is not None:
                result[k]=validate(k,rpc_fallback)
                continue
            raise ValueError(f'{k}: old SDK slot not provisioned')
        encoded,_,padding=raw.partition(b'\0')
        if any(padding) or encoded.startswith(b'@'):
            raise ValueError(f'{k}: invalid stored encoding')
        result[k]=validate(k,transform(encoded,k,-1) if active else encoded)
    return result,active

def pristine(data):
    _,active,spans=layout(data)
    if active or any(data[off:off+w]!=SLOTS[k][1].ljust(w,b'@') for k,(off,w) in spans.items()):
        raise ValueError('new SDK is not pristine')

def inject(data,values,active):
    pristine(data)
    pos,_,spans=layout(data)
    if set(values)!=set(SLOTS): raise ValueError('all four configuration fields required')
    result=bytearray(data)
    for k,(off,w) in spans.items():
        raw=validate(k,values[k])
        encoded=transform(raw,k,1) if active else raw
        if encoded.startswith(b'@'): raise ValueError(f'{k}: incompatible XOR encoding')
        result[off:off+w]=encoded.ljust(w,b'\0')
    result[pos]=int(active)
    result=bytes(result)
    if extract(result)!=(values,active) or len(result)!=len(data): raise ValueError('configuration round trip failed')
    return result

def config_file(path):
    values={}
    for l in path.read_bytes().splitlines():
        if not l.strip() or l.lstrip().startswith(b'#'): continue
        key,sep,value=l.strip().partition(b'=')
        k=key.decode('ascii')
        if not sep or k not in SLOTS or k in values: raise ValueError('unknown or duplicate provision field')
        values[k]=validate(k,value)
    if set(values)!=set(SLOTS): raise ValueError('all four configuration fields required')
    return values
