"""Private, bounded snapshot for the integrated QEMU RPMB emulator only."""
import fcntl, getpass, hashlib, io, json, os, stat, struct, subprocess, zipfile, zlib
from pathlib import Path as P

MAGIC=b'OCU-QEMU-STATE-1\0'
MAX=256*1024*1024
BL=('bl32.bin','bl32_extra1.bin','bl32_extra2.bin')
BOOT='integrated-v1/verified-boot-lab/boot'
def need(b,msg):
    if not b:raise ValueError(msg)
def digest(b):return hashlib.sha512(b).hexdigest()
def cipher(password,salt):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
    return AESGCM(Scrypt(salt=salt,length=32,n=2**16,r=8,p=1).derive(password))
def password(file,new):
    if file:
        need(file.is_file() and not file.stat().st_mode&0o077,'Use mode 600 for backup password file')
        key=file.read_bytes().rstrip(b'\r\n')
    else:
        need(os.isatty(0),'Supply --password-file on a non-interactive host')
        key=getpass.getpass('Backup passphrase: ').encode()
        if new:need(getpass.getpass('Repeat passphrase: ').encode()==key,'Passphrases differ')
    need(len(key)>=16,'Use at least 16 bytes for the backup passphrase')
    return key
def read_file(p):
    st=p.lstat()
    need(stat.S_ISREG(st.st_mode) and st.st_size<=MAX,'Expected bounded regular file')
    return p.read_bytes()
def rpmb(b):
    need(len(b)==262188 and struct.unpack_from('<I',b)[0]==1 and
         zlib.crc32(b[:-4])==struct.unpack_from('<I',b,len(b)-4)[0],'RPMB emulator size, version or CRC invalid')
def validate_state(state):
    for sub in ('data','secure'):
        p=state/sub
        need(p.is_dir() and not p.is_symlink(),'Missing state directory')
    for f in ('secure/allow-first','secure/rpmb-emu.bin.new'):
        need(not os.path.lexists(state/f),'Unfinished RPMB initialization or write')
    rpmb(read_file(state/'secure/rpmb-emu.bin'))
    for f in ('data/vault.enc','data/vault.checkpoint','data/device.ref'):
        need(read_file(state/f),'Missing or empty enrolled archive')
def scan(state,z=None):
    need(state.is_dir() and not state.is_symlink(),'Invalid state')
    validate_state(state)
    index={}
    total=0
    for p in sorted(state.rglob('*')):
        name=p.relative_to(state).as_posix()
        st=p.lstat()
        need(stat.S_ISDIR(st.st_mode) or (stat.S_ISREG(st.st_mode) and st.st_nlink==1),'Unsafe state entry')
        total+=st.st_size
        need(total<MAX and len(index)<20000,'Snapshot size limit exceeded')
        attrs={k:os.getxattr(p,k).hex() for k in os.listxattr(p) if k.startswith('user.')}
        item=dict(mode=st.st_mode&0o7777,attrs=attrs)
        if stat.S_ISREG(st.st_mode):
            data=read_file(p)
            item['sha512']=digest(data)
            if z:z.writestr('state/'+name,data)
        index[name]=item
    return index
def firmware(folder):
    return {f:digest(read_file((folder/f).resolve(strict=True))) for f in BL}
def idle(state):
    for arg in P('/proc').glob('[0-9]*/cmdline'):
        try:
            cmd=arg.read_bytes().split(b'\0')
        except (FileNotFoundError,PermissionError,ProcessLookupError):continue
        if b'qemu-system-aarch64' in cmd[0] and any(os.fsencode(state) in x for x in cmd):
            raise ValueError('Stop source VM before taking a snapshot')
def capture(old,template,check):
    state=old/'integrated-v1/state'
    boot=old/BOOT
    need(not (old/'BUILD_FAILED').exists(),'Source build incomplete')
    with (boot.parent/'.lock').open('rb') as lock:
        try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:raise ValueError("VM or build active. Stop it before backup.") from None
        idle(state)
        check(boot,template)
        mem=io.BytesIO()
        with zipfile.ZipFile(mem,'w',zipfile.ZIP_STORED) as z:
            z.writestr('template',template)
            files=scan(state,z)
            need(files==scan(state),'State changed during backup')
            idle(state)
            z.writestr('meta',json.dumps(dict(files=files,firmware=firmware(boot),template=digest(template))))
        need(mem.tell()<=MAX,'Backup too large')
        return mem.getvalue()
def save(out,raw,pw):
    salt=os.urandom(16);nonce=os.urandom(12)
    header=MAGIC+salt+nonce
    sealed=cipher(pw,salt).encrypt(nonce,raw,header)
    with out.open('xb') as f:
        f.write(header);f.write(sealed);f.flush();os.fsync(f.fileno())
def load(src,pw):
    from cryptography.exceptions import InvalidTag
    need(src.stat().st_size<=MAX+128,'Oversize backup')
    b=src.read_bytes()
    i=len(MAGIC)
    need(b.startswith(MAGIC) and len(b)>i+44,'Unknown or truncated backup')
    try:return cipher(pw,b[i:i+16]).decrypt(b[i+16:i+28],b[i+28:],b[:i+28])
    except InvalidTag:raise ValueError('Incorrect password or modified backup') from None
def restore(raw,tmp,op):
    state=tmp/'state'
    state.mkdir(mode=0o700)
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        need(all(i.compress_type==zipfile.ZIP_STORED for i in z.infolist()),'Unexpected archive encoding')
        meta=json.loads(z.read('meta'))
        need(meta['firmware']==firmware(op/'out/bin'),'OP-TEE firmware changed; separate migration required')
        template=z.read('template')
        need(digest(template)==meta['template'],'Template mismatch')
        for n,item in sorted(meta['files'].items()):
            need(n and all(x not in ('','.','..') for x in n.split('/')) and not P(n).is_absolute(),'Unsafe name')
            p=state/n
            if 'sha512' in item:
                b=z.read('state/'+n)
                need(digest(b)==item['sha512'],'File mismatch')
                with p.open('xb') as f:f.write(b)
            else:p.mkdir()
            for k,v in item['attrs'].items():
                need(k.startswith('user.'),'Unexpected attribute')
                os.setxattr(p,k,bytes.fromhex(v))
            p.chmod(item['mode'])
        need(scan(state)==meta['files'],'State attributes not preserved')
        return template,meta
