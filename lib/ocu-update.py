#!/usr/bin/env python3
"""Prepare OCU 2.0.0 update artifacts. Never writes installed devices or partitions."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
from contextlib import contextmanager
from rootfs import Root
import slots

SDK='opt/ocu/libcoresdk.so.2.0.0'
PARENT='opt/ocu/ocu_example'
TA='lib/optee_armtz/4f435530-5345-4355-5245-454e434c5631.ta'

def sha(path):
    with path.open('rb') as f: return hashlib.file_digest(f,'sha512').hexdigest()
def digest(data): return hashlib.sha512(data).hexdigest()
def run(cmd,**kw):
    return subprocess.run([str(x) for x in cmd],check=True,**kw)
def tool(name):
    exe=shutil.which(name)
    if not exe: raise ValueError(f'{name} missing; see README')
    return exe
def elf(data,kind):
    if len(data)<64 or data[:6]!=b'\x7fELF\x02\x01' or struct.unpack_from('<H',data,18)[0]!=183 or struct.unpack_from('<H',data,16)[0] not in kind:
        raise ValueError('expected ARM64 ELF binary')
def paths(a):
    return tuple(getattr(a,k) for k in ('sdk_path','parent_path','ta_path'))
def check_payload(root,a):
    sdk,parent,ta=paths(a)
    for name in paths(a):
        if not root.regular(name).data: raise ValueError(f'{name}: empty file')
    elf(root.regular(sdk).data,{3});elf(root.regular(parent).data,{2,3})
    if not root.regular(parent).h[1]&0o111: raise ValueError('parent executable bit missing')
    return root.regular(sdk).data

@contextmanager
def output_dir(path):
    path=path.absolute()
    path.parent.mkdir(parents=True,exist_ok=True)
    path.mkdir(mode=0o700) # exclusive; never overwrite existing release
    try:
        yield path
    except BaseException:
        # Keep partially built images private and visibly incomplete.
        # No manifest is published before a successful build.
        (path/'BUILD_FAILED').touch()
        raise

def authenticated_release(a,local):
    if a.lab_unsigned:
        if a.release_key or a.release_signature: raise ValueError('choose signature verification or --lab-unsigned')
        return False
    if not a.release_key or not a.release_signature: raise ValueError('producer release public key and signature required, or --lab-unsigned for QEMU')
    run([tool('openssl'),'dgst','-sha512','-verify',a.release_key,'-signature',a.release_signature,local])
    return True

def read_old(a):
    if a.config:
        if a.rpc_fallback: raise ValueError('--rpc-fallback applies only to migration')
        return slots.config_file(a.config),not a.no_xor
    if a.no_xor: raise ValueError('cannot change XOR mode during migration')
    source=a.old_sdk.read_bytes() if a.old_sdk else Root(a.old_rootfs).regular(a.sdk_path).data
    elf(source,{3})
    return slots.extract(source,a.rpc_fallback.encode('ascii') if a.rpc_fallback else None)

def link_check(root,a):
    import posixpath
    name=a.sdk_path
    folder=posixpath.dirname(name)
    for short in ('libcoresdk.so','libcoresdk.so.2'):
        e=root.entries.get(posixpath.join(folder,short))
        if not e or not stat.S_ISLNK(e.h[1]) or posixpath.normpath(posixpath.join(folder,e.data.decode('utf-8')))!=name:
            raise ValueError(f'{short}: missing or not pointing to SDK slot')

def verity_args(v):
    return ['--no-superblock','--format=1','--hash=sha256','--data-block-size=4096','--hash-block-size=4096','--data-blocks='+str(v['data_blocks']),'--salt='+v['salt']]

def check_verity(out,v,image=None,expect_failure=False):
    if not re.fullmatch('[0-9a-f]{64}',v['root_hash']) or not re.fullmatch('[0-9a-f]{64}',v['salt']) or type(v['data_blocks'])!=int or v['data_blocks']<=0: raise ValueError('invalid verity manifest')
    image=image or out/'rootfs.squashfs'
    if image.stat().st_size!=v['data_blocks']*4096: raise ValueError('data size mismatch')
    cmd=[tool('veritysetup'),*verity_args(v),'verify',image,out/'rootfs.verity',v['root_hash']]
    if expect_failure:
        r=subprocess.run([str(x) for x in cmd],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        if r.returncode==0:raise ValueError('modified data unexpectedly verified')
        print('Modified data rejected by veritysetup (disposable copy).')
    else:run(cmd)

def verity(root,out):
    image=out/'rootfs.squashfs';tree=out/'rootfs.verity'
    # mksquashfs >= 4.6 with -tar support. Preserve CPIO modes and ownership.
    with subprocess.Popen([tool('mksquashfs'),'-',str(image),'-tar','-noappend','-comp','gzip','-processors','2','-no-progress'],stdin=subprocess.PIPE) as proc:
        try:
            root.write_tar(proc.stdin)
            proc.stdin.close()
        except BaseException:
            proc.kill();proc.wait();raise
        if proc.wait()!=0: raise ValueError('mksquashfs failed')
    size=image.stat().st_size
    if size==0: raise ValueError('empty filesystem')
    with image.open('ab') as f: f.write(bytes(-size%4096))
    v={'format':1,'hash':'sha256','block_size':4096,'hash_start_block':0,'data_blocks':image.stat().st_size//4096,'salt':secrets.token_hex(32)}
    tree.touch(mode=0o600,exist_ok=False)
    r=run([tool('veritysetup'),*verity_args(v),'format',image,tree],stdout=subprocess.PIPE,text=True,env={**os.environ,'LC_ALL':'C'})
    m=re.findall(r'^Root hash:\s+([0-9a-fA-F]{64})\s*$',r.stdout,re.M)
    if len(m)!=1: raise ValueError('veritysetup did not return a root hash')
    v['root_hash']=m[0].lower()
    check_verity(out,v)
    return v

def prepare(a):
    if a.initramfs_only and not a.lab_unsigned: raise ValueError('--initramfs-only is for lab only')
    if not a.initramfs_only:
        tool('mksquashfs');tool('veritysetup')
    if not a.lab_unsigned and (not a.release_key or not a.release_signature):
        raise ValueError('release signature and public key required')
    values,active=read_old(a)
    with output_dir(a.out) as out:
        # Verify the exact private copy that is parsed, not the original path.
        local=out/'.release.cpio.gz'
        shutil.copyfile(a.release,local)
        signed=authenticated_release(a,local)
        release_hash=sha(local)
        root=Root(local)
        import posixpath
        app=posixpath.dirname(a.sdk_path)
        for directory in (app+'/Data','var/lib/tee'):
            if any(k.startswith(directory+'/') for k in root.entries):
                raise ValueError('release embeds persistent device data: '+directory)
        if signed and app+'/test.cfg' in root.entries:
            raise ValueError('test.cfg is reserved for laboratory images')
        sdk=check_payload(root,a)
        link_check(root,a)
        new=slots.inject(sdk,values,active)
        root.replace(a.sdk_path,new)
        local.unlink()
        # A producer may integrate its own label application and verified boot.
        # No automatic install, signing or rollback of the current system.
        files={}
        v=None
        if a.initramfs_only or a.lab_unsigned:
            root.write(out/'ocu-rootfs.cpio.gz')
            files['ocu-rootfs.cpio.gz']=sha(out/'ocu-rootfs.cpio.gz')
        if not a.initramfs_only:
            v=verity(root,out)
            for name in ('rootfs.squashfs','rootfs.verity'): files[name]=sha(out/name)
        manifest={
            'schema':'ocu-update-1','state':'PREPARED_NOT_AUTHORIZED','laboratory':a.lab_unsigned,
            'release_authenticated':signed,'release_sha512':release_hash,'release_version':a.version,
            'format':'newc-gzip' if a.initramfs_only else 'squashfs+dm-verity',
            'personalization':{'fields':list(slots.SLOTS),'legacy_xor':active},
            'binaries_sha512':{k:digest(root.regular(k).data) for k in paths(a)},
            'artifacts_sha512':files,'verity':v,
        }
        tmp=out/'manifest.json.pending'
        tmp.write_text(json.dumps(manifest,indent=2,sort_keys=True)+'\n')
        tmp.replace(out/'manifest.json')
    print('Four configuration fields verified; legacy XOR:', 'enabled' if active else 'disabled')
    print('Prepared:',out,'(manufacturer authorization pending)')
    if v:print('dm-verity root hash:',v['root_hash'])

def verify(a):
    out=a.out
    path=out/'manifest.json'
    if (out/'BUILD_FAILED').exists(): raise ValueError('incomplete package')
    if bool(a.manifest_key)!=bool(a.manifest_signature): raise ValueError('provide both authorization public key and signature')
    if a.manifest_key:
        run([tool('openssl'),'dgst','-sha512','-verify',a.manifest_key,'-signature',a.manifest_signature,path])
    m=json.loads(path.read_text())
    if m['schema']!='ocu-update-1' or m['state']!='PREPARED_NOT_AUTHORIZED': raise ValueError('unexpected manifest')
    artifacts=m['artifacts_sha512']; expected={'rootfs.squashfs','rootfs.verity'} if m['verity'] else {'ocu-rootfs.cpio.gz'}
    if set(artifacts) not in (expected,expected|{'ocu-rootfs.cpio.gz'}): raise ValueError('unexpected artifact list')
    for k,h in artifacts.items():
        if not re.fullmatch('[0-9a-f]{128}',h) or sha(out/k)!=h: raise ValueError('artifact digest mismatch: '+k)
    if m['verity']:
        check_verity(out,m['verity'])
        if a.tamper_test:
            with tempfile.TemporaryDirectory(prefix='.verity-test-',dir=out) as d:
                test=Path(d)/'modified.squashfs'
                shutil.copyfile(out/'rootfs.squashfs',test)
                with test.open('r+b') as f:
                    byte=f.read(1);f.seek(0);f.write(bytes([byte[0]^1]))
                check_verity(out,m['verity'],test,True)
    elif a.tamper_test:raise ValueError('no verity artifact for tamper test')
    print('Artifacts verified.' if m['verity'] else 'Lab archive verified (no dm-verity).')
    print('Manifest signature verified.' if a.manifest_key else 'Manifest is unsigned/unverified.')
    print('No platform boot or access-control guarantee is implied.')

def lab_release(a):
    root=Root(a.base)
    check_payload(root,a);link_check(root,a)
    data=a.pristine_sdk.read_bytes()
    elf(data,{3});slots.pristine(data)
    root.replace(a.sdk_path,data)
    if a.parent: root.replace(a.parent_path,a.parent.read_bytes())
    if a.ta:root.replace(a.ta_path,a.ta.read_bytes())
    check_payload(root,a)
    # Only for the known QEMU fixture. No claims about released application.
    os.umask(0o077)
    if a.output.exists(): raise ValueError('release output already exists')
    with a.output.open('xb') as f: pass
    root.write(a.output)
    print('Prepared unsigned lab release:',a.output)
def common(p):
    p.add_argument('--sdk-path',default=SDK)
    p.add_argument('--parent-path',default=PARENT)
    p.add_argument('--ta-path',default=TA)
def main():
    os.umask(0o077)
    p=argparse.ArgumentParser(description=__doc__)
    sp=p.add_subparsers(dest='command',required=True)
    s=sp.add_parser('prepare');common(s)
    s.add_argument('--release',type=Path,required=True)
    s.add_argument('--release-key',type=Path)
    s.add_argument('--release-signature',type=Path)
    s.add_argument('--lab-unsigned',action='store_true')
    s.add_argument('--initramfs-only',action='store_true')
    source=s.add_mutually_exclusive_group(required=True)
    source.add_argument('--old-sdk',type=Path)
    source.add_argument('--old-rootfs',type=Path)
    source.add_argument('--config',type=Path)
    s.add_argument('--rpc-fallback')
    s.add_argument('--no-xor',action='store_true')
    s.add_argument('--version',default='2.0.0')
    s.add_argument('--out',type=Path,required=True)
    s=sp.add_parser('verify')
    s.add_argument('--out',type=Path,required=True)
    s.add_argument('--tamper-test',action='store_true')
    s.add_argument('--manifest-key',type=Path)
    s.add_argument('--manifest-signature',type=Path)
    s=sp.add_parser('lab-release');common(s)
    s.add_argument('--base',type=Path,required=True)
    s.add_argument('--pristine-sdk',type=Path,required=True)
    s.add_argument('--ta',type=Path)
    s.add_argument('--parent',type=Path)
    s.add_argument('--output',type=Path,required=True)
    a=p.parse_args()
    {'prepare':prepare,'verify':verify,'lab-release':lab_release}[a.command](a)
if __name__=='__main__':
    try: main()
    except (OSError,ValueError,KeyError,TypeError,subprocess.CalledProcessError) as e:
        # No raw slot values in errors. Avoid printing repr of an invalid config.
        print('OCU update failed:',str(e) if isinstance(e,ValueError) and not isinstance(e,UnicodeError) else type(e).__name__,file=sys.stderr)
        sys.exit(1)
