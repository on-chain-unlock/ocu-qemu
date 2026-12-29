#!/usr/bin/env python3
"""OCU image builder for the integrated QEMU lab."""
import argparse, getpass, hashlib, json, os, re, runpy, shutil, subprocess as sp, sys, tempfile
from pathlib import Path as P
here=P(__file__).resolve().parent
lib=here/'lib'
sys.path.insert(0,str(lib))
from rootfs import Root
sys.path.insert(0,str(here))
import slots, snapshot

u=runpy.run_path(str(lib/'ocu-update.py'))
SDK,TA,APP=[u[k] for k in ('SDK','TA','PARENT')]
run,sha=u['run'],u['sha']
def require(ok,msg):
    if not ok: raise ValueError(msg)
def cmd(*args):
    return sp.check_output(list(map(str,args)))
def ask(value,label,default=None):
    if value:return value
    require(sys.stdin.isatty(),'Missing '+label)
    return input(label+(' ['+str(default)+']' if default else '')+': ').strip() or default
def path(x,label,default=None):
    v=ask(x,label,default)
    require(v,'Missing '+label)
    return P(v).expanduser().resolve()
def private(p):
    require(p.is_file() and not p.stat().st_mode&0o077,'Private input must be owner-only on Linux (chmod 600)')
def extract_iso(iso,name,dest):
    run(['xorriso','-osirrox','on','-indev',iso,'-extract',name,dest,'-end'])
def previous(p,tmp):
    if p.is_dir():p=p/'ocu-rootfs.cpio.gz'
    if p.suffix.lower()=='.iso':
        d=tmp/'old-app.sq'
        extract_iso(p,'/ocu/ocu.squashfs',d)
        p=d
    with p.open('rb') as f: magic=f.read(4)
    if magic==b'hsqs':return cmd('unsquashfs','-cat',p,SDK)
    if magic==b'\x7fELF':return p.read_bytes()
    return Root(p).regular(SDK).data
def provision(a,tmp):
    explicit=any([a.serial,a.rpc,a.collection,a.key_file])
    require(not (explicit and a.config),'Choose one personalization source')
    if not explicit and not a.config:
        mode=ask(None,'Provisioning (manual/config)','manual')
        require(mode in ('manual','config'),'Unknown mode')
        if mode=='config':a.config=path(None,mode)
    if a.config:
        private(a.config)
        return slots.config_file(a.config),True
    if a.key_file:
        private(a.key_file)
        key=a.key_file.read_bytes().rstrip(b'\r\n')
    else:
        require(sys.stdin.isatty(),'Use --key-file for automation')
        key=getpass.getpass('Device key: ').encode()
    return dict(serial_number=ask(a.serial,'Serial').encode(),device_key=key,
                collection_id=ask(a.collection,'Collection ID').encode(),
                rpc_url=ask(a.rpc,'Matrix HTTPS RPC').encode()),True
def parent(a,tmp):
    if a.parent.is_file():return a.parent
    project=tmp/'project'
    project.mkdir()
    for name in ['CMakeLists.txt','include','deps','example']:
        src=a.parent/name
        require(not src.is_symlink() and not any(p.is_symlink() for p in src.rglob('*')),'Use self-contained source')
        if src.is_dir():shutil.copytree(src,project/name)
        else:shutil.copyfile(src,project/name)
    link=project/'bin/linux-arm64/libcoresdk.so'
    link.parent.mkdir(parents=True,exist_ok=True)
    shutil.copyfile(a.sdk,link)
    out=tmp/'build'
    run(['cmake','-S',project,'-B',out,'-DCMAKE_SYSTEM_NAME=Linux','-DCMAKE_SYSTEM_PROCESSOR=aarch64',
         '-DCMAKE_CXX_COMPILER='+a.compiler,'-DCMAKE_BUILD_TYPE=Release','-DCMAKE_SKIP_RPATH=ON'])
    run(['cmake','--build',out,'--target','ocu_example','-j2'])
    return out/'ocu_example'
def validate_elf(p,sdk=False):
    u['elf'](p.read_bytes(),{3} if sdk else {2,3})
    d=cmd('readelf','-dW',p)
    if sdk:require(b'SONAME' in d and b'[libcoresdk.so.2]' in d,'SDK SONAME mismatch')
    else:
        require(b'[libcoresdk.so.2]' in d,'Parent must link libcoresdk.so.2')
        for line in d.splitlines():
            if b'RPATH' in line or b'RUNPATH' in line:
                require(line.endswith(b'[$ORIGIN]'),'Rebuild parent without host RPATH')
def assemble_lab(a,exe):
    base=a.base/'ocu-rootfs.cpio.gz' if a.base.is_dir() else a.base
    r=Root(base)
    require(b'ocu:x:1100:1100:' in r.regular('etc/passwd').data,'Minimal factory required')
    require('etc/ocu-init' not in r.entries,'Select the pre-integration CPIO under prepared/')
    require(b'rpmb-emu.bin' in r.regular('usr/sbin/tee-supplicant').data,'Expected persistent QEMU lab template')
    for name in r.entries:
        require(not name.startswith(('opt/ocu/Data/','var/lib/tee/')),'Base contains persistent data')
    if a.mode=='update':
        supp='usr/sbin/tee-supplicant'
        require(snapshot.digest(r.regular(supp).data)==a.supp_hash,'RPMB emulator changed; separate compatibility review required')
        cfg='opt/ocu/test.cfg'
        r.replace(cfg,a.lab_config)
        r.regular(cfg).h[1]=0o100600
    r.replace(APP,exe.read_bytes())
    if a.ta:r.replace(TA,a.ta.read_bytes())
    r.replace(SDK,a.sdk.read_bytes())
    return r
def qemu(a,tmp,exe,configured):
    r=assemble_lab(a,exe)
    clean=tmp/'base.cpio.gz'
    r.write(clean)
    old=tmp/'ref.so'
    old.write_bytes(configured)
    out=a.out/'prepared'
    def update(*args):run([sys.executable,lib/'ocu-update.py',*args])
    update('prepare','--release',clean,'--old-sdk',old,'--lab-unsigned','--out',out)
    update('verify','--out',out,'--tamper-test')
    require(Root(out/'ocu-rootfs.cpio.gz').regular(SDK).data==configured,'Personalization mismatch')
    if a.mode=='update' and a.previous.is_file():
        (a.out/'resume.sha512').write_text(sha(a.previous)+' '+sha(out/'manifest.json'))
    if not a.prepare_only:
        run(['bash','lab.sh','build'],cwd=here/'qemu',env={**os.environ,'UPDATE':str(a.out),'OPTEE_ROOT':str(a.optee_root)})
        check=cmd('unsquashfs','-cat',a.out/'integrated-v1/verified-boot-lab/boot/rootfs.squashfs',SDK)
        require(check==configured,'Boot SDK mismatch')
def check_init(actual, *, predecessor=False):
    if actual == (here/'qemu/init').read_bytes():
        return
    # Original reviewed OCU QEMU 2.0.0 init
    legacy = '21e51fbb78daf3fa2d683be156858249f75da656c0b3c47862b0db1b3254d774'
    require(predecessor and hashlib.sha256(actual).hexdigest()==legacy,
            'Unexpected init: use the original trusted builder for backup')

def check_image(boot,root,*,predecessor=False):
    for name in (SDK,TA,APP,'usr/sbin/tee-supplicant','opt/ocu/test.cfg'):
        require(cmd('unsquashfs','-cat',boot/'rootfs.squashfs',name)==root.regular(name).data,'Image mismatch '+name)
    check_init(cmd('unsquashfs','-cat',boot/'rootfs.squashfs','etc/ocu-init'),predecessor=predecessor)
def capture(old):
    template=old/'prepared/ocu-rootfs.cpio.gz'
    def check(boot,data):
        root=Root(template)
        check_image(boot,root,predecessor=True)
        require(data==template.read_bytes(),'Template changed')
        slots.extract(root.regular(SDK).data)
    return snapshot.capture(old,snapshot.read_file(template),check)
def recover(a,tmp):
    old=a.previous
    if a.profile=='qemu':
        raw=capture(old) if old.is_dir() else snapshot.load(old,snapshot.password(a.password_file,False))
        source,a.meta=snapshot.restore(raw,tmp,a.optee_root)
        prior=tmp/'previous.cpio.gz'
        prior.write_bytes(source)
        old_root=Root(prior)
        require(b'ocu:x:1100:1100:' in old_root.regular('etc/passwd').data,'Legacy UID. Use fresh provisioning in a new directory.')
        a.ta=tmp/P(TA).name
        a.ta.write_bytes(old_root.regular(TA).data)
        a.lab_config=old_root.regular('opt/ocu/test.cfg').data
        a.supp_hash=snapshot.digest(old_root.regular('usr/sbin/tee-supplicant').data)
        return slots.extract(old_root.regular(SDK).data)
def finalize(a,tmp):
    state=a.out/'integrated-v1/state'
    state.parent.mkdir(exist_ok=True)
    if a.mode=='update':
        boot=a.out/snapshot.BOOT
        require(snapshot.firmware(boot)==a.meta['firmware'],'Firmware mismatch')
        check_image(boot,Root(a.out/'prepared/ocu-rootfs.cpio.gz'))
        require(cmd('unsquashfs','-cat',boot/'rootfs.squashfs',TA)==a.ta.read_bytes(),'TA mismatch')
        require(not state.exists(),'Existing destination state')
        (tmp/'state').rename(state)
        require(snapshot.scan(state)==a.meta['files'],'State mismatch')
    else:
        state.mkdir()
        (state/'data').mkdir()
        (state/'secure').mkdir()
        (state/'secure/allow-first').touch()
    (a.out/'deployment-mode').write_text(a.mode)
def main():
    os.umask(0o077)
    os.environ['LC_ALL']='C'
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--optee-root',type=P,help='Configured OP-TEE workspace for full QEMU builds')
    ap.add_argument('--profile',choices=['qemu'])
    ap.add_argument('--base',type=P,help='Target system for provision/update: QEMU pre-integration CPIO')
    ap.add_argument('--previous',type=P,help='Source identity and TA: stopped QEMU deployment or encrypted snapshot')
    for k in ['out','parent','sdk','ta','ca','sign-key','public-key','config','key-file']:
        ap.add_argument('--'+k,type=P)
    for k in ['serial','rpc','collection','iso-sha512']:ap.add_argument('--'+k)
    ap.add_argument('--compiler',default='aarch64-linux-gnu-g++')
    ap.add_argument('--prepare-only',action='store_true',help='QEMU only, skip kernel rebuild')
    ap.add_argument('--mode',choices=['provision','backup','update'])
    ap.add_argument('--password-file',type=P)
    a=ap.parse_args()
    a.profile=ask(a.profile,'Profile (qemu)','qemu')
    require(a.profile in ['qemu','debian'],'Invalid profile')
    q=a.profile=='qemu'
    require(q,'Use the separate experimental builder for Debian')
    a.mode=ask(a.mode,'Mode (provision/backup/update)')
    require(a.mode in ('provision','backup','update'),'Invalid mode')
    if a.mode=='provision':
        require(not (a.previous or a.password_file),'Provision requires new credentials')
    else:
        require(not any([a.config,a.serial,a.rpc,a.key_file,a.collection,a.ta,a.prepare_only]),'Cannot override identity or TA during update')
        a.previous=path(a.previous,'Previous deployment or backup')
        require(a.previous.exists(),'Missing predecessor')
        if a.mode=='backup':
            require(not a.base,'Backup takes no base image')
            require(q and a.previous.is_dir(),'Backup requires a stopped QEMU deployment')
            dest=path(a.out,'New encrypted backup file')
            require(not dest.exists() and a.previous not in dest.parents,'Choose a new file outside source')
            pw=snapshot.password(a.password_file,True)
            raw=capture(a.previous)
            snapshot.save(dest,raw,pw)
            require(snapshot.load(dest,pw)==raw,'Readback failed')
            print('Backup verified:',dest)
            return
        require(not a.password_file or (q and a.previous.is_file()),'Password applies only to encrypted backups')
    a.base=path(a.base,'Lab CPIO or prepared directory' if q else 'Debian ARM64 ISO')
    if q and a.base.is_dir():a.base=a.base/'ocu-rootfs.cpio.gz'
    require(a.base.is_file(),'Missing base image')
    if q and not a.prepare_only:
        a.optee_root=path(a.optee_root,'Configured OP-TEE workspace')
        for f in ('linux/.config','out/bin/bl1.bin','u-boot/tools/mkimage','qemu/build/qemu-system-aarch64'):
            require((a.optee_root/f).is_file(),'Missing OP-TEE workspace file: '+f)
    a.sdk=path(a.sdk,'Pristine CoreSDK .so')
    a.parent=path(a.parent,'Parent executable or OCU CMake source directory')
    a.out=path(a.out,'New private output directory')
    require(not a.previous or a.previous not in a.out.parents,'Output must be outside source')
    require(not a.out.exists(),'Choose a new output directory')
    require(not (a.parent.is_dir() and a.parent in a.out.parents),'Choose output outside parent sources')
    for t in ['mksquashfs','unsquashfs','veritysetup','readelf']+([] if q else ['openssl','xorriso']):
        u['tool'](t)
    validate_elf(a.sdk,True)
    clean=a.sdk.read_bytes()
    slots.pristine(clean)
    a.out.parent.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=a.out.parent) as temp:
        tmp=P(temp)
        values,active=(recover if a.mode=='update' else provision)(a,tmp)
        configured=slots.inject(clean,values,active)
        print('Four fields verified. XOR enabled:',active)
        exe=parent(a,tmp)
        validate_elf(exe)
        with u['output_dir'](a.out):
            qemu(a,tmp,exe,configured)
            if q:finalize(a,tmp)
    print('Complete:',a.out)
if __name__=='__main__':
    try:main()
    except (OSError,ValueError,sp.CalledProcessError,EOFError,ImportError) as e:
        sys.exit('Build stopped: '+str(e))
