#!/usr/bin/env python3
"""Build a redistributable candidate from a reviewed factory root or a private runtime."""
import os,sys,stat,tempfile,zipfile,hashlib,subprocess,shutil
from pathlib import Path as P
here=P(__file__).resolve().parent
sys.path.insert(0,str(here))
import build as b
from rootfs import Root,Entry
from snapshot import BOOT
need=b.require
SUP='usr/sbin/tee-supplicant'
FILES='tools/image.py THIRD_PARTY_NOTICES.md RELEASE.md .gitignore .gitattributes MINIMAL.md test_minimal.py harden.py kit.py README.md QUICKSTART.md UPDATES.md SECURITY.md resume.py ocu.sh START.md build.py snapshot.py ocu-build.sh test.py test_backup.py test_labels.py test_update.py test_kit.py lib/ocu-update.py lib/rootfs.py lib/slots.py qemu/boot.sh qemu/init qemu/lab.sh qemu/labelled.py qemu/load.c qemu/pack.py qemu/policy.py'.split()
FILES.extend(sorted(str(p.relative_to(here)) for p in (here/'third-party').rglob('*') if p.is_file()))
def archive(out,files):
    need(not out.exists(),'Output already exists')
    out.parent.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=out.parent) as tmp:
        zpath=P(tmp)/'new.zip'
        with zipfile.ZipFile(zpath,'w',zipfile.ZIP_DEFLATED) as z:
            for name,p in files.items():
                need(p.is_file() and not p.is_symlink(),'Missing or linked input '+name)
                z.write(p,'OCU-Kit/'+name)
            lines=[hashlib.sha512(p.read_bytes()).hexdigest()+'  '+n for n,p in files.items() if not n.startswith('unit/') and n!='images/factory.cpio.gz']
            z.writestr('OCU-Kit/SHA512SUMS','\n'.join(sorted(lines))+'\n')
        with zipfile.ZipFile(zpath) as z:need(not z.testzip(),'ZIP readback error')
        os.link(zpath,out)
    print(out,b.sha(out))
def check_base(root):
    for name,e in root.entries.items():
        need(not name.startswith(('opt/ocu/','var/lib/tee/','etc/ocu-')) and
             P(name).name not in ('test.cfg','rpmb-emu.bin','vault.enc','device.ref','ocu_example',P(b.TA).name)
             and 'libcoresdk.so' not in name and b'OCUCFG1|KEY|' not in e.data,'Unexpected device data in factory root: '+name)
    root.regular(SUP)
def distribution(op,lab,out):
    base=op/'out-br/images/rootfs.cpio.gz'
    with tempfile.TemporaryDirectory() as t:
        copy=P(t)/'factory.gz'
        shutil.copyfile(base,copy)
        r=Root(copy)
        check_base(r)
        # Read exactly one path from the previous lab. Never include a personalized archive.
        supp=b.cmd('unsquashfs','-cat',lab/BOOT/'rootfs.squashfs',SUP)
        b.u['elf'](supp,{2,3})
        need(b'rpmb-emu.bin' in supp,'Expected persistent emulator')
        r.replace(SUP,supp)
        import harden
        harden.clean(r)
        r.write(copy)
        check_base(Root(copy))
        archive(out,{**{n:here/n for n in FILES},'images/factory.cpio.gz':copy})
    print('Private review candidate. Check factory contents and redistribution rights before release.')
def template(base,dest):
    r=Root(base)
    check_base(r)
    ino=max(e.h[0] for e in r.entries.values())
    def add(n,mode=0o100600,data=b'empty'):
        nonlocal ino
        ino+=1
        need(n not in r.entries,'Conflict '+n)
        r.entries[n]=Entry(n,[ino,mode,0,0,1,0,len(data),0,0,0,0,0,0],data)
    for n in ('opt','opt/ocu','opt/ocu/Data','opt/ocu/certs','lib/optee_armtz'):
        if n not in r.entries:add(n,0o40755,b'')
        else:need(stat.S_ISDIR(r.entries[n].h[1]),'Expected directory '+n)
    for n in (b.APP,b.SDK):add(n,0o100700)
    for n in ('opt/ocu/libcoresdk.so','opt/ocu/libcoresdk.so.2'):add(n,0o120777,P(b.SDK).name.encode())
    add(b.TA,0o100644)
    add('opt/ocu/test.cfg')
    add('opt/ocu/certs/cacert.pem')
    r.write(dest)
def runtime(root,out):
    need((root/'deployment-mode').read_text().strip()=='provision','Private runtime only for fresh provision')
    work=root/'integrated-v1'
    boot=root/BOOT
    need((boot.parent/'BOOT_READY').is_file() and not (root/'BUILD_FAILED').exists(),'Incomplete build')
    need(not any((work/'state/data').iterdir()) and [p.name for p in (work/'state/secure').iterdir()]==['allow-first'],'Export before first boot only')
    b.check_image(boot,Root(root/'prepared/ocu-rootfs.cpio.gz'))
    b.run(['sha512sum','-c','LAB-SHA512SUMS'],cwd=boot)
    names='bl1.bin bl2.bin bl31.bin bl32.bin bl32_extra1.bin bl32_extra2.bin bl33.bin Image uImage empty.cpio.gz rootfs.cpio.uboot rootfs.squashfs rootfs.verity LAB-SHA512SUMS rootfs-tampered.squashfs'.split()
    files={n:here/n for n in FILES}
    rel=['deployment-mode','integrated-v1/verified-boot-lab/BOOT_READY','integrated-v1/state/secure/allow-first']+[BOOT+'/'+n for n in names]+['prepared/'+n for n in ('manifest.json','ocu-rootfs.cpio.gz','rootfs.squashfs','rootfs.verity')]
    rel.append('integrated-v1/verified-boot-lab/.lock')
    files.update({'unit/'+n:root/n for n in rel})
    archive(out,files)
    print('PRIVATE: contains device credentials. Extract once in a new private directory.')
def main(args):
    os.umask(0o077)
    need(args,'See START.md')
    action,*args=args
    if action=='pack':
        op,lab,out=map(P,args)
        return distribution(op,lab,out)
    if action=='runtime':
        return runtime(*map(P,args))
    if action=='run':
        op,unit=map(P,args)
        state=unit/'integrated-v1/state'
        if (state/'secure/allow-first').is_file() and not (state/'secure/rpmb-emu.bin').exists():
            (state/'data').mkdir(exist_ok=True)
        return b.run(['bash',here/'qemu/lab.sh','run'],env={**os.environ,'UPDATE':str(unit.resolve()),'OPTEE_ROOT':str(op.resolve())})
    need(action in ('provision','update'),'See START.md')
    import argparse
    parser=argparse.ArgumentParser()
    for key in ('optee-root','parent','sdk','out','ca'):
        parser.add_argument('--'+key,type=P,required=True)
    if action=='update':
        parser.add_argument('--previous',type=P,required=True)
        parser.add_argument('--password-file',type=P)
    else:
        parser.add_argument('--ta',type=P,required=True)
        parser.add_argument('--runtime-zip',type=P)
        parser.add_argument('--token',type=int,required=True)
        parser.add_argument('--config',type=P)
    a=parser.parse_args(args)
    with tempfile.TemporaryDirectory() as t:
        base=P(t)/'base.gz'
        template(here/'images/factory.cpio.gz',base)
        r=Root(base)
        ca=a.ca.read_bytes()
        need(b'BEGIN CERTIFICATE' in ca and b'PRIVATE KEY' not in ca,'Invalid CA')
        r.replace('opt/ocu/certs/cacert.pem',ca)
        if action=='provision':
            need(0<a.token<=4294967295 and a.ta.name==P(b.TA).name and a.ta.stat().st_size>0,'Expected signed lab TA and token')
            r.replace('opt/ocu/test.cfg',f'token_id_override={a.token}\n'.encode())
        r.write(base)
        opts=['bash',here/'ocu-build.sh','--mode',action,'--profile','qemu','--base',base]
        for k,v in vars(a).items():
            if k not in ('token','ca','runtime_zip') and v is not None:opts+=['--'+k.replace('_','-'),v]
        b.run(opts)
        if getattr(a,"runtime_zip",None):runtime(a.out,a.runtime_zip)
if __name__=='__main__':
    try:main(sys.argv[1:])
    except (ValueError,OSError,subprocess.CalledProcessError) as e:sys.exit(str(e))
