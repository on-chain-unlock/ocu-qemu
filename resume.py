"""Complete an interrupted, backup-based Minimal update."""
import argparse,fcntl,os,subprocess,sys,tempfile
from pathlib import Path
from types import SimpleNamespace
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import build as b

def resume(op,backup,out,password=None):
    a=SimpleNamespace(out=out,profile='qemu',mode='update',optee_root=op,
                      previous=backup,password_file=password)
    boot=out/b.snapshot.BOOT
    flag=out/'BUILD_FAILED'
    ready=boot.parent/'BOOT_READY'
    def guard():
        b.require(flag.is_file() and backup.is_file(),'Expected failed update and original encrypted backup')
        for p in (out/'deployment-mode',out/'integrated-v1/state'):
            b.require(not os.path.lexists(p),'Destination already initialized')
        expected=b.sha(backup)+' '+b.sha(out/'prepared/manifest.json')
        b.require((out/'resume.sha512').read_text()==expected,'Backup or manifest differs from update inputs')
    guard()
    if not ready.is_file():
        b.run(['bash','lab.sh','build'],cwd=HERE/'qemu',
              env={**os.environ,'OPTEE_ROOT':str(op),'UPDATE':str(out)})
    with (boot.parent/'.lock').open('rb') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        guard()
        b.require(ready.is_file(),'Missing BOOT_READY')
        b.run(['sha512sum','--quiet','-c','LAB-SHA512SUMS'],cwd=boot)
        for folder in (out/'prepared',out/'integrated-v1/prepared'):
            b.run([sys.executable,HERE/'lib/ocu-update.py','verify','--out',folder])
        for name in ('rootfs.squashfs','rootfs.verity'):
            b.require(b.sha(boot/name)==b.sha(out/'integrated-v1/prepared'/name),'Boot root mismatch')
        with tempfile.TemporaryDirectory(dir=out) as d:
            tmp=Path(d)
            identity=b.recover(a,tmp)
            root=b.Root(out/'prepared/ocu-rootfs.cpio.gz')
            b.require(b.slots.extract(root.regular(b.SDK).data)==identity,'Identity mismatch')
            b.require(root.regular('opt/ocu/test.cfg').data==a.lab_config,'Token config mismatch')
            b.require(b.snapshot.digest(root.regular('usr/sbin/tee-supplicant').data)==a.supp_hash,'Emulator mismatch')
            b.finalize(a,tmp)
        flag.unlink()
    print('OCU UPDATE VERIFIED')

if __name__=='__main__':
    os.umask(0o077)
    parser=argparse.ArgumentParser(description=__doc__)
    for key in ('optee_root','backup','output'):
        parser.add_argument(key,type=Path)
    parser.add_argument('--password-file',type=Path)
    x=parser.parse_args()
    try:
        resume(x.optee_root.resolve(),x.backup.resolve(),x.output.resolve(),x.password_file)
    except (ValueError,OSError,EOFError,subprocess.CalledProcessError) as e:
        sys.exit('Resume stopped: '+str(e))
