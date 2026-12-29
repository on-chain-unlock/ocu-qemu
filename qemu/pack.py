import sys,pathlib,stat,runpy,json,os
P=pathlib.Path
here=P(__file__).resolve().parent
installer,src,out=map(P,sys.argv[1:])
sys.path.insert(0,str(installer))
u=runpy.run_path(str(installer/'ocu-update.py'))
from labelled import Root, Entry
r=Root(src/'ocu-rootfs.cpio.gz')
if b'ocu:x:1100:1100:' not in r.regular('etc/passwd').data:raise ValueError('Refusing legacy lab')
m=json.loads((src/'manifest.json').read_text())
if not m['laboratory']: raise ValueError('Lab images only')
for k in ('PARENT','TA','SDK'):
 n=u[k]
 if u['digest'](r.regular(n).data)!=m['binaries_sha512'][n]:raise ValueError(n)
if b'rpmb-emu.bin' not in r.regular('usr/sbin/tee-supplicant').data: raise ValueError('Missing persistent RPMB emulator')
def add(name,data,mode=0o100755):
 old=r.entries.get(name)
 if old and (stat.S_ISDIR(old.h[1]) or old.h[4]!=1):raise ValueError(name)
 r.entries[name]=Entry(name,[max(e.h[0] for e in r.entries.values())+1,mode,0,0,1,0,len(data),0,0,0,0,0,0],data)
# Secure exec ignores LD_LIBRARY_PATH on domain transitions.
for name in ('usr/lib/libcoresdk.so.2','lib/libcoresdk.so.2'):
 parent=name.rsplit('/',1)[0]
 if parent not in r.entries or not stat.S_ISDIR(r.entries[parent].h[1]):continue
 if name in r.entries and not stat.S_ISLNK(r.entries[name].h[1]):raise ValueError('Conflicting SDK '+name)
 add(name,b'/opt/ocu/libcoresdk.so.2.0.0',0o120777)
add('etc/ocu-init',(here/'init').read_bytes())
add('etc/ocu-load',(out.parent/'load').read_bytes())
add('etc/ocu.policy',(out.parent/'policy.bin').read_bytes(),0o100600)
add('etc/resolv.conf',b'/run/resolv.conf',0o120777)
add('opt/ocu/access_log.txt',b'Data/access_log.txt',0o120777)
for name in ['run','tmp','opt/ocu/Data','var']:
 if name not in r.entries:add(name,b'',0o40755)
if 'var/lib' not in r.entries and stat.S_ISDIR(r.entries['var'].h[1]):add('var/lib',b'',0o40755)
if 'var/lib' in r.entries and stat.S_ISDIR(r.entries['var/lib'].h[1]) and 'var/lib/tee' not in r.entries:add('var/lib/tee',b'',0o40755)
for n,e in r.entries.items():
 if n=='opt/ocu' or n.startswith('opt/ocu/'):
  if stat.S_ISLNK(e.h[1]):continue
  e.h[2:4]=[0,1100]
  e.h[1]=stat.S_IFMT(e.h[1]) | (0o750 if stat.S_ISDIR(e.h[1]) or n==u['PARENT'] else 0o640)
r.regular('etc/ocu-load').h[1]=0o100700
r.regular('usr/sbin/tee-supplicant').h[1:4]=[0o100750,0,102]
r.regular(u['TA']).h[1:4]=[0o100640,0,102]
out.mkdir(mode=0o700)
r.write(out/'ocu-rootfs.cpio.gz')
Root(out/'ocu-rootfs.cpio.gz')
m['verity']=u['verity'](r,out)
import subprocess,tarfile
helptext=subprocess.run(['unsquashfs','-help'],stdout=subprocess.PIPE,stderr=subprocess.STDOUT).stdout
if b'-tar ' in helptext or b'-tar\n' in helptext:
 want={'usr/sbin/tee-supplicant':'ocu_supp_exec_t','opt/ocu/ocu_example':'ocu_app_exec_t'}
 with subprocess.Popen(['unsquashfs','-processors','2','-tar',str(out/'rootfs.squashfs')],stdout=subprocess.PIPE) as proc:
  with tarfile.open(fileobj=proc.stdout,mode='r|') as arch:
   for f in arch:
    name=f.name.removeprefix('./').lstrip('/')
    if name in want:
     expect='user_u:object_r:'+want[name]
     val=f.pax_headers.get('SCHILY.xattr.security.selinux','').rstrip(chr(0))
     if not val and 'LIBARCHIVE.xattr.security.selinux' in f.pax_headers:
      import base64
      val=base64.b64decode(f.pax_headers['LIBARCHIVE.xattr.security.selinux']+'===').decode().rstrip(chr(0))
     if val==expect: del want[name]
  while proc.stdout.read(65536): pass
  if proc.wait()!=0 or want:raise ValueError('SquashFS label verification failed: '+str(list(want)))
 print('OCU: both SELinux executable labels verified in SquashFS')
else: print('OCU: executable labels will be checked by the guest loader')
m['artifacts_sha512']={f:u['sha'](out/f) for f in ('ocu-rootfs.cpio.gz','rootfs.squashfs','rootfs.verity')}
m.update(state='PREPARED_NOT_AUTHORIZED',laboratory=True,release_authenticated=False,lab_profile='integrated-selinux-1',source_manifest_sha512=u['sha'](src/'manifest.json'))
(out/'manifest.json').write_text(json.dumps(m,indent=2)+'\n')
