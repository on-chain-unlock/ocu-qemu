"""Single gzip/newc archive, preserving metadata and hardlinks."""
import gzip
import io
import posixpath
import stat
import tarfile
from dataclasses import dataclass
from pathlib import PurePosixPath

LIMIT=768*1024*1024 # sufficient for small Buildroot images, bounded decoding

@dataclass
class Entry:
    name:str
    h:list
    data:bytes

def norm(name):
    if name.startswith('/') or any(p=='..' for p in name.split('/')):
        raise ValueError('unsafe rootfs path')
    return posixpath.normpath(name)

class Root:
    def __init__(self, path):
        with gzip.open(path,'rb') as f: raw=f.read(LIMIT+1)
        if len(raw)>LIMIT: raise ValueError('rootfs exceeds supported size')
        self.entries={}
        i=0
        while True:
            if raw[i:i+6]!=b'070701' or i+110>len(raw): raise ValueError('expected one newc archive')
            h=[int(raw[j:j+8],16) for j in range(i+6,i+110,8)]
            i+=110
            if h[11]<1 or i+h[11]>len(raw) or raw[i+h[11]-1]!=0: raise ValueError('invalid newc filename')
            name=raw[i:i+h[11]-1].decode('utf-8')
            if '\0' in name: raise ValueError('invalid newc path')
            i=(i+h[11]+3)&~3
            if i+h[6]>len(raw): raise ValueError('truncated newc data')
            data=raw[i:i+h[6]]
            i=(i+h[6]+3)&~3
            if name=='TRAILER!!!':
                if data or raw[i:].strip(b'\0'): raise ValueError('multiple or malformed archives')
                break
            name=norm(name)
            if name in self.entries or h[4]<1: raise ValueError('duplicate or invalid newc entry')
            self.entries[name]=Entry(name,h,data)
        for name,e in self.entries.items():
            for parent in PurePosixPath(name).parents:
                if str(parent) in self.entries and not stat.S_ISDIR(self.entries[str(parent)].h[1]):
                    raise ValueError('non-directory archive ancestor')
            if stat.S_ISDIR(e.h[1]) and e.data: raise ValueError('invalid directory payload')
        self.groups={}
        for e in self.entries.values():
            if stat.S_ISREG(e.h[1]) and e.h[4]>1:
                self.groups.setdefault((e.h[7],e.h[8],e.h[0]),[]).append(e)
        for group in self.groups.values():
            if len(group)!=group[0].h[4] or any(e.h[4]!=len(group) for e in group) or sum(bool(e.data) for e in group)>1:
                raise ValueError('inconsistent hardlink group')

    def regular(self,name,independent=True):
        e=self.entries.get(norm(name))
        if not e or not stat.S_ISREG(e.h[1]) or (independent and e.h[4]!=1): raise ValueError(f'{name}: independent regular file required')
        return e

    def replace(self,name,data):
        e=self.regular(name)
        if not data: raise ValueError('empty replacement')
        e.data=data
        e.h[6]=len(data)

    def write(self,path):
        with gzip.open(path,'wb',compresslevel=5) as f:
            i=0
            for e in [*self.entries.values(),Entry('TRAILER!!!',[0]*13,b'')]:
                h=e.h.copy();n=e.name.encode('utf-8')+b'\0'
                h[6]=len(e.data);h[11]=len(n)
                f.write(b'070701'+b''.join(b'%08x'%v for v in h)+n)
                i+=110+len(n);pad=-i%4;f.write(bytes(pad));i+=pad
                f.write(e.data);i+=len(e.data);pad=-i%4;f.write(bytes(pad));i+=pad
            f.write(bytes(-i%512))

    def write_tar(self,fileobj):
        # Direct archive stream, no root privileges or extracted device nodes.
        # Buildroot newc has no xattrs; platform labels are a separate step.
        seen={}
        with tarfile.open(fileobj=fileobj,mode='w|',format=tarfile.PAX_FORMAT) as tar:
            for e in self.entries.values():
                h=e.h
                m=tarfile.TarInfo(e.name)
                m.mode=stat.S_IMODE(h[1]);m.uid=h[2];m.gid=h[3];m.mtime=h[5]
                tag={'usr/sbin/tee-supplicant':'ocu_supp_exec_t','opt/ocu/ocu_example':'ocu_app_exec_t'}.get(e.name)
                if tag:
                    m.pax_headers['SCHILY.xattr.security.selinux']='user_u:object_r:'+tag
                data=e.data
                if stat.S_ISREG(h[1]):
                    if h[4]>1:
                        group=(h[7],h[8],h[0])
                        if group in seen:
                            m.type=tarfile.LNKTYPE;m.linkname=seen[group];tar.addfile(m);continue
                        seen[group]=e.name
                        data=next((x.data for x in self.groups[group] if x.data),b'')
                    m.size=len(data);tar.addfile(m,io.BytesIO(data));continue
                if stat.S_ISDIR(h[1]): m.type=tarfile.DIRTYPE
                elif stat.S_ISLNK(h[1]): m.type=tarfile.SYMTYPE;m.linkname=data.decode('utf-8')
                elif stat.S_ISCHR(h[1]): m.type=tarfile.CHRTYPE;m.devmajor=h[9];m.devminor=h[10]
                elif stat.S_ISBLK(h[1]): m.type=tarfile.BLKTYPE;m.devmajor=h[9];m.devminor=h[10]
                elif stat.S_ISFIFO(h[1]): m.type=tarfile.FIFOTYPE
                else: raise ValueError('unsupported newc inode type')
                tar.addfile(m)
