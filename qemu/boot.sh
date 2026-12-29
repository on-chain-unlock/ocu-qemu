#!/usr/bin/env bash
# OCU ARM64 QEMU verified-root laboratory. No production trust or state migration.
set -euo pipefail
umask 077
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
op=$(realpath -e -- "${OPTEE_ROOT:?Set OPTEE_ROOT to your OP-TEE workspace}")
here=$(realpath -e "$(dirname "$0")/../lib")
[[ $# == 2 || $# == 3 ]] || { echo "Usage: $0 build UPDATE | run UPDATE [good|tampered]" >&2; exit 2; }
action=$1
update=$(realpath -e -- "$2")
prepared="$update/prepared"
work="$update/verified-boot-lab"
src="$work/linux-src"
out="$work/linux-build"
boot="$work/boot"
kernel="$op/linux"
mkimage="$op/u-boot/tools/mkimage"
die(){ echo "ERROR: $*" >&2; exit 1; }
[[ -f "$prepared/manifest.json" ]] || die 'Missing prepared/manifest.json'
case "$action" in
build)
 [[ $# == 2 ]] || die 'Unexpected argument'
 [[ -f "$here/ocu-update.py" ]] || die 'Missing bundled lib/ocu-update.py'
 python3 "$here/ocu-update.py" verify --out "$prepared" --tamper-test
 [[ -x "$mkimage" ]] || die 'Missing U-Boot mkimage'
 [[ -f "$kernel/.config" ]] || die 'Missing existing kernel config'
 [[ -z "$(git -C "$kernel" status --porcelain --untracked-files=no)" ]] || die 'Tracked kernel source is modified; preserve it and use a clean committed source before running.'
 commit=$(git -C "$kernel" rev-parse HEAD)
 cross=${OCU_CROSS:-}
 if [[ -z "$cross" ]]; then
   gcc=$(find "$op/toolchains/aarch64" -name 'aarch64*-gcc' -print -quit)
   [[ -n "$gcc" ]] || die 'ARM64 compiler not found; set OCU_CROSS to the absolute prefix'
   cross=${gcc%gcc}
 fi
 [[ -x "${cross}gcc" ]] || die 'Invalid compiler prefix'
 "${cross}gcc" -dumpmachine | grep -q '^aarch64' || die 'Not an ARM64 compiler'
 jobs=${JOBS:-4}
 [[ "$jobs" =~ ^[1-9][0-9]*$ ]] || die 'Invalid JOBS'
 mkdir -p "$work"
 exec 9>"$work/.lock"
 flock -n 9 || die 'This build or VM is already active'
 mkdir -p "$out" "$boot"
 rm -f "$work/BOOT_READY"
 # Fail rather than silently mixing a previously staged kernel or image.
 python3 - "$prepared" "$work" "$commit" "$kernel/.config" <<'PY'
import hashlib, json, pathlib, re, sys, os
p,w,commit,cfg=pathlib.Path(sys.argv[1]),pathlib.Path(sys.argv[2]),sys.argv[3],pathlib.Path(sys.argv[4])
m=json.loads((p/'manifest.json').read_text())
v=m['verity']
assert m['laboratory'] is True and m['state']=='PREPARED_NOT_AUTHORIZED', 'Laboratory only'
assert v['format']==1 and v['hash']=='sha256' and v['block_size']==4096 and v['hash_start_block']==0
assert type(v['data_blocks']) is int and v['data_blocks']>0
for k in ('root_hash','salt'): assert re.fullmatch('[0-9a-f]{64}',v[k]), k
def sha(f): return hashlib.sha512(f.read_bytes()).hexdigest()
identity={'manifest':sha(p/'manifest.json'),'kernel_commit':commit,'base_config':sha(cfg)}
i=w/'build-identity.json'
if i.exists() and json.loads(i.read_text())!=identity: raise SystemExit('Existing lab uses different inputs; preserve it and select a new update directory.')
if not i.exists(): i.write_text(json.dumps(identity,indent=2)+'\n')
table=f"ocu-root,,0,ro,0 {v['data_blocks']*8} verity 1 /dev/vda /dev/vdb 4096 4096 {v['data_blocks']} 0 sha256 {v['root_hash']} {v['salt']} 1 panic_on_corruption"
cmd=f'console=ttyAMA0,115200 dm-mod.waitfor=/dev/vda,/dev/vdb dm-mod.create="{table}" root=/dev/dm-0 rootfstype=squashfs ro init=/etc/ocu-init enforcing=1 panic=0'
(w/'cmdline.txt').write_text(cmd+'\n')
PY
 if [[ ! -f "$work/source-ready" ]]; then
   [[ ! -e "$src" ]] || die "Incomplete source extraction: inspect $src before removing it"
   mkdir "$src"
   echo 'Extracting clean kernel sources (original build untouched)...'
   git -C "$kernel" archive "$commit" | tar -xf - -C "$src"
   touch "$work/source-ready"
 fi
 # Generate a separate config. JSON string escaping matches Kconfig string syntax.
 python3 - "$kernel/.config" "$out/.config" "$work/cmdline.txt" <<'PY'
import json,pathlib,re,sys
base,out,cmd=map(pathlib.Path,sys.argv[1:])
cfg=base.read_text()
req={k:'y' for k in ('BLK_DEV_DM','DM_VERITY','DM_INIT','VIRTIO_BLK','VIRTIO_PCI','SQUASHFS','SQUASHFS_ZLIB','SQUASHFS_XATTR','CRYPTO_SHA256','DEVTMPFS','DEVTMPFS_MOUNT','BLK_DEV_INITRD','RD_GZIP','CMDLINE_FORCE','TEE','OPTEE')}
req.update(dict.fromkeys('SECURITY SECURITY_NETWORK AUDIT SECURITY_SELINUX TMPFS TMPFS_XATTR NET_9P NET_9P_VIRTIO 9P_FS VIRTIO_NET'.split(),'y'))
req.update(LSM='"selinux,bpf"',SECURITY_SELINUX_DEVELOP='n',SECURITY_SELINUX_BOOTPARAM='n',CMDLINE=json.dumps(cmd.read_text().strip()),CMDLINE_EXTEND='n',INITRAMFS_SOURCE='""')
lines=[]
for line in cfg.splitlines():
    m=re.match(r'(?:# )?CONFIG_(\w+)(?:=| is not set)',line)
    if not m or m[1] not in req: lines.append(line)
for k,v in req.items(): lines.append(f'# CONFIG_{k} is not set' if v=='n' else f'CONFIG_{k}={v}')
out.write_text('\n'.join(lines)+'\n')
PY
 unset KCONFIG_CONFIG KBUILD_OUTPUT KBUILD_SRC MAKEFLAGS MFLAGS MAKEFILES KCONFIG_ALLCONFIG
 # Make resolves dependencies, then refuse if the mandatory options did not survive.
 make -C "$src" O="$out" ARCH=arm64 CROSS_COMPILE="$cross" olddefconfig
 for k in BLK_DEV_DM DM_VERITY DM_INIT VIRTIO_BLK VIRTIO_PCI SQUASHFS SQUASHFS_ZLIB SQUASHFS_XATTR CRYPTO_SHA256 DEVTMPFS DEVTMPFS_MOUNT BLK_DEV_INITRD RD_GZIP CMDLINE_FORCE TEE OPTEE SECURITY_SELINUX NET_9P_VIRTIO 9P_FS VIRTIO_NET; do
   grep -qx "CONFIG_$k=y" "$out/.config" || die "Kconfig did not enable $k"
 done
 python3 - "$out/.config" "$work/cmdline.txt" <<'PY'
import sys,json,pathlib
cfg,cmd=map(pathlib.Path,sys.argv[1:])
value=next(l.split('=',1)[1] for l in cfg.read_text().splitlines() if l.startswith('CONFIG_CMDLINE='))
assert json.loads(value)==cmd.read_text().strip(), 'Kernel command line changed'
PY
 echo "Compiling separate verified-boot kernel with $jobs jobs..."
 make -C "$src" O="$out" ARCH=arm64 CROSS_COMPILE="$cross" -j"$jobs" Image
 cp "$out/arch/arm64/boot/Image" "$boot/Image"
 "$mkimage" -A arm64 -O linux -T kernel -C none -a 0x42200000 -e 0x42200000 -n 'OCU verified-root lab' -d "$boot/Image" "$boot/uImage"
 # U-Boot needs a ramdisk image; use an empty CPIO (no /init).
 # Linux will mount the dm-verity root itself, rather than boot this ramdisk.
 python3 - "$boot/empty.cpio.gz" <<'PY'
import gzip,sys,pathlib
name=b'TRAILER!!!\0'
h=[0,0,0,0,1,0,0,0,0,0,0,len(name),0]
raw=b'070701'+b''.join(b'%08x'%v for v in h)+name
raw+=bytes(-len(raw)%512)
pathlib.Path(sys.argv[1]).write_bytes(gzip.compress(raw,mtime=0))
PY
 "$mkimage" -A arm64 -O linux -T ramdisk -C gzip -n 'Empty initramfs' -d "$boot/empty.cpio.gz" "$boot/rootfs.cpio.uboot"
 # Do not touch the running laboratory's boot firmware.
 for f in bl1.bin bl2.bin bl31.bin bl32.bin bl32_extra1.bin bl32_extra2.bin bl33.bin; do
   [[ -s "$op/out/bin/$f" || ( "$f" == bl32_extra2.bin && -f "$op/out/bin/$f" ) ]] || die "Missing firmware $f"
   cp --dereference "$op/out/bin/$f" "$boot/$f"
 done
 # The good and deliberately damaged data are independent file copies.
 cp "$prepared/rootfs.squashfs" "$boot/rootfs.squashfs"
 cp "$prepared/rootfs.verity" "$boot/rootfs.verity"
 cp "$boot/rootfs.squashfs" "$boot/rootfs-tampered.squashfs"
 python3 - "$boot" "$prepared/manifest.json" <<'PY'
import hashlib,json,pathlib,sys
b,m=map(pathlib.Path,sys.argv[1:])
for n in ('rootfs.squashfs','rootfs.verity'):
    assert hashlib.sha512((b/n).read_bytes()).hexdigest()==json.loads(m.read_text())['artifacts_sha512'][n],n
with (b/'rootfs-tampered.squashfs').open('r+b') as f:
    x=f.read(1); f.seek(0); f.write(bytes([x[0]^1]))
PY
 # Hashes here detect accidental workspace changes, not malicious boot-host changes.
 ( cd "$boot"; sha512sum Image uImage rootfs.cpio.uboot bl*.bin rootfs.squashfs rootfs.verity rootfs-tampered.squashfs > LAB-SHA512SUMS )
 touch "$work/BOOT_READY"
 echo "READY: $work"
 echo "Boot: $0 run '$update' good"
 ;;
run)
 mode=${3:-good}
 [[ "$mode" == good || "$mode" == tampered ]] || die 'Expected good or tampered'
 [[ -f "$work/BOOT_READY" ]] || die 'Build not complete'
 exec 9>"$work/.lock"
 flock -n 9 || die 'This build or VM is already active'
 cd "$boot"
 sha512sum -c LAB-SHA512SUMS
 data=rootfs.squashfs
 [[ "$mode" == good ]] || data=rootfs-tampered.squashfs
 echo "OCU verified boot lab ($mode). QEMU exit: Ctrl-A then X."
 state="$update/state"
 [[ ! -e "$update/../BUILD_FAILED" && -f "$update/../deployment-mode" ]] || die 'Incomplete deployment'
 deployment=$(cat "$update/../deployment-mode")
 [[ -d "$state/data" && -d "$state/secure" ]] || die 'Missing state'
 if [[ "$deployment" == update ]]; then
   [[ "$mode" == good && ! -e "$state/secure/allow-first" ]] || die 'Unsafe update state'
 elif [[ "$deployment" != provision ]]; then die 'Unknown deployment'; fi
 if [[ -e "$state/secure/rpmb-emu.bin" ]]; then
   python3 -IB -c 'import sys,pathlib; sys.path.insert(0,sys.argv[1]); import snapshot; snapshot.rpmb(snapshot.read_file(pathlib.Path(sys.argv[2])))' "$here/.." "$state/secure/rpmb-emu.bin"
 else
   [[ "$deployment" == provision && -f "$state/secure/allow-first" ]] || die 'Missing RPMB'
 fi
 echo "Separate test state: $state; HTTP 127.0.0.1:8082"
 # The U-Boot hostfs names are relative to this isolated directory.
 exec "$op/qemu/build/qemu-system-aarch64" -nographic -smp 2 \
   -cpu max,sme=on,pauth-impdef=on -m 1024 \
   -machine virt,acpi=off,secure=on,mte=off,gic-version=3,virtualization=false \
   -semihosting-config enable=on,target=native -bios bl1.bin \
   -kernel Image -initrd empty.cpio.gz \
   -object rng-random,filename=/dev/urandom,id=rng0 -device virtio-rng-pci,rng=rng0 \
   -drive if=none,id=ocudata,file="$data",format=raw,readonly=on \
   -device virtio-blk-pci,drive=ocudata \
   -drive if=none,id=ocuhash,file=rootfs.verity,format=raw,readonly=on \
   -device virtio-blk-pci,drive=ocuhash \
   -netdev user,id=vmnic,hostfwd=tcp:127.0.0.1:8082-:8080 -device virtio-net-pci,netdev=vmnic \
   -fsdev local,id=d,path="$state/data",security_model=mapped-xattr -device virtio-9p-device,fsdev=d,mount_tag=ocudata \
   -fsdev local,id=s,path="$state/secure",security_model=mapped-xattr -device virtio-9p-device,fsdev=s,mount_tag=ocusec \
   -serial mon:stdio -serial null
 ;;
*) die 'Use build or run';;
esac
