#!/bin/bash
set -euo pipefail
umask 077
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
cd "$(dirname "$0")"
here=$PWD
op=$(realpath -e -- "${OPTEE_ROOT:?Set OPTEE_ROOT to your OP-TEE workspace}")
inst=$(realpath -e "$here/../lib")
base=$(realpath -e -- "${UPDATE:?Set UPDATE to the builder output directory}")
work="$base/integrated-v1"
mkdir -p "$work"
case ${1:-} in
build)
 command -v checkpolicy >/dev/null || { echo 'Install checkpolicy on Debian'; exit 1; }
 python3 "$inst/ocu-update.py" verify --out "$base/prepared"
 if [[ ! -e "$work/prepared/manifest.json" ]]; then
   kernel="$op/linux"
   gcc=$(find "$op/toolchains/aarch64" -name 'aarch64*-gcc' -print -quit)
   "$gcc" -O2 -Wall -static load.c -o "$work/load"
   mkdir -p "$work/headers/linux"
   echo '#include "generated/autoconf.h"' > "$work/headers/linux/kconfig.h"
   cc -I"$work/headers" -I"$kernel/include" -I"$kernel/arch/arm64/include" -I"$kernel/security/selinux/include" "$kernel/scripts/selinux/mdp/mdp.c" -o "$work/mdp"
   "$work/mdp" "$work/lab.conf" "$work/contexts"
   python3 policy.py "$work/lab.conf"
   checkpolicy -c 33 -o "$work/policy.bin" "$work/lab.conf"
   echo "OCU: test policy compiled"
   if [[ -e "$work/prepared" ]]; then mv "$work/prepared" "$work/incomplete-$(date +%s)"; fi
   python3 pack.py "$inst" "$base/prepared" "$work/prepared"
 fi
 bash boot.sh build "$work"
 ;;
run|tampered)
 mode=good
 if [[ "$1" == tampered ]]; then mode=tampered; fi
 bash boot.sh run "$work" "$mode"
 ;;
*) echo 'Usage: bash lab.sh build | run | tampered'; exit 2;;
esac
