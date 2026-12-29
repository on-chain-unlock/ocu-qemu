#!/usr/bin/env bash
# Maintainer only. Always stages outside the checkout. Never uploads files.
set -euo pipefail
umask 077
[[ $# == 4 ]] || { echo "Usage: bash tools/stage-release.sh OPTEE_ROOT ARM_DIR KIT_ZIP NEW_DIRECTORY"; exit 2; }
repo=$(realpath -e "$(dirname "$0")/..")
op=$(realpath -e "$1")
arm=$(realpath -e "$2")
kit=$(realpath -e "$3")
dest=$(realpath -m "$4")
case "$dest/" in "$repo/"*|"$op/"*) echo 'Choose a new directory outside the repository and OP-TEE'; exit 2;; esac
mkdir "$dest"
work=$(mktemp -d "$dest/.review.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
cd "$repo"
sha512sum --quiet -c SHA512SUMS
sha512sum --quiet -c <(printf '%s  %s\n' "$(cut -d' ' -f1 KIT.sha512)" "$kit")
file=arm-gnu-toolchain-src-snapshot-14.3.rel1.tar.xz
expected=d8676291e48029ba8814037a8c5daa30728e406d0a1ba89f1081470af9175d69
(cd "$arm"; test "$(awk 'NR==1{print $1}' "$file.sha256asc")" = "$expected" || { echo "Arm digest file missing or unexpected format"; exit 1; }
printf '%s  %s\n' "$expected" "$file" | sha256sum -c -)
li="$op/out-br/legal-info"
third="$repo/third-party"
(cd "$li"; sha256sum --quiet -c "$third/evidence/sources.sha256"; sha256sum --quiet -c "$third/evidence/licenses.sha256")
src="$work/OCU-QEMU-Sources-2.0.0"
mkdir -p "$src/config" "$src/upstream"
cp -r "$third" "$src/"
cp "$repo/"{THIRD_PARTY_NOTICES.md,harden.py,kit.py,START.md} "$src/"
cmp "$op/toolchains/aarch64/license.txt" "$third/notices/arm-license.txt"
while read -r hash path; do
 [[ "$path" == sources/* && "$path" != *..* ]] || exit 1
 install -Dm600 "$li/$path" "$src/$path"
done < "$third/evidence/sources.sha256"
(cd "$src"; sha256sum --quiet -c third-party/evidence/sources.sha256)
while read -r project commit; do
 case "$project" in buildroot|build|optee_client|optee_examples|optee_os|optee_test) ;; *) exit 1;; esac
 git -C "$op/$project" diff --quiet "$commit" -- || { echo "Review changes in $project"; exit 1; }
 git -C "$op/$project" archive --format=tar --prefix="$project/" "$commit" | gzip -n > "$src/upstream/$project.tar.gz"
done < "$third/evidence/revisions.txt"
tar -xOzf "$src/upstream/optee_client.tar.gz" optee_client/tee-supplicant/src/rpmb.c > "$work/rpmb.c"
patch --dry-run -s "$work/rpmb.c" "$third/persistent-rpmb.patch"
bb="$op/out-br/build/busybox-1.37.0/.config"
printf '%s  %s\n' e8fc99a8475f638b8206a79c1c19e7330998c75470e67c27c73de28fa923c65e "$bb" | sha256sum -c -
cp "$bb" "$src/config/busybox.config"
python3 -IB - "$op" "$src/config/buildroot.config" <<'PY'
from pathlib import Path
import sys,re
op,output=map(Path,sys.argv[1:])
s=(op/'out-br/legal-info/buildroot.config').read_text()
s=s.replace(str(op),'@OPTEE_ROOT@')
for i,line in enumerate(s.splitlines(),1):
    if re.search(r'/home/|/mnt/[a-zA-Z]/|/Users/|-----BEGIN .*PRIVATE KEY|://[^/ ]+@',line):
        sys.exit(f'Local path or credential at line {i}. Review privately.')
    if re.search(r'(PASSWORD|SECRET|TOKEN|PRIVATE_KEY)=[^\s]',line) and not line.endswith('=""'):
        sys.exit(f'Review sensitive setting at line {i}')
output.write_text(s)
PY
cp "$repo/tools/SOURCE-BUILD.md" "$src/README.md"
(cd "$src"; find . -type f ! -name SHA256SUMS -print0 | LC_ALL=C sort -z | xargs -0 sha256sum > SHA256SUMS; sha256sum --quiet -c SHA256SUMS)
mkdir "$dest/candidate"
cd "$dest/candidate"
tar --sort=name --owner=0 --group=0 --numeric-owner --mtime=@0 -C "$work" -czf OCU-QEMU-Sources-2.0.0.tar.gz OCU-QEMU-Sources-2.0.0
cp "$kit" OCU-QEMU-2.0.0.zip
cp "$arm/$file" "$arm/$file.sha256asc" .
cp "$repo/THIRD_PARTY_NOTICES.md" .
sha512sum -- * > ../checksums
mv ../checksums SHA512SUMS
sha512sum -c SHA512SUMS
echo "PRIVATE CANDIDATE: $dest/candidate"
echo "Check source coverage, configuration and notices before manual publication."
