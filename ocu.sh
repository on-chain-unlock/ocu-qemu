#!/usr/bin/env bash
set -euo pipefail
umask 077
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
kit=$(dirname "$(realpath "$0")")
unset PYTHONOPTIMIZE PYTHONPATH PYTHONHOME
export JOBS=${JOBS:-2}
[[ "$JOBS" =~ ^[1-9][0-9]*$ ]] || { echo 'JOBS must be a positive integer'; exit 2; }
action=${1:-help}
shift || :
tool(){ python3 -IB "$kit/kit.py" "$@"; }
backup(){ bash "$kit/ocu-build.sh" --mode backup --profile qemu --previous "$1" --out "$2" "${@:3}"; }
case "$action" in
 check|check-tools)
  cd "$kit"
  sha512sum -c SHA512SUMS --quiet
  if [[ "$action" == check ]]; then
    python3 -IB tools/image.py
    python3 -B test_minimal.py
  fi
  for t in test_labels.py test_kit.py test.py test_backup.py test_update.py; do python3 -B "$t"; done
  ;;
 ta)
  [[ $# == 3 ]] || { echo 'ta OPTEE_ROOT SDK_SOURCE_DIR NEW_DIR'; exit 2; }
  op=$(realpath -e "$1")
  src=$(realpath -e "$2")
  dev="$op/optee_os/out/arm/export-ta_arm64"
  cc=$(find "$op/toolchains/aarch64" -name 'aarch64*-gcc' -print -quit)
  [[ -x "$cc" && -f "$dev/mk/ta_dev_kit.mk" && -f "$src/SecureModule/Engine.h" ]] || { echo 'Missing devkit, compiler or Engine.h'; exit 1; }
  mkdir -- "$3"
  dst=$(realpath -e "$3")
  mkdir "$dst/TA"
  cp "$src/TA/"{Makefile,sub.mk,ocu_ta.c,ocu_ta.h,user_ta_header_defines.h} "$dst/TA/"
  cp -R "$src/SecureModule" "$dst/"
  make -C "$dst/TA" -j2 TA_DEV_KIT_DIR="$dev" CROSS_COMPILE="${cc%gcc}"
  ta="$dst/TA/4f435530-5345-4355-5245-454e434c5631.ta"
  test -s "$ta"
  echo "$ta"
  ;;
 backup) [[ $# == 2 || $# == 4 ]] && [[ $# == 2 || "$3" == --password-file ]] || exit 2
  backup "$@" ;;
 resume) python3 -IB "$kit/resume.py" "$@" ;;
 provision|update)
  if [[ ${1:-} != --help ]]; then python3 -IB "$kit/tools/image.py"; fi
  tool "$action" "$@" ;;
 run) tool run "$@" ;;
 upgrade)
  python3 -IB "$kit/tools/image.py"
  [[ $# == 7 || $# == 8 ]] || { echo 'upgrade OPTEE_ROOT OLD_DIR BACKUP SDK PARENT CA NEW_DIR [PASSWORD_FILE]'; exit 2; }
  [[ -d "$1" && -d "$2" && ! -e "$3" && -f "$4" && -e "$5" && -f "$6" && ! -e "$7" ]] || { echo 'Check inputs and choose fresh output paths'; exit 1; }
  args=()
  if [[ $# == 8 ]]; then args=(--password-file "$8"); fi
  backup "$2" "$3" "${args[@]}"
  tool update --optee-root "$1" --previous "$3" --sdk "$4" --parent "$5" --ca "$6" --out "$7" "${args[@]}"
  ;;
 help|--help) echo 'OCU QEMU 2.0.0: check-tools | check | ta | provision | run | backup | upgrade | update | resume. See README.md.' ;;
 *) echo 'Unknown action' >&2; exit 2 ;;
esac
