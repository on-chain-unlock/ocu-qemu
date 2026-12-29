# Minimal edition — read MINIMAL.md first

The included factory image is already prepared. Start at step 2. Step 1 is for maintainers with the original Buildroot tree.

# OCU ARM64 image kit · 2.0.0

## QEMU lab

This archive is the packaging tool. Run on a trusted Linux host with Python
3.11+, squashfs-tools, cryptsetup-bin, checkpolicy and a configured OCU
OP-TEE workspace. See README.md for prerequisites. Use private ext4 storage.
No absolute developer paths are needed. Do not run these commands as root.

1. Prepare a candidate ZIP from a reviewed, credential-free Buildroot root
and a trusted R3 lab. The only imported lab executable is tee-supplicant.

    python3 -IB kit.py pack "$OPTEE_ROOT" "$R3_OUTPUT" "$CANDIDATE_ZIP"

Inspect the factory archive, accounts, authorized keys, binaries, embedded
third-party data, license notices and source obligations before releasing it.
Automatic checks cover known OCU paths and markers only. Authenticate the
final distribution separately. Do not publish private output. The candidate
contains a pre-integration CPIO template. It is not bootable by itself.

2. Extract the candidate into a new directory and enter OCU-Kit. Supply a
clean lab SDK, signed lab TA, CA certificate bundle, simulated EEPROM token
and trusted CMake parent project or prebuilt ARM64 parent. Pass --config
with an owner-only file or omit it to use the builder prompts. The lab SDK
must support the token override. The builder does not compile or sign the TA.

    python3 -IB kit.py provision --optee-root "$OPTEE_ROOT" --parent "$PARENT" --sdk "$SDK" --ta "$TA" --token "$TOKEN" --ca "$CA" --config "$CONFIG" --out "$OUTPUT" --runtime-zip "$PRIVATE_ZIP"

This compiles the parent when given source, personalizes a copy of the SDK,
rebuilds the verified root and kernel, and exports a private, pre-boot ZIP.
A prebuilt parent must link the matching SDK ABI. Optionally omit --runtime-zip.
Use kit.py runtime OUTPUT NEW_ZIP separately before first use. Never clone
one identity across devices. The ZIP is unencrypted. Store it privately.

3. Extract the private ZIP once in a new private directory and enter OCU-Kit.

    python3 -IB kit.py run "$OPTEE_ROOT" unit

The runtime uses the existing compatible qemu/build/qemu-system-aarch64
under OPTEE_ROOT. It needs no kernel build. Never unzip over a used runtime.
Check http://127.0.0.1:8082/api/status and both SELinux domain messages.
Native semihosting is for trusted labs only. Never use simulated RPMB in production.

4. To update, use the new candidate directory and the old stopped deployment
or encrypted backup. Keep the old runtime offline. Never delete persistent state.

    python3 -IB kit.py update --optee-root "$OPTEE_ROOT" --previous "$PREVIOUS" --sdk "$SDK" --parent "$PARENT" --ca "$CA" --out "$NEW_OUTPUT"
    python3 -IB kit.py run "$OPTEE_ROOT" "$NEW_OUTPUT"

For backups use the README procedure. An update keeps the existing TA and token.

