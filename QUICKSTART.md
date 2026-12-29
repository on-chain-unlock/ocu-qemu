# Quick start · ARM64 on QEMU

Use a Debian Linux shell or Debian in WSL2. Run the scripts from the extracted OCU-Kit folder. All paths are examples. Under WSL use the Linux home directory for the build and persistent state. Check free space on the physical drive holding the WSL disk as well.

## 1. Inputs

- A trusted, previously built OP-TEE QEMU v8 ARM64 workspace. This kit does not download the workspace. It uses the TF-A and OP-TEE firmware in out/bin, U-Boot with hostfs support, a configured clean Linux Git tree, the ARM64 TA devkit, cross compiler and QEMU. The factory uses a lab tee-supplicant with file-backed RPMB.
- A matching CoreSDK 2.0.0 ARM64 test library with untouched configuration slots. The builder rejects an already provisioned binary. The public demo binary must pass this check before use.
- The [example project](https://github.com/on-chain-unlock/ocu-sdk-test), including CMakeLists.txt, deps, include, example, TA and SecureModule. An existing compatible ARM64 executable and signed TA may replace the source builds.
- A trusted PEM CA bundle, personal test credentials and the collection and token IDs of a test NFT. Use a test wallet. Do not connect real actuators.

Install the [host dependencies](README.md#prepare-a-linux-host), then run these checks.

```bash
OP="$HOME/optee"
SRC="$HOME/ocu-sdk-test"
df -h "$HOME"
bash ocu.sh check
for file in linux/.config out/bin/bl1.bin u-boot/tools/mkimage qemu/build/qemu-system-aarch64 optee_os/out/arm/export-ta_arm64/mk/ta_dev_kit.mk; do
  test -s "$OP/$file" || echo "Missing $OP/$file"
done
git -C "$OP/linux" status --porcelain --untracked-files=no
```

Resolve any missing input or tracked kernel change before building. Use a trusted clean checkout and keep any local changes separately. Do not discard them.

## 2. Build

Follow [First enrollment](README.md#first-enrollment). To automate provisioning, prepare a private text file outside the repository. Replace every placeholder before use. Do not put credentials in the command line.

```ini
serial_number=<device serial>
device_key=<private device key>
collection_id=<decimal collection ID>
rpc_url=<HTTPS Matrixchain RPC URL>
```

Set permissions with chmod 600 and append --config followed by the path to the provision command. Supply the numeric token separately with --token. The lab uses an EEPROM override. An emergency PIN is set later through a signed whitelist. No default PIN is used.

Wait for the final Complete message. READY refers to the boot artifacts. Start the deployment only after finalization. Use Ctrl-A followed by X to exit QEMU once writes have stopped.

## 3. Validate

In a second Linux terminal, set OLD to the deployment you actually launched.

```bash
OLD="$HOME/ocu-lab-private/unit-01"
curl -fsS http://127.0.0.1:8082/api/status | python3 -m json.tool
tail -n 40 "$OLD/integrated-v1/state/data/access_log.txt"
```

Open http://127.0.0.1:8082 in the host browser. Check both SELinux domain messages and the service UIDs. Allow time for initial GRANDPA bootstrap. Check server_online, in_sync and ownership_verified separately. An online service can still be synchronizing.

Authenticate with the owner wallet. Review delegation constraints, select OP-TEE if desired, set an optional PIN and sign the policy. Verify the backend and active storage in the protected panel. Restart the same deployment and confirm that the policy persists. Use the [update checklist](UPDATES.md) before relying on migration.
