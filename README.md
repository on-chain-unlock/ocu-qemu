# OCU CoreSDK 2.0.0 · QEMU ARM64 evaluation kit

Build and update a private test VM with an immutable SquashFS root, dm-verity, SELinux, OP-TEE and persistent emulated RPMB. The release factory image is a Buildroot CPIO. It requires local provisioning before boot. No production keys, OCU binaries or enrolled state are supplied. This is a host-side updater. It does not push updates over a network.

[Quick start](QUICKSTART.md) · [Updates and recovery](UPDATES.md) · [Security and release checklist](SECURITY.md) · [Minimal profile](MINIMAL.md) · [Advanced packaging](START.md)

**Evaluation build.** Before public distribution, review third-party licenses and corresponding sources for the included Buildroot image. Hardware Debian staging is a separate experimental package.

## Get the kit

Use the **OCU-QEMU-2.0.0.zip** asset from [Releases](https://github.com/on-chain-unlock/ocu-qemu/releases) for a complete factory kit. GitHub’s automatically generated source archives omit the factory. Check the release digest against an authenticated copy before running scripts.

| Starting point | First command |
|---|---|
| Extracted release, inside OCU-Kit | `bash ocu.sh check` |
| Repository checkout without an image | `bash ocu.sh check-tools` |
| Install the factory into a checkout | `python3 -IB tools/image.py /path/to/OCU-QEMU-2.0.0.zip` |

The installer reads only the factory member and checks its pinned SHA-256. Run the full check after installation. Keep your deployment outside this repository.

[Third-party notices](THIRD_PARTY_NOTICES.md) · [Release notes](RELEASE.md) · [OP-TEE documentation](https://optee.readthedocs.io/)

## Prepare a Linux host

Use Debian or Debian under WSL2 as a regular user. Keep the kit, build outputs and secrets on a private Linux filesystem with extended attributes. Use only a trusted guest on an isolated host. QEMU native semihosting exposes host resources. Emulated RPMB cannot prevent rollback by the host. This setup does not establish hardware Secure Boot.

Start with an already built OP-TEE QEMU v8 ARM64 workspace including its toolchains, U-Boot tools, out/bin firmware, QEMU executable and configured clean Linux Git checkout. Use the same firmware throughout an enrollment. See [Minimal profile](MINIMAL.md) for the account and storage requirements. For the example use a matching [OCU SDK demo checkout](https://github.com/on-chain-unlock/ocu-sdk-test) with TA and SecureModule sources and a pristine test SDK. A personalized library will be rejected.

Run in the extracted OCU-Kit directory or the repository root with Python 3.11 or newer.

```bash
sudo apt-get install python3-cryptography curl unzip openssl binutils cmake g++-aarch64-linux-gnu squashfs-tools cryptsetup-bin checkpolicy git build-essential flex bison bc libssl-dev libelf-dev
bash ocu.sh check
```

Check verifies the SHA-512 manifest and runs synthetic tests. Authenticate the archive separately. It does not boot QEMU.

## First enrollment

Set local paths and enter your own test token. Build a TA only on first enrollment. The development kit signing credentials are for lab use only. An existing signed TA with the matching UUID may also be supplied.

```bash
OP="$HOME/optee"
SRC="$HOME/ocu-sdk-test"
WORK="$HOME/ocu-lab-private"
mkdir -m 700 -p "$WORK"
SDK="$SRC/bin/linux-arm64/libcoresdk.so.2.0.0"
CA="$SRC/example/certs/cacert.pem"
OLD="$WORK/unit-01"
bash ocu.sh ta "$OP" "$SRC" "$WORK/ta-build"
TA="$WORK/ta-build/TA/4f435530-5345-4355-5245-454e434c5631.ta"
read -rp 'Test token ID: ' TOKEN
bash ocu.sh provision --optee-root "$OP" --parent "$SRC" --sdk "$SDK" --ta "$TA" --token "$TOKEN" --ca "$CA" --out "$OLD"
bash ocu.sh run "$OP" "$OLD"
```

Choose manual entry or supply --config with an owner-only file (chmod 600) containing serial_number, device_key, collection_id and rpc_url as key=value lines. Never commit that file. --parent also accepts a compatible prebuilt ARM64 executable. Keep every generated deployment private.

Check the console for UID 101 and UID 1100. In another terminal run `curl -fsS http://127.0.0.1:8082/api/status`. Allow time for the first GRANDPA sync. Sign in, activate OP-TEE if needed and sign the policy. Verify persistence after reboot. Use Ctrl-A then X to exit QEMU once writes have finished. Confirm the VM has stopped before backup.

## Update an enrolled Minimal VM

Refresh SDK, Parent and CA paths to point to reviewed inputs. Use new paths for every backup and deployment. Keep the old VM stopped throughout. Only use the same compatible Minimal profile, TA, firmware and emulator. Legacy root-run labs require separate enrollment. Changes to the TA or firmware need a dedicated migration.

```bash
SAVE="$WORK/unit-01.ocu"
NEW="$WORK/unit-02"
bash ocu.sh upgrade "$OP" "$OLD" "$SAVE" "$SDK" "$SRC" "$CA" "$NEW"
bash ocu.sh run "$OP" "$NEW"
```

If kernel compilation fails, follow [Resume](UPDATES.md#resume). The default kernel job count is two.

Upgrade first creates and verifies an encrypted backup. Enter a passphrase of at least 16 bytes twice and repeat it for restore. For unattended upgrades append a private password file as the eighth argument. The builder reads the backup to retain the TA, identity, token configuration, Data and emulated secure storage. It builds a separate root and kernel. The source remains untouched. If the build fails after backup, reuse the backup with the update command below and choose a fresh output directory.

## Separate backup and restore

These commands are alternatives to upgrade. Use the backup command only if SAVE does not yet exist.

```bash
bash ocu.sh backup "$OLD" "$SAVE"
bash ocu.sh update --optee-root "$OP" --previous "$SAVE" --sdk "$SDK" --parent "$SRC" --ca "$CA" --out "$NEW"
```

Check login, policy, storage backend, lockout persistence and guest access after migration. Keep the predecessor offline. Never run two instances with the same identity. Never erase RPMB to resolve an error. Inspect integrated-v1/state/data/access_log.txt privately.

