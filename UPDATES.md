# Backup, update and recovery

## Choose the operation

| Command | Use | Result |
|---|---|---|
| bash ocu.sh check | Freshly extracted kit | Manifest and offline tests |
| bash ocu.sh ta OP SRC NEW_DIR | First enrollment | Development TA under NEW_DIR/TA |
| bash ocu.sh provision --help | New device | List inputs for a new identity |
| bash ocu.sh run OP UNIT | Completed deployment | Foreground VM on loopback port 8082 |
| bash ocu.sh backup OLD SAVE | Stopped enrolled Minimal lab | Verified encrypted snapshot |
| bash ocu.sh upgrade OP OLD SAVE SDK PARENT CA NEW | Routine update | Backup followed by a separate deployment |
| bash ocu.sh update --help | Restore or update | List options for a stopped source or encrypted snapshot |
| bash ocu.sh resume OP SAVE NEW | Interrupted backup-based update | Finish the same deployment |

Use [the README commands](README.md#update-an-enrolled-minimal-vm) to define paths. Stop the VM before snapshotting. Preserve the previous deployment and passphrase offline. Keep the same compatible firmware, caller UID, TA, token and emulator. Updating SDK and Parent does not rotate the device key. The encrypted backup includes the previous personalized template and both state stores. Treat it as sensitive. Passphrases require at least 16 bytes. For automation, use a protected file with mode 600 outside the kit. Append its path to upgrade, or use --password-file PATH for backup, update or resume.

## Resume

For a failed upgrade built with this kit, keep the exact original encrypted backup, deployment directory and OP-TEE checkout. Run from OCU-Kit. Adjust all paths to the failed operation.

```bash
OP="$HOME/optee"
WORK="$HOME/ocu-lab-private"
SAVE="$WORK/unit-01.ocu"
NEW="$WORK/unit-02"
JOBS=1 bash ocu.sh resume "$OP" "$SAVE" "$NEW"
```

The wrapper defaults to two kernel jobs. JOBS=1 limits kernel compilation for diagnosis. If BOOT_READY is absent the command invokes the incremental lab build. Otherwise it checks the existing artifacts. It checks the backup and prepared manifest against resume.sha512, verifies the boot files, compares device configuration and restores through the ordinary update finalizer. A successful resume prints OCU UPDATE VERIFIED. Then run:

```bash
bash ocu.sh run "$OP" "$NEW"
```

Resume requires BUILD_FAILED, resume.sha512 and no state or deployment-mode in the destination. It excludes older kits without a binding record, direct directory updates, new provisioning, and abrupt kills without a failure marker. Never create or remove markers by hand. For an unsupported failure keep the failed directory, select an unused output path, and use the original backup:

```bash
NEW="$WORK/unit-02-retry"
bash ocu.sh update --optee-root "$OP" --previous "$SAVE" --sdk "$SDK" --parent "$SRC" --ca "$CA" --out "$NEW"
```

## Acceptance checks

1. Confirm verified root, enforcing SELinux, supplicant UID 101 and Parent UID 1100. External TEE open denials from the boot self-test are expected. Denials for the actual services require investigation.
2. Check new boot timestamps. Look for PIN_HARDWARE_ACTIVE if previously enabled. Verify OP-TEE, RPMB, rollback protection and prior whitelist entries in the protected panel.
3. Confirm an authorized and an unauthorized guest. Verify owner login. Check GRANDPA_CHECKPOINT_RESTORED in the current boot log before claiming checkpoint reuse.
4. On an isolated guest route, verify the previous PIN offline and check lockout persistence across a restart. Confirm online recovery. Do not publish PINs or secure-world logs.
5. For Relaychain timeout testing keep Matrixchain and OCU reachable and wait until proof refresh is due. Check guest_during_sync with a valid signed whitelist. Test the qualifying signer as guest and confirm admin remains unavailable while required proofs are pending. A fresh proof can still permit admin login.
6. Retire the previous deployment only after acceptance. Never operate both copies. Restoring an old lab snapshot can restore old authorization state.

## Troubleshooting

- Port occupied: run `ss -ltnp 'sport = :8082'` and shut down the known VM from its own console.
- GCC internal error: retain the first error, check disk, memory and toolchain integrity. Try one job. Repeated crashes require investigation.
- Missing veritysetup: install cryptsetup-bin. Preserve /usr/sbin in PATH.
- Missing or corrupt RPMB, identity mismatch or changed firmware: stop and retain evidence. Do not initialize a replacement over existing state.
- Access logs are under integrated-v1/state/data. Inspect console.log locally. Boot traces are under integrated-v1/verified-boot-lab. Redact sensitive details before sharing.


## QEMU clock synchronization and 2.0.0 migration

The update tool accepts the original reviewed OCU QEMU 2.0.0
initialization script during backup through an explicit SHA-256
allowlist. Updated images must contain the current initialization
script. Unknown initialization scripts are rejected.

Keep the previous deployment stopped during migration.
Preserve the encrypted backup until the updated deployment has
been successfully tested.

The QEMU guest checks its emulated RTC before launching OCU and
approximately every 60 seconds. A delay exceeding five seconds
triggers forward synchronization. Backward adjustments are avoided.

The host clock must be accurate. Forward adjustments may affect
wall-clock-based lockouts. Hardware integrators must provide an
appropriate trusted time source.
