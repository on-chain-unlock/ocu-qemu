# Maintainer checklist

Recommended repository name: **ocu-qemu**. Suggested description: **ARM64 evaluation environment for OCU CoreSDK with OP-TEE, emulated RPMB, SELinux, dm-verity and encrypted updates.**

The checkout contains scripts, documentation and notices. Release assets stay outside Git. Keep this release on a separate clean checkout. Use a private draft until approval.

1. Review the project license decision for OCU-authored files. No third-party license is automatically applied to original OCU work. Verify copyrights and permissions for any derived scripts.
2. Run `bash ocu.sh check-tools`. For the full offline suite install the matching image with `python3 -IB tools/image.py /path/to/OCU-QEMU-2.0.0.zip` and run `bash ocu.sh check`. Repeat the acceptance tests in UPDATES.md on the candidate. Keep test outputs outside Git.
3. Obtain the Arm GNU Toolchain 14.3.Rel1 source snapshot and its vendor .sha256asc file through a trusted channel. The helper compares the vendor digest with the local SHA-256. It does not authenticate a detached signature.
4. From the repository root run `bash tools/stage-release.sh "$OPTEE_ROOT" "$ARM_DIR" "$KIT_ZIP" "$NEW_DIRECTORY"`. Supply the original Buildroot legal-info output, the external toolchain, clean source revisions and a fresh destination. The script rebuilds a source candidate from local inputs. It does not distribute the earlier private collection. The script does not upload anything.
5. Inspect the source candidate and each nested archive for personal paths, credentials, signing keys, test fixtures and license obligations. Check the external overlays, post-build scripts and all effective configurations. Review third-party source requirements including per-file copyright notices, OP-TEE modifications, glibc, GCC runtimes and PC/SC spy. Confirm access to the corresponding build inputs. If the contents change, regenerate checksums and test again.
6. Create a GitHub Release draft targeting a reviewed commit tagged v2.0.0. Paste RELEASE.md and attach every file inside candidate, including the two source assets, the Arm checksum sidecar, notices, kit and SHA512SUMS. Authenticate release checksums with your established signing workflow. Verify the download from a clean directory before publishing.

The standalone kit and the repository have separate manifests. Do not rename GitHub's automatic source download to the release kit. The automatic archive omits the factory. Never attach backups, state, host logs or the private review archives.
