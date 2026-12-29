# OCU QEMU 2.0.0 · ARM64 evaluation kit

Evaluate wallet-based access control on an ARM64 virtual device with OP-TEE, persistent emulated RPMB, SELinux service isolation and a dm-verity root.

Download **OCU-QEMU-2.0.0.zip** and follow QUICKSTART.md. Supply a configured OP-TEE workspace and the matching OCU SDK demo inputs. The factory has no enrolled OCU identity. Private deployments contain credentials.

The host tools support first enrollment, encrypted backup, same-profile updates and recovery of eligible interrupted builds with `bash ocu.sh resume`. Start an update with `bash ocu.sh upgrade`. Keep the old VM stopped.

This lab does not certify physical anti-rollback or hardware Secure Boot. Use isolated test devices. The hardware Debian staging workflow is separate. See THIRD_PARTY_NOTICES.md for the source assets. Check SHA512SUMS before use.
