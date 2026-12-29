# OCU QEMU 2.0.0 · third-party materials

The OCU test SDK and wallet are separate products. This repository does not grant rights to them. Upstream components retain their own licenses. For OCU-authored files, no additional license grant is made by this notice.

The target inventory in [target.csv](third-party/evidence/target.csv) describes Buildroot inputs before filtering. The word “unknown” reflects missing Buildroot package metadata. It grants no permissions. See [license texts](third-party/notices/licenses), [component revisions](third-party/evidence/revisions.txt) and [Arm notices](third-party/notices/arm-license.txt).

| Component | Relevant materials |
|---|---|
| Buildroot 2025.05 and BusyBox 1.37.0 | GPL-2.0 and component notices, configuration and source patches |
| util-linux, keyutils, OpenSC | Mixed component licenses including GPL, LGPL and BSD |
| PC/SC Lite 2.1.0 | Includes libpcscspy, retain GPL-3.0-or-later source and notices for spy code |
| curl, OpenSSL, zlib, TPM2-TSS | Per-package notices in the target inventory |
| OP-TEE client | [Default license](third-party/notices/optee_client/LICENSE), individual source notices and [local RPMB patch](third-party/persistent-rpmb.patch) |
| Arm GNU Toolchain 14.3.Rel1 | glibc 2.40 and GCC runtimes. See included licenses for applicable LGPL and GCC Runtime Library Exception terms |

For a binary release, corresponding materials are provided separately as OCU-QEMU-Sources-2.0.0.tar.gz and arm-gnu-toolchain-src-snapshot-14.3.rel1.tar.xz alongside the kit. Do not distribute the binary without the required accompanying materials. The build host supplies QEMU, the kernel tree, boot firmware and development tools separately. Source references are not proof that the boot host or its software is trustworthy.
