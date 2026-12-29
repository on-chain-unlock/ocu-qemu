# Security boundary and publication checklist

Run only trusted code and guest images in a private, isolated lab. The host can inspect and replace the kernel, manifests, credentials and emulated storage. Native semihosting grants guest code access to host resources. Loopback HTTP is for local evaluation. Use isolated test identities and disconnected loads.

The lab demonstrates dm-verity, SELinux service confinement and OP-TEE storage continuity. Its emulator cannot provide a hardware monotonic counter against a hostile host. The manifest is unsigned. SHA-512 checks detect changes relative to a trusted copy. Obtain the expected digest through a separate authenticated channel.

Keep test credentials, backup passphrases, personalized outputs, runtime ZIPs, logs and state out of version control. Debug traces may contain key material. Never publish a private runtime or a full deployment. Report sensitive findings privately to the maintainer.

## Before redistribution

- Review Buildroot package versions, modifications, licensing and redistribution permissions for every component. Supply required notices, corresponding sources and build scripts, including the modified supplicant where applicable. These materials are not included in this candidate.
- Confirm rights for OCU scripts and branding. Record the compatible OP-TEE and kernel revisions used in qualification.
- Run the offline suite and full VM acceptance checks on the exact candidate. Authenticate and publish the final release digest after all changes.
- For real devices use a manufacturer-verified boot chain, signed TA, protected hardware state and a qualified recovery process. Never use the emulator or test override as production security.
