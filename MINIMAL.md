# OCU QEMU Minimal 2.0.0 • private evaluation candidate

This edition contains a cleaned Buildroot CPIO and tooling, not a bootable ISO.
It targets the existing OP-TEE ARM64 lab. Repeat boot qualification after every image change.
Run python3 -B test_minimal.py in the extracted kit. Then use START.md step 2
with your own pristine SDK, signed TA, Parent, CA bundle, simulated token and
private provisioning inputs. Extract and build on private Linux storage.

## First boot and updates

Use a fresh output directory and new enrollment. Do not copy previous root-run
state, RPMB or backups. The OP-TEE caller identity changes. Keep the old lab
and backup offline. The previous lab's launcher and repair script must stay
with that version. Only test OTA between compatible Minimal deployments.
The recovery process must never silently reset the protected state.

The protected root owns application files. The intended launch identities are
ocu 1100:1100 and tee 101:102. Neither has a login shell or supplementary
groups. The init process retains root for mounts, security policy and device
setup. Only the two services drop privileges. Each has a separate 0700 store.
The loader requires SELinux enforcement. On boot check for both messages:

    OCU: supplicant domain OK, UID 101
    OCU: parent domain OK, UID 1100

These checks also require NoNewPrivs and zero effective capabilities. Stop
on a denial and retain the audit line. Never turn off SELinux to pass a test.
Check /api/status, initial admin verification, signed enrollment, PIN lockout,
cold reboot, guest access, emergency PIN and a same-profile OTA before release.

## Boundaries

QEMU forwards HTTP on host loopback only. No TLS proxy is bundled. Never
expose the test listener externally. No proxy user is needed until a proxy
is actually deployed. Real installations must isolate the proxy, use HTTPS,
restrict emergency access to local clients, and limit outbound network access.
Yama and a syscall allowlist require separate compatibility testing.
No secure-world UART log is written by this launcher. Disable sensitive
firmware debug builds at source for production. The emulator uses native
semihosting, host-backed storage and simulated RPMB. It is not a hardware
trust anchor. The lab SELinux policy is not a production policy.
The factory is a filtered binary image, not a reproducible minimal source
build. Before publication use reviewed Buildroot sources, include applicable
licenses, notices and corresponding source, and verify firmware signing.
The Debian staging files are experimental and do not implement this profile.
