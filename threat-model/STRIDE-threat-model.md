# KVM/QEMU STRIDE Threat Model

## Scope
This threat model covers the attack surface of a KVM/QEMU virtualisation 
stack from the perspective of a malicious guest VM attempting to escape 
to the host. It focuses on the trust boundaries between guest, hypervisor, 
and host.

## Architecture Overview
Four trust boundaries exist in the KVM/QEMU stack:
- Boundary 1: Guest userspace → Guest kernel
- Boundary 2: Guest kernel → KVM module (hypercalls)
- Boundary 3: KVM/Guest → QEMU process (device emulation)
- Boundary 4: QEMU process → Host OS

The primary VM escape surface is Boundary 3. Boundary 2 is higher impact
but better protected. Boundary 4 represents post-escape escalation paths.

## Threat Register

| ID  | Boundary   | Component          | STRIDE | Threat | Likelihood | Impact | Risk | Mitigation |
|-----|------------|--------------------|--------|--------|------------|--------|------|------------|
| T01 | Boundary 3 | SLiRP networking   | E      | Guest sends crafted overlapping IP fragments triggering double-free in ip_reass(), corrupting QEMU heap to achieve code execution on host (CVE-2019-14378) | High | Critical | Critical | seccomp-bpf filter on QEMU process, ASLR, run QEMU as non-root |
| T02 | Boundary 3 | USB redirector     | D, E   | Guest sends combined USB transfer packets with attacker-controlled size, triggering stack overflow in redirect.c — at minimum DoS, potentially code execution (CVE-2021-3527) | Medium | High | High | Disable USB redirection when not required, stack canaries, input size validation |
| T03 | Boundary 3 | VMDK image parsing | I, D   | Specially crafted VMDK image triggers out-of-bounds read in block/vmdk.c, leaking up to 12 bytes of host memory or crashing QEMU process (CVE-2026-2243) | Medium | Medium | Medium | Restrict loading of untrusted disk images, bounds checking on read operations |
| T04 | Boundary 3 | VNC server         | S      | Guest tricks QEMU's VNC authentication into accepting spoofed credentials, gaining unauthorised console access to the VM or host display | Low | High | Medium | Enforce strong VNC authentication, use TLS, disable VNC when not required |
| T05 | Boundary 3 | Shared memory/IVSHMEM | T  | Guest tampers with shared memory regions to inject malicious data read by the host or another guest, breaking inter-VM isolation | Low | High | Medium | IOMMU enforcement, strict shared memory access controls |
| T06 | Boundary 3 | Virtio device emulation | E | Guest exploits a bug in virtio-blk or virtio-net emulation to corrupt QEMU heap — same class as T01 but via paravirtualised device interface rather than legacy emulation | Medium | Critical | High | Keep QEMU updated, seccomp-bpf, fuzz virtio device handlers |
| T07 | Boundary 2 | KVM hypercall handler | E  | Guest issues malformed hypercall with unexpected argument values, triggering a bug in KVM's kernel-space handler — more dangerous than Boundary 3 escapes as KVM runs in kernel mode | Low | Critical | High | KVM argument validation, kernel memory isolation, regular KVM security audits |
| T08 | Boundary 2 | KVM memory management | I | Guest manipulates memory balloon or page table entries to read host physical memory pages belonging to other VMs — cross-tenant memory disclosure | Low | Critical | High | IOMMU, strict EPT (Extended Page Table) enforcement, memory encryption (AMD SEV / Intel TDX) |
| T09 | Boundary 2 | KVM hypercall handler | D | Guest floods KVM with expensive hypercalls to exhaust host CPU resources, degrading or crashing all VMs on the physical host | Medium | High | High | Rate limiting on hypercalls, resource quotas per VM |
| T10 | Boundary 4 | Host filesystem    | I      | After VM escape, attacker reads host filesystem from QEMU process — accessing other VMs' disk images, secrets, or credentials stored on the host | High | Critical | Critical | Run QEMU in restricted filesystem namespace, read-only mounts where possible |
| T11 | Boundary 4 | Cross-VM memory    | I      | QEMU process has access to memory of all VMs it manages — attacker reads another tenant's VM memory after escaping their own VM | High | Critical | Critical | VM memory encryption (AMD SEV / Intel TDX), strict QEMU process isolation per VM |
| T12 | Boundary 4 | Host kernel        | E      | QEMU runs as root by default — attacker inside QEMU process exploits a host kernel vulnerability via syscalls to achieve full kernel-level control of the host | Medium | Critical | Critical | Run QEMU as non-root, seccomp-bpf allowlist to restrict available syscalls |
| T13 | Boundary 4 | QEMU process       | D      | Attacker kills QEMU process after escape, simultaneously terminating all VMs managed by that process — large scale availability impact in multi-tenant cloud | Medium | High | High | Run separate QEMU process per VM, automated restart policies |
| T14 | Boundary 1 | Guest kernel       | R      | Malicious guest modifies its own audit logs or disables logging before attempting escape, preventing forensic reconstruction of the attack path | Medium | Medium | Medium | Immutable logging to external host-side audit system, tamper-evident log forwarding |

