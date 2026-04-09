# KVM/QEMU Hypervisor Security Research

Security research project covering threat modeling, CVE analysis, and fuzzing of the KVM/QEMU hypervisor stack.

## Structure
- `/threat-model` — STRIDE threat model of the KVM/QEMU attack surface
- `/cve-analysis` — Deep-dive analysis of real VM escape CVEs with annotated C source
- `/fuzzing` — AFL++ fuzzing harness targeting QEMU device emulation
- `/tooling` — Python tooling for CVE ingestion and risk scoring

## Research Goals
1. Map the KVM/QEMU attack surface using STRIDE
2. Understand real VM escape exploit chains at the source code level
3. Implement and validate fuzzing methodology against device emulation targets
4. Document mitigations and their effectiveness against each threat

*Work in progress*
