<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# HookProbe Storage: threat model (baseline v0.1.0)

Status: for review. It states what the architecture answers and what it does not.

## 1. What is protected

1. The confidentiality of the owner's file contents and names.
2. Their integrity: what is read is what was written, or an error.
3. Their durability: what was acknowledged survives a loss of power and the failure of the secondary.
4. Control: only enrolled devices with a capability act, and the owner can revoke any of them.

## 2. Attackers and answers

| Attacker | Can | The design's answer | What remains |
|---|---|---|---|
| Someone on the home network | Send anything to UDP 7443; announce a false node | Mutual device authentication; pairing binds the node's key; strict message limits; the server is isolated from the kernel (ADR 0080) | Denial of service by volume |
| A compromised protocol server | Read and alter everything that server holds | It holds ciphertext and wrapped keys only; no unrestricted block access; no identity private key | Deleting, withholding, replaying, rolling back (detected by checkpoints, HSP section 9) |
| A compromised node, kernel included | All of the above and the disks | End-to-end encryption (ADR 0076) | Loss of availability; the metadata leaks listed in HPSF section 11 |
| A thief with the disk | Read every block | Everything stored is ciphertext; keys are on clients | Sizes and counts |
| A lost or stolen enrolled device | Use its keys until revoked; keep what it copied | Revocation and a new key epoch; platform key store | Everything it had already read |
| A compromised client (malware, ransomware) | Read, change and delete as that device may | Capabilities scoped per device; snapshots with a retention lock; conflict versions | Whatever that device was allowed and no snapshot protects |
| A drive that lies about flush | Lose acknowledged writes | Qualification by power-cut test; a ring of roots; a damaged newest state is reported, not hidden (ADR 0082) | Loss of the most recent commits on an unqualified drive |
| A supplier of dependencies | Introduce a flaw | Few dependencies; primitives from reviewed crates already in the tree; no unaudited QUIC in production | Residual risk in any dependency |

## 3. Removed by construction

There is no shell, no interpreter and no add-on application on the node, so the families that dominate the
exploited record of NAS devices (command injection, web-script flaws, vulnerable add-ons) have nothing to act on.
This does not remove errors in this product's own authentication, capability checks or parsing; those are the
subject of the protocol tests.

## 4. Not answered by this architecture

- An attacker who controls an enrolled device with the owner's capability.
- The owner losing every device and the recovery key.
- Traffic analysis beyond what QUIC hides.
- Physical attacks on the node while it runs (covered, as far as they are, by heqk's own boot and key custody).
