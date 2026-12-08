<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# HSP v1: HookProbe Storage Protocol (specification baseline v0.1.0)

Status: specification for review, **not frozen** until the threat model (`threat-model.md`) has been reviewed. No
implementation exists. Published: its security does not depend on secrecy.

## 1. Summary

| Attribute | v1 |
|---|---|
| Transport | QUIC v1 (RFC 9000) with TLS 1.3 (RFC 9001) |
| Port | UDP 7443 by default |
| Encoding of control messages | Deterministic CBOR (RFC 8949, section 4.2) |
| Object model | Encrypted immutable objects in namespaces |
| Authentication | Device public-key identity, both ways |
| Authorisation | Capabilities issued by the owner |
| Transfer | Resumable chunk streams |
| Protocol version | 1.0 |

HSP has five layers: control (sessions, namespaces, devices, permissions), data (object transfer), security
(identity, capabilities, the end-to-end layer), QUIC, and IP over any interface. QUIC encrypts the connection.
It does not protect data from the storage node; the end-to-end layer does that, and the node carries only
ciphertext (ADR 0076).

## 2. Identities

- **The node** has an identity key pair. A client must verify the node it enrolled with; a discovery
  announcement is never an authentication.
- **Each device** has a UUID, an identity public key with a key version, an owner authorisation record, its
  namespace grants, a status and a revocation state.
- The node's identity private key is held under heqk's key custody rules; it is not in the protocol server's
  address space (ADR 0080).

## 3. Connection

1. The client finds a node (local discovery, or a stored address).
2. It opens a QUIC connection; TLS 1.3 completes.
3. The client checks the node's identity against the one it enrolled with. The first connection ever is the
   pairing of section 4 and nothing else.
4. The client proves possession of its device key (`AUTH_DEVICE`, a signed challenge bound to the TLS exporter of
   this connection, so that the proof cannot be replayed on another).
5. The node checks the device's status and loads its capabilities.
6. Operations are accepted, each checked against a capability.

## 4. Pairing

1. The owner opens Mission Control on the node and asks to add a device.
2. Mission Control shows a short-lived pairing challenge as a QR code: the node's address, the fingerprint of its
   identity key, and a one-time secret. It must not contain a long-lived private key or a storage credential.
3. The device scans it, generates its own key pair, connects, and proves possession of its private key together
   with knowledge of the one-time secret (`ENROLL_DEVICE`).
4. The owner approves the named device in Mission Control. This authorises its **session** at the node only.
5. On an **already enrolled device**, the user compares a short code derived from the new device's public key with
   the code the new device shows, and confirms. That device signs the new roster entry (threat model E1, E2).
6. A device that has verified the roster wraps the namespace key to the new device's public key; the node stores
   the envelope (`key-management.md`). The node never sees the namespace key and cannot add a roster entry.
7. The device is authorised.

The first device of a new node signs its own roster entry at set-up, bound to the node identity in the QR code.
Every roster change is announced to every enrolled device and to the owner.

A pairing challenge is valid for minutes, for one use.

## 5. Messages

A control message is one deterministic CBOR map on a bidirectional stream:

```
protocol_version, message_type, request_id, namespace_id, capability_reference, payload, extensions
```

A receiver must:
- reject duplicate map keys and any encoding that is not deterministic;
- enforce a maximum control message of 64 KiB and a nesting limit;
- reject an unknown extension that is marked critical;
- never size a buffer from a length field before checking it against a limit.

Every request has an id; every response is a result or a structured error with a code and no secret in it.

**Management and data are separate.** Enrolment, revocation, roster changes, retention and recovery need an
owner-class capability; a data capability (read, write, delete) can never perform them, and the browser interface
reaches management only.

**Limits per source** (threat model E6): connections, streams, in-flight data and request rates per device; pairing
attempts and connection attempts per unauthenticated address; memory bounded for any input.

## 6. Commands

| Command | Does | Needs |
|---|---|---|
| `HELLO` | Version and suite negotiation | An authenticated connection |
| `AUTH_DEVICE` | Device authentication | Challenge and response |
| `ENROLL_DEVICE` | Registers a device | Owner approval |
| `REVOKE_DEVICE` | Revokes a device | Owner capability |
| `LIST_NAMESPACE`, `CREATE_NAMESPACE` | Namespaces | Namespace or owner capability |
| `LIST_OBJECTS` | Lists a namespace's encrypted manifests since a root generation | Read capability |
| `BEGIN_PUT`, `PUT_CHUNK`, `COMMIT_OBJECT` | Uploads an object | Write capability |
| `RESUME_TRANSFER` | Returns the chunk ranges still missing | A valid transfer token |
| `GET_OBJECT` | Retrieves an object or a range of its chunks | Read capability |
| `VERIFY_OBJECT` | Has the node re-read and check an object's ciphertext | Read capability |
| `DELETE_OBJECT` | Removes an object from the current root | Delete capability |
| `CREATE_SNAPSHOT`, `RESTORE_SNAPSHOT` | Snapshots | Snapshot, owner or write capability |
| `GET_STORAGE_STATUS` | Health, capacity, replication state | Status capability |
| `REPLICATE_OBJECT` | Copies ciphertext to another volume or node | Replication capability |
| `GET_CHECKPOINT`, `PUT_CHECKPOINT` | Owner-signed root checkpoints (section 9) | Read; owner |

## 7. Transfer

Upload: `BEGIN_PUT` returns a transfer identifier and token; chunks go on unidirectional streams (`PUT_CHUNK`,
each chunk authenticated ciphertext); `COMMIT_OBJECT` carries the encrypted manifest. The node checks that every
chunk the manifest names is present and matches the manifest's ciphertext hashes, commits an HPSF transaction,
and only then answers. **An object is visible only after its commit; a partial upload never is.**

| Parameter | Initial value (a starting point for measurement, not a constant of the protocol) |
|---|---|
| Default chunk | 4 MiB |
| Largest chunk | 16 MiB |
| Concurrent uploads per device | 8 |
| Idle time-out | 60 s |
| Data in flight | Per hardware profile |

Interruption: the node keeps the staged chunks and their indices. The client reconnects (QUIC migration where the
path allows, otherwise a new connection), authenticates again, presents the transfer token, receives the missing
ranges and sends only those. A transfer token is short-lived, for one object, and bound to the device and the
namespace.

## 8. Durability and replication in responses

A `COMMIT_OBJECT` result says which state it reports: `primary` (the transaction is durable on the primary) or
`replicated` (also verified on the secondary). The node must not answer `primary` before HPSF confirms the commit
(ADR 0082). A client may ask for `replicated` and then waits for it. `GET_STORAGE_STATUS` never reports an
absent secondary as healthy.

## 9. Rollback protection

The node could serve an older root. Clients therefore keep the highest root generation they have seen per
namespace and refuse a lower one. The owner's devices sign checkpoints (namespace, root generation, root hash);
the node stores them append-only and serves them to other devices, so a device that was offline can tell a
rollback from a restore the owner made.

## 9a. Execution model: a sans-IO core

The HSP core never performs I/O itself. It is a state machine driven by events (a datagram arrived, a block
request completed, the deadline it asked for passed) that returns actions (datagrams to send, block requests,
its next deadline). On the node the kernel drives it as an event loop on core 0, with bulk data in pinned pages and
packet rings that never pass through a call (`kernel-interface-requirements.md` section 4). On a host a test driver
drives the same core. Any QUIC implementation chosen (section 10) must fit this shape: it may not own a socket or
a clock.

## 10. Implementation of QUIC: open

Two paths exist in Rust: a mature ecosystem whose high-level interface assumes an asynchronous runtime, and
early `no_std` implementations that are not independently audited. This baseline decides only the order:

1. a transport-independent HSP core, tested with a mature QUIC library on an ordinary computer;
2. an evaluation of candidates against RFC 9000, 9001 and 9002 and against heqk's event model;
3. interoperability and security testing before any is chosen for the node.

An unaudited QUIC implementation must not become a production security dependency.

## 11. Browser

A browser cannot open raw QUIC. The management interface is a restricted HSP binding over HTTPS served by Mission
Control; a WebTransport binding is a later, separately qualified option. Neither is a second storage protocol.

## 12. Failure behaviour

| Failure | Behaviour |
|---|---|
| Wi-Fi or Ethernet lost | The transfer stays resumable; the client reconnects over another interface |
| The client application dies | The staged transfer remains until its token expires |
| The node dies before a commit | The previous root is the state |
| Power lost during a commit | The last acknowledged commit, or the one in flight if its root was written |
| A corrupted object | Verification fails and an integrity error is reported; nothing is served as good |
| A lost device | Revoked; the namespace key epoch is rotated |
| The node is compromised | Ciphertext stays confidential; deletion, withholding and rollback are possible and detected as far as section 9 allows |
| A client is compromised | Everything that client could read is exposed |
