# QUIC Initial test vectors (hal::quicinit, ADR 0089 D7 / K-NIR KN-7)

| File | Source |
|---|---|
| `rfc9001_pkt.hex`, `rfc9001_crypto.hex` | RFC 9001 Appendix A.2: the client Initial (QUIC v1), protected packet and its CRYPTO frame |
| `rfc9369_pkt.hex`, `rfc9369_crypto.hex` | RFC 9369 Appendix A.2: the same for QUIC v2 |
| `split_d1.hex`, `split_d2.hex` | Generated with Python `cryptography` 41 (an independent AES-GCM / HKDF): RFC 9001's ClientHello across two v1 Initials, its CRYPTO frames out of order, with PING, ACK, PADDING, a token, an overlapping repeat, and a 10-byte DCID `a1b2c3d4e5f60718293a` |

Before use, each RFC packet was decrypted with that library: the derived keys equal the RFC's, and the plaintext is the RFC's CRYPTO frame followed by PADDING.
