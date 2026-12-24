<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# remoteid-decoder

Receive-only decoder for ASTM F3411 / EN 4709-002 broadcast Remote ID ("Open Drone ID") —
Layer 1. See the workspace [README](../README.md) for scope, verification status and
boundaries.

- Decodes the 25-byte messages: Basic ID, Location/Vector, Authentication, Self ID, System,
  Operator ID, and the Message Pack.
- Lifts the payload out of its radio transport, including the 1-byte message counter:
  Bluetooth service data (`from_bt_service_data`), the Wi-Fi beacon vendor element
  (`from_wifi_beacon_ies`) and Wi-Fi NAN service info (`from_nan_service_info`).
- Walks a payload with one iterator whether it holds one message or a Message Pack
  (`messages`).
- Joins the pages of a multi-page Authentication message (`AuthAssembler`): up to 16 pages
  in any order, the declared data length, and any additional (for example error-correction)
  bytes. It verifies nothing; a complete set is still an unauthenticated claim.
- No floating point by default: positions in 1e-7 degree (`position_e7`,
  `operator_position_e7`), altitudes in decimetres, speeds in cm/s. Degree, metre and m/s
  accessors are behind the `float` feature. Positions off the globe are rejected.

Field layout, enums and scaling were taken from the OpenDroneID reference library
(`opendroneid-core-c`, protocol v2). The transport framing follows the `receiver-android`
parser and `opendroneid-core-c` `wifi.c`.

Still to check against the ASTM F3411 text and a real capture: multi-byte endianness
(little-endian is assumed) and the transport framing as a whole. Authentication messages are
parsed and joined but not verified: no signature is checked and no key is held. Remote ID covers only aircraft that choose to broadcast.
