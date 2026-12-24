// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Wi-Fi NAN: find the Remote ID service info in a NAN service discovery frame.
//!
//! Remote ID over Wi-Fi NAN is not in a beacon. It is in a public action frame sent to
//! the NAN network address, and a scan result never carries one. This module reads such
//! a frame once a driver can deliver it.
//!
//! Layout source: `opendroneid-core-c` (Apache-2.0), `libopendroneid/odid_wifi.h` and
//! the builder and parser in `libopendroneid/wifi.c`, at commit `9af94af4f55e`, read
//! 2026-12-24. No code from it is here. Nothing was checked against the Wi-Fi Aware
//! specification or the ASTM text, and no frame from a real transmitter has been parsed.
//!
//! ```text
//! management header, 24 bytes: frame control(2) duration(2) DA(6) SA(6) BSSID(6) sequence(2)
//! action body:                 category 0x04, action 0x09, OUI 50 6F 9A, type 0x13
//! attributes, each:            id(1) length(2, little-endian) body
//! service descriptor (id 3):   service id(6) instance(1) requestor(1) control(1)
//!                              service-info length(1) service info
//! service info:                counter(1) Message Pack
//! ```
//!
//! Two things differ from the reference parser, both on purpose. It expects the service
//! descriptor to be the first attribute; this walks the attributes to find it. It also
//! requires instance id 1 and a descriptor-extension attribute after; this does not.
//!
//! One thing is as strict as the reference: the control byte must be `0x10`. With other
//! values the descriptor may hold more fields before the service info, and their layout
//! is not in the source this was written from.

use remoteid_decoder::NAN_SERVICE_ID;

/// Length of the management header in front of the action body.
pub const MGMT_HEADER: usize = 24;
/// The type and subtype bits of the frame-control field.
pub const FC_TYPE_SUBTYPE_MASK: u16 = 0x00FC;
/// Type management, subtype action.
pub const FC_MGMT_ACTION: u16 = 0x00D0;
/// The address NAN service discovery frames are sent to.
pub const NAN_NETWORK_ADDR: [u8; 6] = [0x51, 0x6F, 0x9A, 0x01, 0x00, 0x00];
/// Category: public action.
pub const CATEGORY_PUBLIC: u8 = 0x04;
/// Public action: vendor specific.
pub const ACTION_VENDOR_SPECIFIC: u8 = 0x09;
/// The Wi-Fi Alliance OUI.
pub const WFA_OUI: [u8; 3] = [0x50, 0x6F, 0x9A];
/// OUI type of NAN.
pub const OUI_TYPE_NAN: u8 = 0x13;
/// Attribute id of the service descriptor.
pub const ATTR_SERVICE_DESCRIPTOR: u8 = 0x03;
/// The only service-control value whose descriptor layout is known here.
pub const SERVICE_CONTROL: u8 = 0x10;

/// Bytes of the action body before the first attribute.
const ACTION_FIXED: usize = 6;
/// Bytes of a service descriptor before its service info.
const DESCRIPTOR_FIXED: usize = 10;

/// An action frame addressed to the NAN network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NanFrame<'a> {
    /// The transmitter's address. It may be random.
    pub sa: [u8; 6],
    /// The action body: from the category byte to the end of the frame.
    pub body: &'a [u8],
}

/// Split a management frame (header first, no radio header in front, no frame check
/// sequence needed after) into its sender and action body. `None` unless it is an action
/// frame addressed to [`NAN_NETWORK_ADDR`].
pub fn action_frame(frame: &[u8]) -> Option<NanFrame<'_>> {
    if frame.len() < MGMT_HEADER {
        return None;
    }
    let fc = u16::from_le_bytes([frame[0], frame[1]]);
    if fc & FC_TYPE_SUBTYPE_MASK != FC_MGMT_ACTION || frame[4..10] != NAN_NETWORK_ADDR {
        return None;
    }
    let mut sa = [0u8; 6];
    sa.copy_from_slice(&frame[10..16]);
    Some(NanFrame { sa, body: &frame[MGMT_HEADER..] })
}

/// The Remote ID service info in the body of a NAN service discovery frame: the counter
/// byte and the Message Pack, as [`remoteid_decoder::from_nan_service_info`] reads them.
///
/// `body` starts at the category byte. `None` if it is not a NAN service discovery
/// frame, or holds no descriptor for the Remote ID service whose layout is known.
pub fn service_info(body: &[u8]) -> Option<&[u8]> {
    if body.len() < ACTION_FIXED
        || body[0] != CATEGORY_PUBLIC
        || body[1] != ACTION_VENDOR_SPECIFIC
        || body[2..5] != WFA_OUI
        || body[5] != OUI_TYPE_NAN
    {
        return None;
    }
    let attrs = &body[ACTION_FIXED..];
    let mut i = 0usize;
    // each turn moves on by at least three bytes, so the walk is bounded by the frame
    while i + 3 <= attrs.len() {
        let id = attrs[i];
        let len = u16::from_le_bytes([attrs[i + 1], attrs[i + 2]]) as usize;
        let end = i + 3 + len;
        if end > attrs.len() {
            return None; // an attribute that runs past the frame: nothing after it is trusted
        }
        let a = &attrs[i + 3..end];
        if id == ATTR_SERVICE_DESCRIPTOR && a.len() >= DESCRIPTOR_FIXED && a[..6] == NAN_SERVICE_ID && a[8] == SERVICE_CONTROL {
            let info_len = a[9] as usize;
            if DESCRIPTOR_FIXED + info_len <= a.len() {
                return Some(&a[DESCRIPTOR_FIXED..DESCRIPTOR_FIXED + info_len]);
            }
        }
        i = end;
    }
    None
}
