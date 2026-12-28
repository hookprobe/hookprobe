// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! What an end costs a session: the state is small and holds no buffer.
use hsp_link::desk::Desk;
use hsp_link::{Call, Server};

#[test]
fn an_end_of_a_session_is_small() {
    let (server, call) = (std::mem::size_of::<Server>(), std::mem::size_of::<Call>());
    println!("Server {server} bytes, Call {call} bytes");
    assert!(server <= 128 && call <= 128, "Server {server}, Call {call}");
    let desk = std::mem::size_of::<Desk<8>>();
    println!("Desk for eight sessions {desk} bytes");
    assert!(desk <= 1_400, "{desk}");
}
