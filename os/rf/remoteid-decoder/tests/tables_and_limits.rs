// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// Checks every value of the code tables, the accessors' units and signs, and the
// last-accepted / first-refused lengths and positions of the decoder.
use remoteid_decoder::*;

fn frame(kind: u8) -> [u8; 25] {
    let mut b = [0u8; 25];
    b[0] = (kind << 4) | 2;
    b
}

fn location(b: &[u8; 25]) -> Location {
    match decode(b) {
        Ok(Message::Location(m)) => m,
        other => panic!("not a location: {other:?}"),
    }
}

#[test]
fn every_code_of_each_table_keeps_its_meaning() {
    use remoteid_decoder::MessageType as M;
    let kinds = [(0, M::BasicId), (1, M::Location), (2, M::Auth), (3, M::SelfId), (4, M::System), (5, M::OperatorId), (15, M::MessagePack)];
    for (n, want) in kinds {
        assert_eq!(message_type(&frame(n)), Ok(want));
    }
    use remoteid_decoder::UaType as U;
    let ua = [U::None, U::Aeroplane, U::HelicopterOrMultirotor, U::Gyroplane, U::HybridLift, U::Ornithopter, U::Glider, U::Kite,
        U::FreeBalloon, U::CaptiveBalloon, U::Airship, U::FreeFallParachute, U::Rocket, U::TetheredPoweredAircraft, U::GroundObstacle, U::Other];
    use remoteid_decoder::IdType as I;
    let ids = [I::None, I::SerialNumber, I::CaaRegistrationId, I::UtmAssignedUuid, I::SpecificSessionId, I::Reserved(5)];
    for (n, want) in ua.iter().enumerate() {
        let id = n % ids.len();
        let mut b = frame(0);
        b[1] = ((id as u8) << 4) | n as u8;
        let got = match decode(&b) { Ok(Message::BasicId(m)) => Some((m.id_type, m.ua_type)), _ => None };
        assert_eq!(got, Some((ids[id], *want)));
    }
    use remoteid_decoder::OperationalStatus as S;
    let status = [S::Undeclared, S::Ground, S::Airborne, S::Emergency, S::RemoteIdSystemFailure, S::Reserved(5)];
    for (n, want) in status.iter().enumerate() {
        let mut b = frame(1);
        b[1] = (n as u8) << 4;
        assert_eq!(location(&b).status, *want);
    }
    let names = ["none", "UAS ID signature", "operator ID signature", "message set signature", "network Remote ID", "specific authentication",
        "reserved", "reserved", "reserved", "reserved", "private use", "private use", "private use", "private use", "private use", "private use", "not a 4-bit type"];
    for (n, want) in names.iter().enumerate() {
        assert_eq!(auth_type_name(n as u8), *want);
    }
}

#[test]
fn location_and_system_values_keep_sign_unit_and_limit() {
    let mut b = frame(1);
    b[1] = 2; // add 180 degrees
    b[2] = 179;
    assert_eq!(location(&b).direction_deg(), Some(359));
    b[2] = 180;
    assert_eq!(location(&b).direction_deg(), None);
    b[4] = (-4i8) as u8;
    b[5..9].copy_from_slice(&(-300_000_000i32).to_le_bytes());
    b[9..13].copy_from_slice(&(-1_400_000_000i32).to_le_bytes());
    b[21..23].copy_from_slice(&[0xFF, 0xFF]);
    let m = location(&b);
    assert_eq!((m.latitude_deg(), m.longitude_deg()), (-30.0, -140.0));
    assert_eq!((m.speed_vertical_cm_s(), m.speed_vertical_m_s()), (-200, -2.0));
    assert_eq!((m.timestamp_ds(), m.timestamp_s()), (None, None));
    assert_eq!(m.height_type, HeightType::AboveTakeoff);
    let cases = [(900_000_000, 1_800_000_000, true), (-900_000_000, -1_800_000_000, true), (0, 1, true), (1, 0, true), (0, 0, false),
        (900_000_001, 1, false), (-900_000_001, 1, false), (1, 1_800_000_001, false), (1, -1_800_000_001, false)];
    for (lat, lon, ok) in cases {
        b[5..9].copy_from_slice(&i32::to_le_bytes(lat));
        b[9..13].copy_from_slice(&i32::to_le_bytes(lon));
        assert_eq!(location(&b).position_e7(), if ok { Some((lat, lon)) } else { None });
    }
    let mut s = frame(4);
    s[2..6].copy_from_slice(&(-300_000_000i32).to_le_bytes());
    s[6..10].copy_from_slice(&(-1_400_000_000i32).to_le_bytes());
    s[13..15].copy_from_slice(&2200u16.to_le_bytes()); // 100 m
    s[15..17].copy_from_slice(&2100u16.to_le_bytes()); // 50 m
    let got = match decode(&s) { Ok(Message::System(m)) => Some(m), _ => None }.unwrap();
    assert_eq!((got.operator_latitude_deg(), got.operator_longitude_deg()), (-30.0, -140.0));
    assert_eq!((got.area_ceiling_dm(), got.area_floor_dm()), (Some(1_000), Some(500)));
    assert_eq!((got.area_floor_m(), got.operator_altitude_geo_dm()), (Some(50.0), None));
}

#[test]
fn text_is_trimmed_and_pack_limits_hold() {
    let mut b = frame(3);
    b[2..8].copy_from_slice(b"TEST  ");
    let text = match decode(&b) { Ok(Message::SelfId(m)) => Some(m), _ => None }.unwrap();
    assert_eq!(text.description_bytes(), b"TEST");
    b[2..25].copy_from_slice(&[b' '; 23]);
    let blank = match decode(&b) { Ok(Message::SelfId(m)) => Some(m), _ => None }.unwrap();
    assert_eq!(blank.description_bytes(), b"");
    assert_eq!((protocol_version(&b), protocol_version(&[])), (Ok(2), Err(Error::TooShort)));

    let mut p = [0u8; 3 + 25 + 24];
    p[..3].copy_from_slice(&[0xF2, 25, 9]);
    assert_eq!(decode(&p), Ok(Message::MessagePack));
    assert!(pack_messages(&p).is_ok());
    p[2] = 10;
    assert_eq!(decode(&p), Err(Error::BadPackCount(10)));
    assert_eq!(pack_messages(&p).err(), Some(Error::BadPackCount(10)));
    p[2] = 2;
    p[3] = 0x02;
    let mut it = messages(&p);
    assert!(matches!(it.next(), Some(Ok(Message::BasicId(_)))));
    assert_eq!(it.next(), Some(Err(Error::TooShort)));
    assert_eq!(it.next(), None);
    assert_eq!(pack_messages(&p[..2]).err(), Some(Error::TooShort));
    assert_eq!(pack_messages(&frame(1)).err(), Some(Error::UnknownType(1)));
}

#[test]
fn transports_accept_only_their_own_whole_structures() {
    let mut ad = [0u8; 31];
    ad[..6].copy_from_slice(&[30, 0x16, 0xFA, 0xFF, 0x0D, 7]);
    assert_eq!(from_bt_service_data(&ad).map(|f| f.payload.len()), Some(25));
    assert_eq!(from_bt_service_data(&ad[..30]), None); // cut off
    for (at, wrong) in [(0, 29), (0, 0), (1, 0x15), (4, 0x0C)] {
        let mut bad = ad;
        bad[at] = wrong;
        assert_eq!(from_bt_service_data(&bad), None);
    }

    let ie = [0xDD, 8, 0xFA, 0x0B, 0xBC, 0x0D, 7, 1, 2, 3];
    assert_eq!(from_wifi_beacon_ies(&ie), Some(Framed { counter: 7, payload: &[1, 2, 3] }));
    assert_eq!(from_wifi_beacon_ies(&ie[..9]), None);
    for (at, wrong) in [(0, 0xDC), (1, 7), (2, 0xFB), (5, 0x0C)] {
        let mut bad = ie;
        bad[at] = wrong;
        assert_eq!(from_wifi_beacon_ies(&bad), None);
    }

    assert_eq!(from_nan_service_info(&[7, 1, 2, 3]).map(|f| f.counter), Some(7));
    assert_eq!(from_nan_service_info(&[7, 1, 2]), None);
}
