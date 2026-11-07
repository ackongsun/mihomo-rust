use super::xudp::*;
use mihomo_common::Destination;
use mihomo_protocol::Parse;

#[test]
fn xudp_invalid_names_address_types_and_truncated_data_do_not_become_empty_packets() {
    let target = Destination::Domain("local.test".into());
    let mut output = vec![0; 1024];
    let length = encode_xudp(
        &XudpEncode {
            session: 0,
            status: XudpStatus::New,
            error: false,
            target: Some((&target, 53)),
            global_id: None,
            payload: Some(b"data"),
        },
        &mut output,
    )
    .unwrap();
    for (index, value) in [(9, 9), (10, 0), (11, 0xff), (11, b'\n')] {
        let mut malformed = output[..length].to_vec();
        malformed[index] = value;
        assert!(matches!(parse_xudp(&malformed), Parse::Error));
    }
    assert!(matches!(parse_xudp(&output[..length - 1]), Parse::NeedMore));
    assert!(matches!(parse_xudp(&output[..length - 4]), Parse::NeedMore));
}

#[test]
fn xudp_all_target_families_new_keep_and_empty_data_preserve_metadata() {
    for target in [
        Destination::Ip("127.0.0.1".parse().unwrap()),
        Destination::Ip("::1".parse().unwrap()),
        Destination::Domain("local.test".into()),
    ] {
        for status in [XudpStatus::New, XudpStatus::Keep] {
            for payload in [None, Some(b"".as_slice()), Some(b"data\x00\xff".as_slice())] {
                let mut output = vec![0; 1024];
                let global_id = (status == XudpStatus::New).then_some([7; 8]);
                let length = encode_xudp(
                    &XudpEncode {
                        session: 513,
                        status,
                        error: false,
                        target: Some((&target, 5353)),
                        global_id,
                        payload,
                    },
                    &mut output,
                )
                .unwrap();
                for end in 0..length {
                    assert!(matches!(parse_xudp(&output[..end]), Parse::NeedMore));
                }
                let Parse::Ready((frame, consumed)) = parse_xudp(&output[..length]) else {
                    panic!("complete XUDP frame was rejected");
                };
                assert_eq!(consumed, length);
                assert_eq!(frame.session, 513);
                assert_eq!(frame.status, status);
                assert_eq!(frame.global_id, global_id);
                assert_eq!(frame.payload, payload);
                let address = frame.target.unwrap();
                assert_eq!(address.port, 5353);
                match (&target, address.host) {
                    (Destination::Ip(expected), XudpHost::Ip(actual)) => {
                        assert_eq!(*expected, actual)
                    }
                    (Destination::Domain(expected), XudpHost::Domain(actual)) => {
                        assert_eq!(expected, actual)
                    }
                    _ => panic!("target family changed"),
                }
            }
        }
    }
}

#[test]
fn xudp_control_empty_payload_and_stream_eof_are_distinct() {
    let mut output = vec![0; 128];
    for status in [XudpStatus::Keep, XudpStatus::End, XudpStatus::KeepAlive] {
        for payload in [None, Some(b"".as_slice())] {
            let length = encode_xudp(
                &XudpEncode {
                    session: 0,
                    status,
                    error: status == XudpStatus::End,
                    target: None,
                    global_id: None,
                    payload,
                },
                &mut output,
            )
            .unwrap();
            let Parse::Ready((frame, consumed)) = parse_xudp(&output[..length]) else {
                panic!("control frame rejected")
            };
            assert_eq!(consumed, length);
            assert_eq!(frame.payload, payload);
            assert_eq!(frame.error, status == XudpStatus::End);
            assert!(frame.target.is_none());
        }
    }
    assert!(matches!(parse_xudp(&[]), Parse::NeedMore));
}

#[test]
fn xudp_coalesced_frames_keep_each_source_and_do_not_consume_the_next_frame() {
    let first = Destination::Ip("127.0.0.1".parse().unwrap());
    let second = Destination::Ip("::1".parse().unwrap());
    let mut joined = Vec::new();
    for (target, payload) in [(&first, b"one".as_slice()), (&second, b"two".as_slice())] {
        let mut output = vec![0; 1024];
        let length = encode_xudp(
            &XudpEncode {
                session: 4,
                status: XudpStatus::Keep,
                error: false,
                target: Some((target, 8000)),
                global_id: None,
                payload: Some(payload),
            },
            &mut output,
        )
        .unwrap();
        joined.extend_from_slice(&output[..length]);
    }
    let Parse::Ready((one, consumed)) = parse_xudp(&joined) else {
        panic!("first frame")
    };
    assert_eq!(one.payload, Some(b"one".as_slice()));
    assert_eq!(
        one.target.unwrap().host,
        XudpHost::Ip("127.0.0.1".parse().unwrap())
    );
    let Parse::Ready((two, rest)) = parse_xudp(&joined[consumed..]) else {
        panic!("second frame")
    };
    assert_eq!(two.payload, Some(b"two".as_slice()));
    assert_eq!(
        two.target.unwrap().host,
        XudpHost::Ip("::1".parse().unwrap())
    );
    assert_eq!(consumed + rest, joined.len());
}

#[test]
fn xudp_declared_lengths_invalid_headers_and_output_capacity_fail_closed() {
    for invalid in [
        vec![0, 3, 0, 0, 2, 0],
        vec![1, 17],               // exceeds maximum bounded header
        vec![0, 4, 0, 0, 0, 0],    // unknown status
        vec![0, 4, 0, 0, 2, 4],    // unknown option
        vec![0, 5, 0, 0, 1, 0, 2], // missing destination
        vec![0, 12, 0, 0, 1, 0, 1, 0, 80, 1, 127, 0, 0, 1], // TCP network
        vec![0, 12, 0, 0, 1, 0, 2, 0, 0, 1, 127, 0, 0, 1], // zero port
    ] {
        assert!(matches!(parse_xudp(&invalid), Parse::Error));
    }
    let target = Destination::Ip("127.0.0.1".parse().unwrap());
    let mut output = vec![0; MAX_XUDP_FRAME];
    let payload = vec![5; u16::MAX as usize];
    let frame = XudpEncode {
        session: u16::MAX,
        status: XudpStatus::New,
        error: false,
        target: Some((&target, 65535)),
        global_id: Some([0; 8]),
        payload: Some(&payload),
    };
    let length = encode_xudp(&frame, &mut output).unwrap();
    assert!(matches!(parse_xudp(&output[..length]), Parse::Ready(_)));
    assert!(encode_xudp(&frame, &mut output[..length - 1]).is_err());
    let too_large = vec![0; 65536];
    assert!(encode_xudp(
        &XudpEncode {
            payload: Some(&too_large),
            ..frame
        },
        &mut output
    )
    .is_err());
    assert!(encode_xudp(
        &XudpEncode {
            session: 0,
            status: XudpStatus::New,
            error: false,
            target: None,
            global_id: None,
            payload: None
        },
        &mut output
    )
    .is_err());
}
