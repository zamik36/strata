use super::*;

// Non-single-segment Zstandard frame with a 256 KiB window, a content size of
// 512 bytes, and one last RLE block yielding 512 copies of b'x'.
const WINDOWED_PAYLOAD: [u8; 12] = [
    0x28, 0xb5, 0x2f, 0xfd, 0x40, 0x40, 0x00, 0x01, 0x03, 0x10, 0x00, b'x',
];
const SKIPPABLE_PAYLOAD: [u8; 8] = [0x50, 0x2a, 0x4d, 0x18, 0, 0, 0, 0];

#[test]
fn raw_fallback_and_wire_layout() {
    let empty = encode(b"").unwrap();
    assert_eq!(empty.len(), 41);
    assert!(decode(&empty).unwrap().is_empty());

    let small = [b'x'; 48];
    let frame = encode(&small).unwrap();
    assert_eq!(&frame[..9], b"STF\x01\0\x30\0\0\0");
    assert_eq!(&frame[9..57], &small);
    assert_eq!(&frame[57..], blake3::hash(&frame[..57]).as_bytes());
    assert_eq!(decode(&frame).unwrap(), small);

    let mut state = 0x1234_5678_u32;
    let noise: Vec<_> = (0..MAX_PLAINTEXT_LEN)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state as u8
        })
        .collect();
    let frame = encode(&noise).unwrap();
    assert_eq!(frame[4], RAW);
    assert_eq!(frame.len(), noise.len() + FRAME_OVERHEAD);
    assert_eq!(decode(&frame).unwrap(), noise);
}

#[test]
fn zstd_round_trip_and_savings() {
    for len in [512, MAX_PLAINTEXT_LEN] {
        let input = vec![b'x'; len];
        let frame = encode(&input).unwrap();
        assert_eq!(frame[4], ZSTD);
        assert!(frame.len() <= input.len() * 7 / 8);
        assert_eq!(decode(&frame).unwrap(), input);
    }
}

#[test]
fn reused_context_preserves_independent_frames() {
    let mut encoder = FrameEncoder::default();
    assert_eq!(encoder.encode(b"").unwrap(), encode(b"").unwrap());
    assert!(encoder.compressor.is_none());

    let full = vec![b'a'; MAX_PLAINTEXT_LEN];
    let tail = [b'b'; 8192];
    for (input, codec) in [
        (full.as_slice(), ZSTD),
        (b"raw".as_slice(), RAW),
        (&tail, ZSTD),
        (b"", RAW),
    ] {
        let frame = encoder.encode(input).unwrap();
        assert_eq!(frame, encode(input).unwrap());
        assert_eq!(frame[4], codec);
        assert_eq!(decode(&frame).unwrap(), input);
        if codec == ZSTD {
            let payload = &frame[HEADER_LEN..frame.len() - blake3::OUT_LEN];
            assert_eq!(zstd::bulk::decompress(payload, input.len()).unwrap(), input);
        }
    }
}

#[test]
fn rejects_truncated_frames_and_detects_corruption() {
    for frame in [encode(b"raw").unwrap(), encode(&[b'x'; 512]).unwrap()] {
        for end in 0..frame.len() {
            assert!(decode(&frame[..end]).is_err());
        }
        // Change the declared length, payload or digest while preserving the
        // frame's outer size and leaving the original digest in place.
        for index in [5, HEADER_LEN, frame.len() - 1] {
            let mut corrupted = frame.clone();
            corrupted[index] ^= 1;
            assert!(matches!(decode(&corrupted), Err(Error::ChecksumMismatch)));
        }
    }
}

#[test]
fn rejects_outer_size_violations_and_garbage() {
    let large = vec![0; MAX_PLAINTEXT_LEN + 1];
    assert!(matches!(encode(&large), Err(Error::InputTooLarge)));

    for frame in [
        vec![0; FRAME_OVERHEAD],
        assemble(RAW, 0, &large),
        assemble(RAW, MAX_PLAINTEXT_LEN + 1, b""),
        assemble(ZSTD, u32::MAX as usize, &WINDOWED_PAYLOAD),
        assemble(2, 0, b""),
        assemble(RAW, 3, b"ra"),
        assemble(RAW, 3, b"raw!"),
        [encode(b"raw").unwrap(), encode(b"").unwrap()].concat(),
    ] {
        assert!(decode(&frame).is_err());
    }
}

#[test]
fn rejects_trailing_and_extra_zstd_frames() {
    for suffix in [b"garbage".as_slice(), &WINDOWED_PAYLOAD, &SKIPPABLE_PAYLOAD] {
        let payload = [WINDOWED_PAYLOAD.as_slice(), suffix].concat();
        assert!(matches!(
            decode(&assemble(ZSTD, 512, &payload)),
            Err(Error::InvalidFrame)
        ));
    }
    assert!(matches!(
        decode(&assemble(ZSTD, 0, &SKIPPABLE_PAYLOAD)),
        Err(Error::InvalidFrame)
    ));
    for end in 0..WINDOWED_PAYLOAD.len() {
        assert!(matches!(
            decode(&assemble(ZSTD, 512, &WINDOWED_PAYLOAD[..end])),
            Err(Error::InvalidFrame)
        ));
    }
}

#[test]
fn enforces_zstd_window_and_plaintext_limits() {
    assert_eq!(
        decode(&assemble(ZSTD, 512, &WINDOWED_PAYLOAD)).unwrap(),
        [b'x'; 512]
    );

    let mut large_window = WINDOWED_PAYLOAD;
    large_window[5] = 0x41; // 256 KiB base plus a 32 KiB mantissa increment.
    assert!(matches!(
        decode(&assemble(ZSTD, 512, &large_window)),
        Err(Error::InvalidFrame)
    ));
    assert!(matches!(
        decode(&assemble(ZSTD, 511, &WINDOWED_PAYLOAD)),
        Err(Error::InvalidFrame)
    ));

    let mut large_block = WINDOWED_PAYLOAD;
    large_block[8] = 0x0b; // A 513-byte RLE block with a declared total of 512.
    assert!(matches!(
        decode(&assemble(ZSTD, 512, &large_block)),
        Err(Error::InvalidFrame)
    ));
}
