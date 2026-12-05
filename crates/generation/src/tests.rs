use std::io::Cursor;

use super::*;

fn write(input: &[u8]) -> Vec<u8> {
    let mut stored = Vec::new();
    assert_eq!(
        write_generation(input, &mut stored).unwrap(),
        input.len() as u64
    );
    stored
}

fn append_v1_metadata(stored: &mut Vec<u8>, ends: impl IntoIterator<Item = u64>, logical_len: u64) {
    let index_start = stored.len();
    for end in ends {
        stored.extend_from_slice(&end.to_le_bytes());
    }
    let mut digest = blake3::Hasher::new();
    digest.update(&stored[index_start..]);
    stored.extend_from_slice(b"STG\x01");
    stored.extend_from_slice(&logical_len.to_le_bytes());
    digest.update(&stored[stored.len() - 12..]);
    stored.extend_from_slice(digest.finalize().as_bytes());
}

fn append_v2_metadata(stored: &mut Vec<u8>, index: &[u8], logical_len: u64) {
    let nonce = [0x12; NONCE_LEN];
    let header = footer_header(MAGIC_V2, logical_len);
    let digest = sealed_digest(&header, &nonce, index);
    stored.extend_from_slice(index);
    stored.extend_from_slice(&nonce);
    stored.extend_from_slice(&header);
    stored.extend_from_slice(digest.as_bytes());
}

fn assert_invalid(stored: &[u8]) {
    assert!(matches!(
        Generation::open(Cursor::new(stored)),
        Err(error) if error.kind() == io::ErrorKind::InvalidData
    ));
}

#[test]
fn empty_object_has_no_frames() {
    let stored = write(&[]);
    assert_eq!(stored.len(), FOOTER_V2_LEN);
    let (nonce, tail) = stored.split_at(NONCE_LEN);
    let (header, digest) = tail.split_at(FOOTER_HEADER_LEN);
    assert_eq!(header, b"STG\x02\0\0\0\0\0\0\0\0");
    assert_eq!(digest, blake3::hash(&[header, nonce].concat()).as_bytes());

    let mut generation = Generation::open(Cursor::new(stored)).unwrap();
    assert_eq!(generation.len(), 0);
    assert!(generation.is_empty());

    let mut result = Vec::new();
    generation.copy_range(0..0, &mut result).unwrap();
    assert!(result.is_empty());
    assert_invalid(&[]);
}

#[test]
fn identical_inputs_receive_distinct_verified_ids() {
    let mut first = Vec::new();
    let mut second = Vec::new();
    let (first_len, first_id) = write_sealed_generation(&b"abc"[..], &mut first).unwrap();
    let (second_len, second_id) = write_sealed_generation(&b"abc"[..], &mut second).unwrap();
    assert_eq!((first_len, second_len), (3, 3));
    assert_ne!(first_id, second_id);

    let footer_start = first.len() - FOOTER_V2_LEN;
    assert_eq!(first[..footer_start], second[..footer_start]);
    for (stored, id) in [(first, first_id), (second, second_id)] {
        let index = &stored[footer_start - ENTRY_V2_LEN..footer_start];
        let (nonce, tail) = stored[footer_start..].split_at(NONCE_LEN);
        let (header, digest) = tail.split_at(FOOTER_HEADER_LEN);
        assert_eq!(
            digest,
            blake3::hash(&[header, nonce, index].concat()).as_bytes()
        );
        assert_eq!(id, digest[..16]);
        assert_eq!(
            Generation::open(Cursor::new(stored)).unwrap().id(),
            Some(id)
        );
    }
}

#[test]
fn version_1_can_be_read_without_a_generation_id() {
    let mut empty = Vec::new();
    append_v1_metadata(&mut empty, [], 0);
    let generation = Generation::open(Cursor::new(empty)).unwrap();
    assert!(generation.is_empty());
    assert_eq!(generation.id(), None);

    let mut stored = strata_frame::encode(&vec![b'a'; SLOT_LEN]).unwrap();
    let first_end = stored.len() as u64;
    stored.extend_from_slice(&strata_frame::encode(b"tail").unwrap());
    let second_end = stored.len() as u64;
    let len = SLOT_LEN_U64 + 4;
    append_v1_metadata(&mut stored, [first_end, second_end], len);

    let mut generation = Generation::open(Cursor::new(stored)).unwrap();
    assert_eq!(generation.id(), None);
    assert_eq!(generation.len(), len);
    let mut result = Vec::new();
    generation
        .copy_range(SLOT_LEN_U64 - 2..len, &mut result)
        .unwrap();
    assert_eq!(result, b"aatail");
}

#[test]
fn mixed_frames_match_independent_encoding_and_read_in_both_versions() {
    let mut input = vec![b'a'; 2 * SLOT_LEN + 8192];
    let mut state = 42u64;
    for chunk in input[SLOT_LEN..2 * SLOT_LEN].as_chunks_mut::<8>().0 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        *chunk = state.to_le_bytes();
    }
    input[2 * SLOT_LEN..].fill(b'b');
    let len = input.len() as u64;

    let mut legacy = Vec::new();
    let mut ends = Vec::new();
    let mut index = Vec::new();
    for (chunk, codec) in input.chunks(SLOT_LEN).zip([1, 0, 1]) {
        let frame = strata_frame::encode(chunk).unwrap();
        assert_eq!(frame[4], codec);
        legacy.extend_from_slice(&frame);
        let end = legacy.len() as u64;
        ends.push(end);
        index.extend_from_slice(&end.to_le_bytes());
        index.extend_from_slice(blake3::hash(&frame).as_bytes());
    }

    let sealed = write(&input);
    assert_eq!(&sealed[..legacy.len()], &legacy);
    assert_eq!(&sealed[legacy.len()..sealed.len() - FOOTER_V2_LEN], &index);
    append_v1_metadata(&mut legacy, ends, len);

    for (stored, has_id) in [(legacy, false), (sealed, true)] {
        let mut generation = Generation::open(Cursor::new(stored)).unwrap();
        assert_eq!(generation.id().is_some(), has_id);
        assert_eq!(generation.len(), len);
        for range in [
            0..len,
            SLOT_LEN_U64 - 7..SLOT_LEN_U64 + 11,
            2 * SLOT_LEN_U64 - 7..2 * SLOT_LEN_U64 + 11,
        ] {
            let mut result = Vec::new();
            generation.copy_range(range.clone(), &mut result).unwrap();
            assert_eq!(result, input[range.start as usize..range.end as usize]);
        }
    }
}

#[test]
fn short_input_reads_fill_slots() {
    struct ShortReads<'a> {
        remaining: &'a [u8],
        interrupt: bool,
    }

    impl Read for ShortReads<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.interrupt = !self.interrupt;
            if self.interrupt {
                return Err(io::ErrorKind::Interrupted.into());
            }
            let limit = buf.len().min(997);
            self.remaining.read(&mut buf[..limit])
        }
    }

    let mut input = vec![b'a'; SLOT_LEN];
    input.extend_from_slice(b"tail");
    let mut stored = Vec::new();
    let len = write_generation(
        ShortReads {
            remaining: &input,
            interrupt: false,
        },
        &mut stored,
    )
    .unwrap();
    assert_eq!(len, input.len() as u64);

    let mut generation = Generation::open(Cursor::new(stored)).unwrap();
    assert_eq!(generation.index.len(), 2 * ENTRY_V2_LEN);
    assert_eq!(generation.len(), len);
    let mut result = Vec::new();
    generation.copy_range(0..len, &mut result).unwrap();
    assert_eq!(result, input);
}

#[test]
fn open_and_range_reads_stay_within_their_byte_budgets() {
    let mut input = vec![b'A'; SLOT_LEN];
    input.extend(std::iter::repeat_n(b'B', SLOT_LEN));
    input.extend(std::iter::repeat_n(b'C', SLOT_LEN));
    input.extend_from_slice(b"raw");
    let stored = write(&input);
    let footer_tail_start = stored.len() - FOOTER_TAIL_LEN;
    let index_start = stored.len() - FOOTER_V2_LEN - 4 * ENTRY_V2_LEN;
    let metadata = [
        index_start..footer_tail_start,
        footer_tail_start..stored.len(),
    ];
    let mut reader = GuardedReader::new(stored, metadata.to_vec());
    reader.bytes.set_position(1);
    let mut generation = Generation::open(reader).unwrap();
    assert_eq!(
        generation.reader.reads.as_slice(),
        &[metadata[1].clone(), metadata[0].clone()]
    );

    let second = generation.frame_end(0) as usize..generation.frame_end(1) as usize;
    let third = second.end..generation.frame_end(2) as usize;
    generation.reader.allowed = vec![second.clone(), third.clone()];
    generation.reader.reads.clear();
    let seeks = generation.reader.seeks;
    let start = 2 * SLOT_LEN_U64 - 2;
    let end = 2 * SLOT_LEN_U64 + 3;
    let mut result = Vec::new();
    generation.copy_range(start..end, &mut result).unwrap();
    assert_eq!(result, b"BBCCC");
    assert_eq!(generation.reader.reads, [second, third.clone()]);
    assert_eq!(generation.reader.seeks, seeks + 1);

    generation.reader.allowed = std::iter::once(third.clone()).collect();
    generation.reader.reads.clear();
    result.clear();
    generation
        .copy_range(2 * SLOT_LEN_U64..3 * SLOT_LEN_U64, &mut result)
        .unwrap();
    assert_eq!(result, input[2 * SLOT_LEN..3 * SLOT_LEN]);
    assert_eq!(generation.reader.reads, [third]);

    generation.reader.allowed.clear();
    generation.reader.reads.clear();
    let seeks = generation.reader.seeks;
    let len = generation.len();
    generation.copy_range(len..len, io::sink()).unwrap();
    for range in [
        Range { start: 5, end: 4 },
        len..len + 1,
        len + 1..len + 1,
        0..u64::MAX,
    ] {
        assert_eq!(
            generation.copy_range(range, io::sink()).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }
    assert!(generation.reader.reads.is_empty());
    assert_eq!(generation.reader.seeks, seeks);
}

#[test]
fn metadata_corruption_and_truncation_are_rejected() {
    let stored = write(b"abc");
    let footer_start = stored.len() - FOOTER_V2_LEN;
    let index_start = footer_start - ENTRY_V2_LEN;
    let footer_tail_start = footer_start + NONCE_LEN;
    for byte in [
        index_start,
        index_start + OFFSET_LEN,
        footer_start,
        footer_tail_start + 3,
        footer_tail_start + 4,
        stored.len() - 1,
    ] {
        let mut corrupt = stored.clone();
        corrupt[byte] ^= 1;
        assert_invalid(&corrupt);
    }
    for end in 0..stored.len() {
        assert_invalid(&stored[..end]);
    }
    let mut trailing = stored;
    trailing.push(0);
    assert_invalid(&trailing);
}

#[test]
fn index_from_another_generation_is_rejected() {
    let mut stored = write(b"abc");
    let other = write(b"xyz");
    assert_eq!(stored.len(), other.len());
    let index_end = stored.len() - FOOTER_V2_LEN;
    let index = index_end - ENTRY_V2_LEN..index_end;
    assert_eq!(
        stored[index.start..index.start + OFFSET_LEN],
        other[index.start..index.start + OFFSET_LEN]
    );
    stored[index.clone()].copy_from_slice(&other[index]);
    assert_invalid(&stored);
}

#[test]
fn invalid_bounds_are_rejected_even_with_a_matching_checksum() {
    let cases = [
        (0, vec![], 1),
        (0, vec![], MAX_OBJECT_LEN + 1),
        (0, vec![], u64::MAX),
        (1, vec![], 0),
        (41, vec![41], 10),
        (45, vec![44], 4),
        (45, vec![45], 1),
        (45, vec![46], 4),
        (45, vec![u64::MAX], 4),
        (84, vec![42, 42], SLOT_LEN_U64 + 1),
        (84, vec![42, 41], SLOT_LEN_U64 + 1),
    ];
    for (payload_len, ends, logical_len) in cases {
        let mut legacy = vec![0; payload_len];
        append_v1_metadata(&mut legacy, ends.iter().copied(), logical_len);
        assert_invalid(&legacy);

        let mut stored = vec![0; payload_len];
        let mut index = Vec::new();
        for end in ends {
            index.extend_from_slice(&end.to_le_bytes());
            index.extend_from_slice(&[0; blake3::OUT_LEN]);
        }
        append_v2_metadata(&mut stored, &index, logical_len);
        assert_invalid(&stored);
    }

    struct OversizedFile;

    impl Read for OversizedFile {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            panic!("oversized file must be rejected before reading");
        }
    }

    impl Seek for OversizedFile {
        fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
            assert_eq!(pos, SeekFrom::End(0));
            Ok(u64::MAX)
        }
    }

    assert!(matches!(
        Generation::open(OversizedFile),
        Err(error) if error.kind() == io::ErrorKind::InvalidData
    ));
}

#[test]
fn frame_corruption_is_detected_only_when_the_frame_is_read() {
    let mut input = vec![b'a'; SLOT_LEN];
    input.extend_from_slice(b"tail");
    let mut stored = write(&input);
    let index_start = stored.len() - FOOTER_V2_LEN - 2 * ENTRY_V2_LEN;
    let first_frame_end = read_u64(&stored[index_start..index_start + OFFSET_LEN]) as usize;
    stored[first_frame_end - 1] ^= 1;
    let mut generation = Generation::open(Cursor::new(stored)).unwrap();
    let mut result = Vec::new();
    generation
        .copy_range(SLOT_LEN_U64..SLOT_LEN_U64 + 4, &mut result)
        .unwrap();
    assert_eq!(result, b"tail");
    result.clear();
    assert_eq!(
        generation.copy_range(0..1, &mut result).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    assert!(result.is_empty());
}

#[test]
fn swapping_equal_length_frames_is_detected_when_read() {
    let mut input = vec![b'a'; SLOT_LEN];
    input.resize(2 * SLOT_LEN, b'b');
    input.extend_from_slice(b"tail");
    let mut stored = write(&input);
    let index_start = stored.len() - FOOTER_V2_LEN - 3 * ENTRY_V2_LEN;
    let first_end = read_u64(&stored[index_start..index_start + OFFSET_LEN]) as usize;
    let second_entry = index_start + ENTRY_V2_LEN;
    let second_end = read_u64(&stored[second_entry..second_entry + OFFSET_LEN]) as usize;
    let (first, second) = stored[..second_end].split_at_mut(first_end);
    assert_eq!(first.len(), second.len());
    first.swap_with_slice(second);

    let mut generation = Generation::open(Cursor::new(stored)).unwrap();
    let mut result = Vec::new();
    generation
        .copy_range(2 * SLOT_LEN_U64..input.len() as u64, &mut result)
        .unwrap();
    assert_eq!(result, b"tail");
    result.clear();
    for start in [0, SLOT_LEN_U64] {
        assert_eq!(
            generation
                .copy_range(start..start + 1, &mut result)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        assert!(result.is_empty());
    }
}

#[test]
fn valid_frame_with_wrong_plaintext_length_is_rejected() {
    let mut stored = strata_frame::encode(b"ab").unwrap();
    let end = stored.len() as u64;
    let mut index = end.to_le_bytes().to_vec();
    index.extend_from_slice(blake3::hash(&stored).as_bytes());
    append_v2_metadata(&mut stored, &index, 3);
    let mut generation = Generation::open(Cursor::new(stored)).unwrap();
    assert_eq!(
        generation.copy_range(0..3, io::sink()).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
}

#[test]
fn logical_limit_can_be_read_with_bounded_metadata() {
    let input = io::repeat(b'a').take(MAX_OBJECT_LEN);
    let mut stored = Vec::new();
    assert_eq!(
        write_generation(input, &mut stored).unwrap(),
        MAX_OBJECT_LEN
    );

    let frame = strata_frame::encode(&vec![b'a'; SLOT_LEN]).unwrap();
    let index_start = frame.len() * MAX_SLOTS as usize;
    assert_eq!(stored.len() - index_start, 640 * 1024 + FOOTER_V2_LEN);
    let footer_tail_start = stored.len() - FOOTER_TAIL_LEN;
    let allowed = vec![
        index_start..footer_tail_start,
        footer_tail_start..stored.len(),
        index_start - frame.len()..index_start,
    ];
    let reader = GuardedReader::new(stored, allowed);
    let mut generation = Generation::open(reader).unwrap();
    assert_eq!(generation.len(), MAX_OBJECT_LEN);
    let mut result = Vec::new();
    generation
        .copy_range(MAX_OBJECT_LEN - 3..MAX_OBJECT_LEN, &mut result)
        .unwrap();
    assert_eq!(result, b"aaa");
    assert_eq!(generation.reader.reads.len(), 3);
}

#[test]
fn writer_rejects_input_beyond_the_logical_limit() {
    let mut input = io::repeat(0).take(MAX_OBJECT_LEN + 2);
    let error = write_generation(&mut input, io::sink()).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert_eq!(input.limit(), 1);
}

struct GuardedReader {
    bytes: Cursor<Vec<u8>>,
    allowed: Vec<Range<usize>>,
    reads: Vec<Range<usize>>,
    seeks: usize,
}

impl GuardedReader {
    fn new(bytes: Vec<u8>, allowed: Vec<Range<usize>>) -> Self {
        Self {
            bytes: Cursor::new(bytes),
            allowed,
            reads: Vec::new(),
            seeks: 0,
        }
    }
}

impl Read for GuardedReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let start = self.bytes.position() as usize;
        let requested = start..start + buf.len();
        assert!(
            self.allowed
                .iter()
                .any(|range| range.start <= requested.start && requested.end <= range.end),
            "unexpected read of {requested:?}"
        );
        self.reads.push(requested);
        self.bytes.read(buf)
    }
}

impl Seek for GuardedReader {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.seeks += 1;
        self.bytes.seek(pos)
    }
}
