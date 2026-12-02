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

fn append_index(stored: &mut Vec<u8>, ends: impl IntoIterator<Item = u64>, logical_len: u64) {
    let index_start = stored.len();
    for end in ends {
        stored.extend_from_slice(&end.to_le_bytes());
    }
    let prefix = footer_prefix(logical_len);
    let digest = index_digest(&stored[index_start..], &prefix);
    stored.extend_from_slice(&prefix);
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
    let [prefix, digest] = [&stored[..FOOTER_PREFIX_LEN], &stored[FOOTER_PREFIX_LEN..]];
    assert_eq!(stored.len(), FOOTER_LEN);
    assert_eq!(prefix, b"STG\x01\0\0\0\0\0\0\0\0");
    assert_eq!(digest, blake3::hash(prefix).as_bytes());

    let mut generation = Generation::open(Cursor::new(stored)).unwrap();
    assert_eq!(generation.len(), 0);
    assert!(generation.is_empty());

    let mut result = Vec::new();
    generation.copy_range(0..0, &mut result).unwrap();
    assert!(result.is_empty());
    assert_invalid(&[]);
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
    assert_eq!(generation.index.len(), 2 * OFFSET_LEN);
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
    let footer_start = stored.len() - FOOTER_LEN;
    let index_start = footer_start - 4 * OFFSET_LEN;
    let metadata = [index_start..footer_start, footer_start..stored.len()];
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
    let index_start = stored.len() - FOOTER_LEN - OFFSET_LEN;
    let footer_start = stored.len() - FOOTER_LEN;
    for byte in [
        index_start,
        footer_start + 3,
        footer_start + 4,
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
        let mut stored = vec![0; payload_len];
        append_index(&mut stored, ends, logical_len);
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
    let index_start = stored.len() - FOOTER_LEN - 2 * OFFSET_LEN;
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
fn valid_frame_with_wrong_plaintext_length_is_rejected() {
    let mut stored = strata_frame::encode(b"ab").unwrap();
    let end = stored.len() as u64;
    append_index(&mut stored, [end], 3);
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
    assert_eq!(stored.len() - index_start, 128 * 1024 + FOOTER_LEN);
    let footer_start = stored.len() - FOOTER_LEN;
    let allowed = vec![
        index_start..footer_start,
        footer_start..stored.len(),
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
