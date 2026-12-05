//! Streaming storage for one immutable Strata generation.
//!
//! # Binary format
//!
//! A file starts at byte zero and contains consecutive frames, an index,
//! and a footer. The index has one entry per plaintext slot, in slot order.
//!
//! Each independent [Strata frame](strata_frame) represents one 256 KiB
//! plaintext slot, with a shorter final slot if needed. Empty objects have
//! zero frames. Each index entry starts with an unsigned 64-bit little-endian
//! frame end offset measured from byte zero. The offsets increase strictly,
//! and the final one equals the start of the index. A frame occupies between
//! 42 bytes and its slot's plaintext length plus 41 bytes.
//!
//! ## Version 2
//!
//! Each 40-byte index entry stores the end offset followed by the 32-byte
//! BLAKE3 digest of the complete encoded frame for that slot. The footer is
//! 60 bytes.
//!
//! | Offset within footer | Bytes | Field |
//! | --- | --- | --- |
//! | 0 | 16 | Random nonce |
//! | 16 | 4 | Magic and version bytes `53 54 47 02` (hex) |
//! | 20 | 8 | Total plaintext length, unsigned little-endian |
//! | 28 | 32 | BLAKE3 of magic and version, plaintext length, nonce, and index bytes, in that order |
//!
//! The first 16 bytes of the footer digest are the generation ID. Opening
//! verifies the metadata. A range read verifies each intersecting encoded
//! frame against its index entry before decoding it and checking its length.
//!
//! ## Version 1
//!
//! An index entry contains only the 8-byte end offset. The footer is 44 bytes
//! and consists of magic and version bytes `53 54 47 01`, the 8-byte total
//! little-endian plaintext length, and the 32-byte BLAKE3 digest of the index
//! bytes followed by the first 12 footer bytes. The magic is 44 bytes from the
//! end of the file in both versions. Version 1 has no generation ID or slot
//! digest. Range reads verify the frame's own checksum and decoded length.
//!
//! In both versions the plaintext length determines the slot count by rounding
//! up. The 4 GiB plaintext limit bounds the index to 128 KiB in version 1 and
//! 640 KiB in version 2. An empty object consists of just the footer.

#![forbid(unsafe_code)]

use std::io::{self, Read, Seek, SeekFrom, Write};
use std::ops::Range;

/// Largest plaintext object supported by the generation format, in bytes.
pub const MAX_OBJECT_LEN: u64 = 4 * 1024 * 1024 * 1024;

const SLOT_LEN: usize = 256 * 1024;
const SLOT_LEN_U64: u64 = SLOT_LEN as u64;
// Version 1 of the frame format stores a 9-byte header and a 32-byte digest.
const FRAME_OVERHEAD: u64 = 41;
const OFFSET_LEN: usize = size_of::<u64>();
const MAGIC_V1: [u8; 4] = *b"STG\x01";
const MAGIC_V2: [u8; 4] = *b"STG\x02";
const MAGIC_LEN: usize = MAGIC_V2.len();
const ID_LEN: usize = 16;
const NONCE_LEN: usize = 16;
const ENTRY_V2_LEN: usize = OFFSET_LEN + blake3::OUT_LEN;
const FOOTER_HEADER_LEN: usize = MAGIC_LEN + size_of::<u64>();
const FOOTER_TAIL_LEN: usize = FOOTER_HEADER_LEN + blake3::OUT_LEN;
const FOOTER_V2_LEN: usize = NONCE_LEN + FOOTER_TAIL_LEN;
const MAX_SLOTS: u64 = MAX_OBJECT_LEN.div_ceil(SLOT_LEN_U64);
const MAX_STORED_LEN: u64 =
    MAX_OBJECT_LEN + MAX_SLOTS * (FRAME_OVERHEAD + ENTRY_V2_LEN as u64) + FOOTER_V2_LEN as u64;

/// Streams a generation to an output positioned at the start of an empty file.
///
/// Writes version 2 and returns the number of plaintext bytes read. The caller
/// manages flushing and publishing the output.
///
/// # Errors
///
/// See [`write_sealed_generation`].
pub fn write_generation(input: impl Read, output: impl Write) -> io::Result<u64> {
    write_sealed_generation(input, output).map(|(len, _)| len)
}

/// Streams a version 2 generation to an output positioned at the start of an
/// empty file and returns its plaintext length and generation ID.
///
/// The caller manages flushing and publishing the output.
///
/// # Errors
///
/// Returns an error on nonce generation, input, encoding, or output failure,
/// or [`io::ErrorKind::InvalidInput`] if the input exceeds [`MAX_OBJECT_LEN`].
/// The output may contain a partial generation after an error.
pub fn write_sealed_generation(
    mut input: impl Read,
    mut output: impl Write,
) -> io::Result<(u64, [u8; 16])> {
    let mut nonce = [0; NONCE_LEN];
    getrandom::fill(&mut nonce).map_err(io::Error::other)?;

    let mut slot = vec![0; SLOT_LEN];
    let mut index = Vec::new();
    let mut logical_len = 0;
    let mut stored_len = 0u64;
    let mut encoder = strata_frame::FrameEncoder::default();

    while logical_len < MAX_OBJECT_LEN {
        let len = fill_slot(&mut input, &mut slot)?;
        if len == 0 {
            break;
        }

        let frame = encoder.encode(&slot[..len]).map_err(|error| match error {
            strata_frame::Error::Compression(source) => source,
            error => io::Error::other(error),
        })?;
        output.write_all(&frame)?;
        logical_len += len as u64;
        stored_len += frame.len() as u64;
        index.extend_from_slice(&stored_len.to_le_bytes());
        index.extend_from_slice(blake3::hash(&frame).as_bytes());

        if len < SLOT_LEN {
            break;
        }
    }

    if logical_len == MAX_OBJECT_LEN && fill_slot(&mut input, &mut slot[..1])? != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "generation exceeds the 4 GiB plaintext limit",
        ));
    }

    let header = footer_header(MAGIC_V2, logical_len);
    let digest = sealed_digest(&header, &nonce, &index);
    output.write_all(&index)?;
    output.write_all(&nonce)?;
    output.write_all(&header)?;
    output.write_all(digest.as_bytes())?;
    Ok((logical_len, generation_id(&digest)))
}

/// An open generation over a seekable, immutable file.
pub struct Generation<R: Read + Seek> {
    reader: R,
    logical_len: u64,
    index: Vec<u8>,
    index_entry_len: usize,
    id: Option<[u8; ID_LEN]>,
}

impl<R: Read + Seek> Generation<R> {
    /// Opens a generation and validates its metadata without reading any frame.
    ///
    /// Offsets are relative to the beginning of the reader, independent of its
    /// initial position. The reader must continue to represent the same file.
    ///
    /// # Errors
    ///
    /// Returns I/O errors from the reader and [`io::ErrorKind::InvalidData`]
    /// for a malformed or unsupported index or footer.
    pub fn open(mut reader: R) -> io::Result<Self> {
        let stored_len = reader.seek(SeekFrom::End(0))?;
        let footer_tail_start = stored_len
            .checked_sub(FOOTER_TAIL_LEN as u64)
            .ok_or_else(|| invalid_data("truncated generation footer"))?;
        if stored_len > MAX_STORED_LEN {
            return Err(invalid_data("generation exceeds the stored size limit"));
        }

        let mut footer_tail = [0; FOOTER_TAIL_LEN];
        reader.seek(SeekFrom::Start(footer_tail_start))?;
        reader.read_exact(&mut footer_tail)?;
        let (header, digest) = footer_tail.split_at(FOOTER_HEADER_LEN);
        let (magic, length) = header.split_at(MAGIC_LEN);
        let (index_entry_len, nonce_len) = match magic {
            magic if magic == MAGIC_V1 => (OFFSET_LEN, 0),
            magic if magic == MAGIC_V2 => (ENTRY_V2_LEN, NONCE_LEN),
            _ => return Err(invalid_data("unsupported generation magic or version")),
        };

        let logical_len = read_u64(length);
        if logical_len > MAX_OBJECT_LEN {
            return Err(invalid_data("generation exceeds the plaintext size limit"));
        }

        let slot_count = logical_len.div_ceil(SLOT_LEN_U64) as usize;
        let index_len = slot_count * index_entry_len;
        let index_and_nonce_len = index_len + nonce_len;
        let index_start = footer_tail_start
            .checked_sub(index_and_nonce_len as u64)
            .ok_or_else(|| invalid_data("truncated generation index"))?;
        let mut index_and_nonce = vec![0; index_and_nonce_len];
        if index_and_nonce_len != 0 {
            reader.seek(SeekFrom::Start(index_start))?;
            reader.read_exact(&mut index_and_nonce)?;
        }
        let (index, nonce) = index_and_nonce.split_at(index_len);
        let computed_digest = if nonce.is_empty() {
            blake3::Hasher::new()
                .update(index)
                .update(header)
                .finalize()
        } else {
            sealed_digest(header, nonce, index)
        };
        if computed_digest.as_bytes() != digest {
            return Err(invalid_data("generation index checksum mismatch"));
        }
        let id = (nonce_len != 0).then(|| generation_id(&computed_digest));

        let mut previous_end = 0;
        for (slot, entry) in index.chunks_exact(index_entry_len).enumerate() {
            let end = read_u64(&entry[..OFFSET_LEN]);
            let max_len = slot_plaintext_len(logical_len, slot) + FRAME_OVERHEAD;
            if end > index_start
                || !matches!(end.checked_sub(previous_end), Some(len) if len > FRAME_OVERHEAD && len <= max_len)
            {
                return Err(invalid_data("invalid generation frame bounds"));
            }
            previous_end = end;
        }
        if previous_end != index_start {
            return Err(invalid_data("generation frames do not end at the index"));
        }

        index_and_nonce.truncate(index_len);
        Ok(Self {
            reader,
            logical_len,
            index: index_and_nonce,
            index_entry_len,
            id,
        })
    }

    /// Returns the ID from the verified version 2 metadata, or `None` for
    /// a legacy version 1 generation.
    pub fn id(&self) -> Option<[u8; 16]> {
        self.id
    }

    /// Returns the plaintext length in bytes.
    pub fn len(&self) -> u64 {
        self.logical_len
    }

    /// Returns whether the generation contains zero plaintext bytes.
    pub fn is_empty(&self) -> bool {
        self.logical_len == 0
    }

    /// Writes the plaintext bytes in the half-open range to `output`.
    ///
    /// Empty ranges at or before [`Self::len`] perform no I/O. For a nonempty
    /// range, only intersecting frames are read and decoded.
    ///
    /// # Errors
    ///
    /// Returns [`io::ErrorKind::InvalidInput`] for a reversed or out-of-bounds
    /// range, [`io::ErrorKind::InvalidData`] for a corrupt frame, or an I/O
    /// error from the reader or output. Earlier frames may have been written
    /// if a later read, decode, or write fails.
    pub fn copy_range(&mut self, range: Range<u64>, mut output: impl Write) -> io::Result<()> {
        if range.start > range.end || range.end > self.logical_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "range is outside the generation",
            ));
        }
        if range.is_empty() {
            return Ok(());
        }

        let first = (range.start / SLOT_LEN_U64) as usize;
        let last = ((range.end - 1) / SLOT_LEN_U64) as usize;
        let mut frame_start = if first == 0 {
            0
        } else {
            self.frame_end(first - 1)
        };
        self.reader.seek(SeekFrom::Start(frame_start))?;

        let mut encoded = Vec::new();
        for slot in first..=last {
            let entry_start = slot * self.index_entry_len;
            let entry = &self.index[entry_start..entry_start + self.index_entry_len];
            let (offset, digest) = entry.split_at(OFFSET_LEN);
            let frame_end = read_u64(offset);
            encoded.resize((frame_end - frame_start) as usize, 0);
            self.reader.read_exact(&mut encoded)?;
            if !digest.is_empty() && blake3::hash(&encoded).as_bytes() != digest {
                return Err(invalid_data("generation slot checksum mismatch"));
            }
            let plaintext = strata_frame::decode(&encoded)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
            if plaintext.len() as u64 != slot_plaintext_len(self.logical_len, slot) {
                return Err(invalid_data("decoded frame length does not match its slot"));
            }

            let slot_start = slot as u64 * SLOT_LEN_U64;
            let start = range.start.saturating_sub(slot_start) as usize;
            let end = (range.end - slot_start).min(plaintext.len() as u64) as usize;
            output.write_all(&plaintext[start..end])?;
            frame_start = frame_end;
        }
        Ok(())
    }

    fn frame_end(&self, slot: usize) -> u64 {
        let offset = slot * self.index_entry_len;
        read_u64(&self.index[offset..offset + OFFSET_LEN])
    }
}

fn slot_plaintext_len(logical_len: u64, slot: usize) -> u64 {
    (logical_len - slot as u64 * SLOT_LEN_U64).min(SLOT_LEN_U64)
}

fn read_u64(bytes: &[u8]) -> u64 {
    u64::from_le_bytes(bytes.try_into().expect("fixed-width generation field"))
}

fn fill_slot(input: &mut impl Read, slot: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0;
    while filled < slot.len() {
        match input.read(&mut slot[filled..]) {
            Ok(0) => break,
            Ok(read) => filled += read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(filled)
}

fn footer_header(magic: [u8; MAGIC_LEN], logical_len: u64) -> [u8; FOOTER_HEADER_LEN] {
    let mut header = [0; FOOTER_HEADER_LEN];
    header[..MAGIC_LEN].copy_from_slice(&magic);
    header[MAGIC_LEN..].copy_from_slice(&logical_len.to_le_bytes());
    header
}

fn sealed_digest(header: &[u8], nonce: &[u8], index: &[u8]) -> blake3::Hash {
    blake3::Hasher::new()
        .update(header)
        .update(nonce)
        .update(index)
        .finalize()
}

fn generation_id(digest: &blake3::Hash) -> [u8; ID_LEN] {
    std::array::from_fn(|byte| digest.as_bytes()[byte])
}

fn invalid_data(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests;
