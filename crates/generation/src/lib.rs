//! Streaming storage for one immutable Strata generation.
//!
//! # Binary format, version 1
//!
//! A file starts at byte zero and contains three consecutive sections:
//!
//! 1. Independent [Strata frames](strata_frame). Each frame represents one
//!    256 KiB plaintext slot, with a shorter final slot if needed. Empty
//!    objects have zero frames.
//! 2. One unsigned 64-bit little-endian end offset per frame, measured from
//!    byte zero. Frame offsets increase strictly, and the final one equals
//!    the start of the index. Every stored frame occupies between 42 bytes
//!    and its slot's plaintext length plus 41 bytes.
//! 3. A 44-byte footer:
//!
//!    | Offset within footer | Bytes | Field |
//!    | --- | --- | --- |
//!    | 0 | 4 | Magic and version bytes `53 54 47 01` (hex) |
//!    | 4 | 8 | Total plaintext length, unsigned little-endian |
//!    | 12 | 32 | Unkeyed BLAKE3 of the index bytes followed by the first 12 footer bytes |
//!
//! The plaintext length determines the number of slots by rounding up.
//! Version 1 limits it to 4 GiB, so the index and footer total at most
//! 128 KiB + 44 bytes. An empty object consists of just the footer.
//! Opening verifies the index and footer; range reads verify each intersecting
//! frame using the frame's own checksum and check its decoded length.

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
const MAGIC: [u8; 4] = *b"STG\x01";
const FOOTER_PREFIX_LEN: usize = MAGIC.len() + size_of::<u64>();
const FOOTER_LEN: usize = FOOTER_PREFIX_LEN + blake3::OUT_LEN;
const MAX_SLOTS: u64 = MAX_OBJECT_LEN.div_ceil(SLOT_LEN_U64);
const MAX_STORED_LEN: u64 =
    MAX_OBJECT_LEN + MAX_SLOTS * (FRAME_OVERHEAD + OFFSET_LEN as u64) + FOOTER_LEN as u64;

/// Streams a generation to an output positioned at the start of an empty file.
///
/// Returns the number of plaintext bytes read. The caller manages flushing and
/// publishing the output.
///
/// # Errors
///
/// Returns an error on input, encoding, or output failure, or
/// [`io::ErrorKind::InvalidInput`] if the input exceeds [`MAX_OBJECT_LEN`].
/// The output may contain a partial generation after an error.
pub fn write_generation(mut input: impl Read, mut output: impl Write) -> io::Result<u64> {
    let mut slot = vec![0; SLOT_LEN];
    let mut index = Vec::new();
    let mut logical_len = 0;
    let mut stored_len = 0u64;

    while logical_len < MAX_OBJECT_LEN {
        let len = fill_slot(&mut input, &mut slot)?;
        if len == 0 {
            break;
        }

        let frame = strata_frame::encode(&slot[..len]).map_err(|error| match error {
            strata_frame::Error::Compression(source) => source,
            error => io::Error::other(error),
        })?;
        output.write_all(&frame)?;
        logical_len += len as u64;
        stored_len += frame.len() as u64;
        index.extend_from_slice(&stored_len.to_le_bytes());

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

    let prefix = footer_prefix(logical_len);
    let digest = index_digest(&index, &prefix);
    output.write_all(&index)?;
    output.write_all(&prefix)?;
    output.write_all(digest.as_bytes())?;
    Ok(logical_len)
}

/// An open generation over a seekable, immutable file.
pub struct Generation<R: Read + Seek> {
    reader: R,
    logical_len: u64,
    index: Vec<u8>,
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
        let footer_start = stored_len
            .checked_sub(FOOTER_LEN as u64)
            .ok_or_else(|| invalid_data("truncated generation footer"))?;
        if stored_len > MAX_STORED_LEN {
            return Err(invalid_data("generation exceeds the stored size limit"));
        }

        let mut footer = [0; FOOTER_LEN];
        reader.seek(SeekFrom::Start(footer_start))?;
        reader.read_exact(&mut footer)?;
        let (prefix, digest) = footer.split_at(FOOTER_PREFIX_LEN);
        if prefix[..MAGIC.len()] != MAGIC {
            return Err(invalid_data("unsupported generation magic or version"));
        }

        let logical_len = read_u64(&prefix[MAGIC.len()..]);
        if logical_len > MAX_OBJECT_LEN {
            return Err(invalid_data("generation exceeds the plaintext size limit"));
        }

        let slot_count = logical_len.div_ceil(SLOT_LEN_U64) as usize;
        let index_len = slot_count * OFFSET_LEN;
        let index_start = footer_start
            .checked_sub(index_len as u64)
            .ok_or_else(|| invalid_data("truncated generation index"))?;
        let mut index = vec![0; index_len];
        if index_len != 0 {
            reader.seek(SeekFrom::Start(index_start))?;
            reader.read_exact(&mut index)?;
        }
        if index_digest(&index, prefix).as_bytes() != digest {
            return Err(invalid_data("generation index checksum mismatch"));
        }

        let mut previous_end = 0;
        for (slot, &entry) in index.as_chunks::<OFFSET_LEN>().0.iter().enumerate() {
            let end = u64::from_le_bytes(entry);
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

        Ok(Self {
            reader,
            logical_len,
            index,
        })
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
            let frame_end = self.frame_end(slot);
            encoded.resize((frame_end - frame_start) as usize, 0);
            self.reader.read_exact(&mut encoded)?;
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
        u64::from_le_bytes(self.index.as_chunks::<OFFSET_LEN>().0[slot])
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

fn footer_prefix(logical_len: u64) -> [u8; FOOTER_PREFIX_LEN] {
    let mut prefix = [0; FOOTER_PREFIX_LEN];
    prefix[..MAGIC.len()].copy_from_slice(&MAGIC);
    prefix[MAGIC.len()..].copy_from_slice(&logical_len.to_le_bytes());
    prefix
}

fn index_digest(index: &[u8], footer_prefix: &[u8]) -> blake3::Hash {
    let mut hasher = blake3::Hasher::new();
    hasher.update(index).update(footer_prefix).finalize()
}

fn invalid_data(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests;
