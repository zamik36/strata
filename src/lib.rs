//! Adaptive encoding for one independent experimental Strata frame.
//!
//! # Binary format, version 1
//!
//! | Offset | Size | Field |
//! | --- | --- | --- |
//! | 0 | 4 | Magic and version bytes `53 54 46 01` (hex) |
//! | 4 | 1 | Codec (`0` for raw, `1` for Zstandard) |
//! | 5 | 4 | Plaintext length as an unsigned little-endian integer |
//! | 9 | N | Stored payload |
//! | 9 + N | 32 | Unkeyed BLAKE3 digest of all preceding bytes |
//!
//! Both the plaintext and stored payload are limited to 256 KiB. The caller
//! supplies the exact frame boundary. For raw, N equals the plaintext length.
//! For Zstandard, the payload is exactly one standard Zstandard frame without a
//! dictionary ID field. Its content size must be present and equal the Strata
//! plaintext length, and its window must be at most 256 KiB. Skippable frames,
//! concatenation and trailing bytes are rejected.
//!
//! The encoder chooses Zstandard level 1 only when the full Strata frame uses
//! at most 7/8 of the input bytes, rounded down. The decoder accepts either
//! codec independently of the encoder's selection policy.

#![forbid(unsafe_code)]

use std::{fmt, io};

use zstd::bulk::Compressor;
use zstd::zstd_safe::{self, CParameter};

const WINDOW_LOG: u32 = 18;

/// Maximum plaintext length of one frame, in bytes.
pub const MAX_PLAINTEXT_LEN: usize = 1 << WINDOW_LOG;

const MAGIC: [u8; 4] = *b"STF\x01";
const HEADER_LEN: usize = 9;
const FRAME_OVERHEAD: usize = HEADER_LEN + blake3::OUT_LEN;
const RAW: u8 = 0;
const ZSTD: u8 = 1;

/// An error encoding or decoding a Strata frame.
#[derive(Debug)]
pub enum Error {
    /// The input to [`encode`] exceeds [`MAX_PLAINTEXT_LEN`].
    InputTooLarge,
    /// The frame violates the format or its size limits.
    InvalidFrame,
    /// The stored BLAKE3 digest differs from the computed digest.
    ChecksumMismatch,
    /// The Zstandard encoder failed.
    Compression(io::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InputTooLarge => write!(f, "plaintext exceeds {MAX_PLAINTEXT_LEN} bytes"),
            Self::InvalidFrame => f.write_str("invalid Strata frame"),
            Self::ChecksumMismatch => f.write_str("Strata frame checksum mismatch"),
            Self::Compression(error) => write!(f, "Zstandard compression failed: {error}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Compression(error) => Some(error),
            _ => None,
        }
    }
}

/// Encodes up to [`MAX_PLAINTEXT_LEN`] bytes, including an empty input.
///
/// # Errors
///
/// Returns [`Error::InputTooLarge`] for oversized input or [`Error::Compression`]
/// if the Zstandard encoder fails.
pub fn encode(input: &[u8]) -> Result<Vec<u8>, Error> {
    encode_frame(input, None)
}

/// Encodes successive independent frames with a Zstandard context shared
/// within one object. Create a new encoder for each object.
///
/// The context is allocated on the first compression attempt. Each frame can
/// be decoded on its own without a dictionary or earlier frames.
#[derive(Default)]
pub struct FrameEncoder {
    compressor: Option<Compressor<'static>>,
}

impl FrameEncoder {
    /// Encodes one complete frame.
    ///
    /// # Errors
    ///
    /// See [`encode()`].
    pub fn encode(&mut self, input: &[u8]) -> Result<Vec<u8>, Error> {
        encode_frame(input, Some(&mut self.compressor))
    }
}

fn encode_frame(
    input: &[u8],
    reusable: Option<&mut Option<Compressor<'static>>>,
) -> Result<Vec<u8>, Error> {
    if input.len() > MAX_PLAINTEXT_LEN {
        return Err(Error::InputTooLarge);
    }

    let compressed_budget = (input.len() * 7 / 8).saturating_sub(FRAME_OVERHEAD);
    if compressed_budget > 0 {
        let mut fresh;
        let compressor = match reusable {
            Some(Some(compressor)) => compressor,
            Some(slot) => slot.insert(new_compressor()?),
            None => {
                fresh = new_compressor()?;
                &mut fresh
            }
        };
        let compressed = compressor.compress(input).map_err(Error::Compression)?;
        if compressed.len() <= compressed_budget {
            return Ok(assemble(ZSTD, input.len(), &compressed));
        }
    }

    Ok(assemble(RAW, input.len(), input))
}

fn new_compressor() -> Result<Compressor<'static>, Error> {
    let mut compressor = Compressor::new(1).map_err(Error::Compression)?;
    compressor
        .set_parameter(CParameter::WindowLog(WINDOW_LOG))
        .map_err(Error::Compression)?;
    Ok(compressor)
}

/// Decodes exactly one complete frame and verifies its BLAKE3 digest.
///
/// # Errors
///
/// Returns [`Error::InvalidFrame`] for malformed data or out-of-range sizes and
/// [`Error::ChecksumMismatch`] when the digest check fails.
pub fn decode(frame: &[u8]) -> Result<Vec<u8>, Error> {
    if !(FRAME_OVERHEAD..=FRAME_OVERHEAD + MAX_PLAINTEXT_LEN).contains(&frame.len()) {
        return Err(Error::InvalidFrame);
    }

    let (body, digest) = frame.split_at(frame.len() - blake3::OUT_LEN);
    let (&[magic @ .., codec, len0, len1, len2, len3], payload) = body
        .split_first_chunk::<HEADER_LEN>()
        .ok_or(Error::InvalidFrame)?;
    let plaintext_len = u32::from_le_bytes([len0, len1, len2, len3]) as usize;
    if magic != MAGIC || plaintext_len > MAX_PLAINTEXT_LEN {
        return Err(Error::InvalidFrame);
    }
    if blake3::hash(body).as_bytes() != digest {
        return Err(Error::ChecksumMismatch);
    }

    match codec {
        RAW if payload.len() == plaintext_len => Ok(payload.to_vec()),
        ZSTD => decode_zstd(payload, plaintext_len),
        _ => Err(Error::InvalidFrame),
    }
}

fn assemble(codec: u8, plaintext_len: usize, payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(FRAME_OVERHEAD + payload.len());
    frame.extend_from_slice(&MAGIC);
    frame.push(codec);
    frame.extend_from_slice(&(plaintext_len as u32).to_le_bytes());
    frame.extend_from_slice(payload);
    let digest = blake3::hash(&frame);
    frame.extend_from_slice(digest.as_bytes());
    frame
}

fn decode_zstd(payload: &[u8], plaintext_len: usize) -> Result<Vec<u8>, Error> {
    let [0x28, 0xb5, 0x2f, 0xfd, descriptor, rest @ ..] = payload else {
        return Err(Error::InvalidFrame);
    };
    if descriptor & 0b11 != 0 {
        return Err(Error::InvalidFrame);
    }

    // The single-segment window equals the content size checked below. For
    // other frames, the descriptor packs (log2(base) - 10) above a 3-bit
    // mantissa. The descriptor at our power-of-two limit has mantissa zero.
    if descriptor & 0x20 == 0 {
        const MAX_WINDOW_DESCRIPTOR: u8 = ((WINDOW_LOG - 10) << 3) as u8;
        let window = *rest.first().ok_or(Error::InvalidFrame)?;
        if window > MAX_WINDOW_DESCRIPTOR {
            return Err(Error::InvalidFrame);
        }
    }

    if zstd_safe::get_frame_content_size(payload).ok().flatten() != Some(plaintext_len as u64)
        || zstd_safe::find_frame_compressed_size(payload).ok() != Some(payload.len())
    {
        return Err(Error::InvalidFrame);
    }

    let mut plaintext = vec![0; plaintext_len];
    let written = zstd::bulk::decompress_to_buffer(payload, &mut plaintext[..])
        .map_err(|_| Error::InvalidFrame)?;
    if written != plaintext_len {
        return Err(Error::InvalidFrame);
    }
    Ok(plaintext)
}

#[cfg(test)]
mod tests;
