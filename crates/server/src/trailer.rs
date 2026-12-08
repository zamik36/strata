//! Strict AWS framing for the pinned SDKs' unsigned checksum trailers.
//! Hyper removes HTTP transfer framing. This adapter validates the AWS framing
//! and passes each buffer unchanged to s3s, which decodes it after SigV4 and ACL.

use std::pin::Pin;
use std::task::{Context, Poll, ready};

use hyper::body::{Body as _, Bytes, Incoming};
use hyper::header::{CONTENT_ENCODING, CONTENT_LENGTH, TRANSFER_ENCODING};
use hyper::{HeaderMap, Request};
use s3s::header::{
    X_AMZ_CHECKSUM_CRC32, X_AMZ_CHECKSUM_CRC64NVME, X_AMZ_DECODED_CONTENT_LENGTH,
    X_AMZ_SDK_CHECKSUM_ALGORITHM,
};
use s3s::stream::ByteStream;
use s3s::{Body, S3ErrorCode, S3Result, StdError, s3_error};

use crate::gateway::MAX_REQUEST_BYTES;

pub(crate) const MARKER: &str = "STREAMING-UNSIGNED-PAYLOAD-TRAILER";
// At 16 MiB the pinned clients use at most a few dozen AWS chunks.
const MAX_FRAMING_BYTES: usize = 32 * 1024;
const MAX_SIZE_DIGITS: usize = 7; // 0x1000000, the maximum decoded length.

#[derive(Clone, Copy)]
pub(crate) enum Algorithm {
    Crc32,
    Crc64Nvme,
}

impl Algorithm {
    pub(crate) fn header(self) -> &'static str {
        match self {
            Self::Crc32 => "x-amz-checksum-crc32",
            Self::Crc64Nvme => "x-amz-checksum-crc64nvme",
        }
    }

    pub(crate) fn digest_bytes(self) -> usize {
        match self {
            Self::Crc32 => 4,
            Self::Crc64Nvme => 8,
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct TrailerUpload {
    pub(crate) size: usize,
    pub(crate) algorithm: Algorithm,
}

impl TrailerUpload {
    pub(crate) fn check(request: &Request<Incoming>) -> S3Result<Self> {
        let headers = request.headers();
        let trailer = unique(headers, "x-amz-trailer")?;
        let algorithm = match trailer {
            Some(b"x-amz-checksum-crc32") => Algorithm::Crc32,
            Some(b"x-amz-checksum-crc64nvme") => Algorithm::Crc64Nvme,
            Some(name) if name.contains(&b',') => return Err(S3ErrorCode::InvalidRequest.into()),
            Some(_) => return Err(S3ErrorCode::NotImplemented.into()),
            None => return Err(S3ErrorCode::InvalidRequest.into()),
        };
        let sdk = unique(headers, X_AMZ_SDK_CHECKSUM_ALGORITHM.as_str())?;
        if !matches!(
            (algorithm, sdk),
            (_, None)
                | (Algorithm::Crc32, Some(b"CRC32"))
                | (Algorithm::Crc64Nvme, Some(b"CRC64NVME"))
        ) || headers.contains_key(&X_AMZ_CHECKSUM_CRC32)
            || headers.contains_key(&X_AMZ_CHECKSUM_CRC64NVME)
        {
            return Err(s3_error!(
                InvalidRequest,
                "Conflicting checksum declaration"
            ));
        }
        if unique(headers, CONTENT_ENCODING.as_str())? != Some(b"aws-chunked") {
            return Err(s3_error!(
                NotImplemented,
                "Expected Content-Encoding: aws-chunked"
            ));
        }
        let size = unique(headers, X_AMZ_DECODED_CONTENT_LENGTH.as_str())?
            .filter(|value| !value.is_empty() && value.iter().all(u8::is_ascii_digit))
            .and_then(|value| std::str::from_utf8(value).ok())
            .ok_or_else(|| s3_error!(InvalidRequest, "Invalid decoded content length"))?
            .parse::<usize>()
            .map_err(|_| S3ErrorCode::EntityTooLarge)?;
        if size > MAX_REQUEST_BYTES {
            return Err(S3ErrorCode::EntityTooLarge.into());
        }

        match unique(headers, TRANSFER_ENCODING.as_str())? {
            Some(b"chunked") if !headers.contains_key(CONTENT_LENGTH) => {}
            None if headers.contains_key(CONTENT_LENGTH) => {
                let encoded = request
                    .body()
                    .size_hint()
                    .exact()
                    .ok_or(S3ErrorCode::MissingContentLength)?;
                if encoded > (size + MAX_FRAMING_BYTES) as u64 {
                    return Err(S3ErrorCode::EntityTooLarge.into());
                }
            }
            _ => return Err(S3ErrorCode::NotImplemented.into()),
        }
        Ok(Self { size, algorithm })
    }

    pub(crate) fn wrap(self, incoming: Incoming) -> Body {
        Body::from(Box::pin(ValidatedBody {
            incoming,
            framing: Framing {
                algorithm: self.algorithm,
                remaining: self.size,
                encoded_budget: self.size + MAX_FRAMING_BYTES,
                state: State::Size {
                    value: 0,
                    digits: 0,
                },
            },
            ended: false,
        }) as s3s::stream::DynByteStream)
    }
}

fn unique<'a>(headers: &'a HeaderMap, name: &str) -> S3Result<Option<&'a [u8]>> {
    let mut values = headers.get_all(name).iter();
    let value = values.next().map(|value| value.as_bytes());
    if values.next().is_some() {
        return Err(s3_error!(
            InvalidRequest,
            "Duplicate request header: {name}"
        ));
    }
    Ok(value)
}

struct ValidatedBody {
    incoming: Incoming,
    framing: Framing,
    ended: bool,
}

impl futures_util::Stream for ValidatedBody {
    type Item = Result<Bytes, StdError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if self.ended {
            return Poll::Ready(None);
        }
        let next = match ready!(Pin::new(&mut self.incoming).poll_frame(cx)) {
            Some(Ok(frame)) => frame
                .into_data()
                .map_err(|_| invalid_framing())
                .and_then(|data| {
                    self.framing.accept(&data)?;
                    Ok(data)
                }),
            Some(Err(error)) => Err(Box::new(error) as StdError),
            // s3s 0.17 drains through HTTP EOF before exposing trailers.
            None => {
                self.ended = true;
                return Poll::Ready(self.framing.finish().err().map(Err));
            }
        };
        self.ended = next.is_err();
        Poll::Ready(Some(next))
    }
}

impl ByteStream for ValidatedBody {}

struct Framing {
    algorithm: Algorithm,
    remaining: usize,
    encoded_budget: usize,
    state: State,
}

#[derive(Clone, Copy)]
enum State {
    Size { value: usize, digits: usize },
    SizeLf(usize),
    Data(usize),
    DataCr,
    DataLf,
    Trailer(usize),
    Done,
}

impl Framing {
    fn finish(&self) -> Result<(), StdError> {
        if matches!(self.state, State::Done) {
            Ok(())
        } else {
            Err(invalid_framing())
        }
    }

    fn accept(&mut self, mut bytes: &[u8]) -> Result<(), StdError> {
        self.encoded_budget = self
            .encoded_budget
            .checked_sub(bytes.len())
            .ok_or_else(|| {
                Box::new(s3_error!(
                    EntityTooLarge,
                    "AWS framing exceeds its byte budget"
                )) as StdError
            })?;
        while let Some((&byte, rest)) = bytes.split_first() {
            bytes = rest;
            self.state = match self.state {
                State::Size { value, digits } if byte == b'\r' && digits > 0 => {
                    if value > self.remaining
                        || (value == 0 && (self.remaining != 0 || digits != 1))
                    {
                        return Err(invalid_framing());
                    }
                    self.remaining -= value;
                    State::SizeLf(value)
                }
                State::Size { value, digits }
                    if digits < MAX_SIZE_DIGITS && byte.is_ascii_hexdigit() =>
                {
                    let digit = char::from(byte)
                        .to_digit(16)
                        .expect("ASCII hexadecimal digit");
                    State::Size {
                        value: value * 16 + digit as usize,
                        digits: digits + 1,
                    }
                }
                State::SizeLf(0) if byte == b'\n' => State::Trailer(0),
                State::SizeLf(size) if byte == b'\n' => State::Data(size),
                State::Data(size) => {
                    // Skip payload as a slice. s3s yields it for checksum verification.
                    let consumed = size.min(rest.len() + 1);
                    bytes = &rest[consumed - 1..];
                    if consumed == size {
                        State::DataCr
                    } else {
                        State::Data(size - consumed)
                    }
                }
                State::DataCr if byte == b'\r' => State::DataLf,
                State::DataLf if byte == b'\n' => State::Size {
                    value: 0,
                    digits: 0,
                },
                State::Trailer(offset) => self.trailer_byte(byte, offset)?,
                _ => return Err(invalid_framing()),
            };
        }
        Ok(())
    }

    fn trailer_byte(&self, byte: u8, offset: usize) -> Result<State, StdError> {
        let name = self.algorithm.header().as_bytes();
        let digest_end = name.len() + 1 + self.algorithm.digest_bytes().div_ceil(3) * 4;
        if offset < name.len() {
            if byte != name[offset] {
                return Err(invalid_framing());
            }
        } else if offset == name.len() {
            if byte != b':' {
                return Err(invalid_framing());
            }
        } else if offset < digest_end {
            if !(byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'=')) {
                return Err(invalid_framing());
            }
        } else {
            let ending = b"\r\n\r\n";
            if byte != ending[offset - digest_end] {
                return Err(invalid_framing());
            }
            if offset + 1 == digest_end + ending.len() {
                return Ok(State::Done);
            }
        }
        Ok(State::Trailer(offset + 1))
    }
}

fn invalid_framing() -> StdError {
    Box::new(s3_error!(
        InvalidRequest,
        "Invalid AWS checksum trailer framing"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn framing() -> Framing {
        Framing {
            algorithm: Algorithm::Crc32,
            remaining: 5,
            encoded_budget: 5 + MAX_FRAMING_BYTES,
            state: State::Size {
                value: 0,
                digits: 0,
            },
        }
    }

    #[test]
    fn trailer_framing_across_buffer_boundaries() {
        let wire = b"2\r\nhe\r\n3\r\nllo\r\n0\r\nx-amz-checksum-crc32:NhCmhg==\r\n\r\n";
        for split in 0..wire.len() {
            let mut parser = framing();
            parser.accept(&wire[..split]).unwrap();
            assert!(parser.finish().is_err());
            parser.accept(&wire[split..]).unwrap();
            parser.finish().unwrap();
            assert!(parser.accept(b"x").is_err());
        }
        let mut parser = framing();
        for byte in wire {
            parser.accept(std::slice::from_ref(byte)).unwrap();
        }
        parser.finish().unwrap();
    }
}
