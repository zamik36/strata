//! Path-style S3 over local HTTP, using header SigV4 and a single credential.
//! Complete PUT bodies are verified before calling the store. Downloads keep
//! one immutable generation open and read it only as the client consumes it.

use std::ops::Range as ByteRange;
use std::sync::Arc;

use async_trait::async_trait;
use futures_util::{StreamExt, stream};
use hyper::body::Bytes;
use hyper::header::{CONTENT_LENGTH, CONTENT_RANGE};
use s3s::access::{S3Access, S3AccessContext};
use s3s::auth::SimpleAuth;
use s3s::checksum::ChecksumHasher;
use s3s::config::{S3Config, StaticConfigProvider};
use s3s::crypto::{Checksum, Md5};
use s3s::dto::{
    CreateBucketInput, CreateBucketOutput, DeleteObjectInput, DeleteObjectOutput, ETag,
    GetObjectInput, GetObjectOutput, HeadBucketInput, HeadBucketOutput, HeadObjectInput,
    HeadObjectOutput, PutObjectInput, PutObjectOutput, Range, StreamingBlob,
};
use s3s::header::X_AMZ_CONTENT_SHA256;
use s3s::service::{S3Service, S3ServiceBuilder};
use s3s::stream::upload_stream::UploadStreamError;
use s3s::{
    BodySizeLimitExceeded, S3, S3Error, S3ErrorCode, S3Request, S3Response, S3Result, StdError,
    s3_error,
};
use strata_store::{Error as StoreError, ObjectReader, Store};

use crate::ConnectionSlot;

pub(crate) const MAX_REQUEST_BYTES: usize = 16 * 1024 * 1024;
const READ_CHUNK_BYTES: u64 = 256 * 1024;
const REGION: &str = "us-east-1";
const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

pub(crate) fn service(store: Store, auth: SimpleAuth) -> S3Service {
    let mut config = S3Config::default();
    config.xml_max_body_size = MAX_REQUEST_BYTES;
    config.put_object_max_size = Some(MAX_REQUEST_BYTES as u64);
    config.expected_region = Some(REGION.parse().expect("valid AWS region"));
    config.sig_v4_allowed_services = vec!["s3".to_owned()];
    config.allow_presigned_url = false;
    config.allow_post_signature = false;
    let mut builder = S3ServiceBuilder::new(Gateway(Arc::new(store)));
    builder.set_config(Arc::new(StaticConfigProvider::new(Arc::new(config))));
    builder.set_auth(auth);
    builder.set_access(LocalProfile);
    builder.build()
}

struct LocalProfile;

#[async_trait]
impl S3Access for LocalProfile {
    async fn check(&self, cx: &mut S3AccessContext<'_>) -> S3Result<()> {
        if cx.credentials().is_none() {
            return Err(S3ErrorCode::AccessDenied.into());
        }

        let operation = cx.s3_op().name();
        let operation_headers: &[&str] = match operation {
            "PutObject" => &["content-type", "content-md5"],
            "GetObject" | "HeadObject" => &["range"],
            "CreateBucket" | "HeadBucket" | "DeleteObject" => &[],
            _ => return Err(S3ErrorCode::NotImplemented.into()),
        };
        if let Some(query) = cx.uri().query().filter(|query| !query.is_empty())
            && query.strip_prefix("x-id=") != Some(operation)
        {
            return Err(s3_error!(NotImplemented, "Unsupported query parameters"));
        }

        let headers = cx.headers();
        for name in headers.keys() {
            let supported = matches!(
                name.as_str(),
                "authorization"
                    | "host"
                    | "x-amz-date"
                    | "x-amz-content-sha256"
                    | "content-length"
                    | "expect"
                    | "user-agent"
                    | "x-amz-user-agent"
                    | "amz-sdk-invocation-id"
                    | "amz-sdk-request"
                    | "accept"
                    | "accept-encoding"
                    | "connection"
            ) || operation_headers.contains(&name.as_str());
            if !supported {
                return Err(s3_error!(
                    NotImplemented,
                    "Unsupported request header: {name}"
                ));
            }
            if headers.get_all(name).iter().nth(1).is_some() {
                return Err(s3_error!(
                    InvalidRequest,
                    "Duplicate request header: {name}"
                ));
            }
        }

        if operation != "PutObject" {
            if headers.get(CONTENT_LENGTH).is_some_and(|value| {
                value
                    .to_str()
                    .ok()
                    .and_then(|length| length.parse::<u64>().ok())
                    != Some(0)
            }) {
                return Err(s3_error!(
                    NotImplemented,
                    "This operation requires an empty request body"
                ));
            }
            // These operations do not consume an upload stream. Check the
            // empty digest explicitly, including on mutating DELETE.
            if headers
                .get(&X_AMZ_CONTENT_SHA256)
                .is_none_or(|value| value != EMPTY_SHA256)
            {
                return Err(s3_error!(
                    BadDigest,
                    "The SHA-256 digest does not match the empty body"
                ));
            }
        }
        Ok(())
    }
}

struct Gateway(Arc<Store>);

#[async_trait]
impl S3 for Gateway {
    async fn create_bucket(
        &self,
        request: S3Request<CreateBucketInput>,
    ) -> S3Result<S3Response<CreateBucketOutput>> {
        let (store, slot) = self.storage(&request)?;
        let bucket = request.input.bucket;
        let location = format!("/{bucket}");
        blocking(slot, move || {
            store.create_bucket(&bucket).map_err(store_error)
        })
        .await?;
        Ok(S3Response::new(CreateBucketOutput {
            location: Some(location),
            ..Default::default()
        }))
    }

    async fn head_bucket(
        &self,
        request: S3Request<HeadBucketInput>,
    ) -> S3Result<S3Response<HeadBucketOutput>> {
        let (store, slot) = self.storage(&request)?;
        let bucket = request.input.bucket;
        blocking(slot, move || {
            store.head_bucket(&bucket).map_err(store_error)
        })
        .await?;
        Ok(S3Response::new(HeadBucketOutput {
            bucket_region: Some(REGION.to_owned()),
            ..Default::default()
        }))
    }

    async fn put_object(
        &self,
        request: S3Request<PutObjectInput>,
    ) -> S3Result<S3Response<PutObjectOutput>> {
        let (store, slot) = self.storage(&request)?;
        let input = request.input;
        let size = input
            .content_length
            .ok_or(S3ErrorCode::MissingContentLength)?;
        let size = usize::try_from(size).map_err(|_| S3ErrorCode::InvalidRequest)?;
        let stream = input.body.ok_or(S3ErrorCode::IncompleteBody)?;
        let body = read_upload(stream, size).await?;

        blocking(slot, move || {
            if let Some(expected) = input.content_md5 {
                let mut checksum = ChecksumHasher {
                    md5: Some(Md5::new()),
                    ..Default::default()
                };
                checksum.update(&body);
                if checksum.finalize().checksum_md5.as_deref() != Some(expected.as_str()) {
                    return Err(s3_error!(
                        BadDigest,
                        "The Content-MD5 digest does not match the body"
                    ));
                }
            }
            let meta = store
                .put(
                    &input.bucket,
                    &input.key,
                    body.as_slice(),
                    input.content_type.as_deref(),
                )
                .map_err(store_error)?;
            Ok(S3Response::new(PutObjectOutput {
                e_tag: Some(ETag::Strong(meta.etag)),
                ..Default::default()
            }))
        })
        .await
    }

    async fn get_object(
        &self,
        request: S3Request<GetObjectInput>,
    ) -> S3Result<S3Response<GetObjectOutput>> {
        let (store, slot) = self.storage(&request)?;
        let input = request.input;
        let reader = blocking(slot.clone(), move || {
            store.get(&input.bucket, &input.key).map_err(store_error)
        })
        .await?;
        let len = reader.meta.len;
        let range = resolve_range(input.range.as_ref(), len)?;
        let content_range = input
            .range
            .map(|_| format!("bytes {}-{}/{len}", range.start, range.end - 1));
        let content_length = Some((range.end - range.start) as i64);
        let e_tag = Some(ETag::Strong(reader.meta.etag.clone()));
        let content_type = reader.meta.content_type.clone();
        Ok(S3Response::new(GetObjectOutput {
            body: Some(download(reader, range, slot)),
            accept_ranges: Some("bytes".to_owned()),
            content_length,
            content_range,
            content_type,
            e_tag,
            ..Default::default()
        }))
    }

    async fn head_object(
        &self,
        request: S3Request<HeadObjectInput>,
    ) -> S3Result<S3Response<HeadObjectOutput>> {
        let (store, slot) = self.storage(&request)?;
        let input = request.input;
        let meta = blocking(slot, move || {
            Ok(store
                .get(&input.bucket, &input.key)
                .map_err(store_error)?
                .meta)
        })
        .await?;
        let range = resolve_range(input.range.as_ref(), meta.len)?;
        Ok(S3Response::new(HeadObjectOutput {
            accept_ranges: Some("bytes".to_owned()),
            content_length: Some((range.end - range.start) as i64),
            content_type: meta.content_type,
            e_tag: Some(ETag::Strong(meta.etag)),
            ..Default::default()
        }))
    }

    async fn delete_object(
        &self,
        request: S3Request<DeleteObjectInput>,
    ) -> S3Result<S3Response<DeleteObjectOutput>> {
        let (store, slot) = self.storage(&request)?;
        let input = request.input;
        blocking(slot, move || {
            store.delete(&input.bucket, &input.key).map_err(store_error)
        })
        .await?;
        Ok(S3Response::new(DeleteObjectOutput::default()))
    }
}

impl Gateway {
    fn storage<T>(&self, request: &S3Request<T>) -> S3Result<(Arc<Store>, ConnectionSlot)> {
        let slot = request
            .extensions
            .get::<ConnectionSlot>()
            .ok_or(S3ErrorCode::InternalError)?;
        Ok((Arc::clone(&self.0), slot.clone()))
    }
}

async fn blocking<T: Send + 'static>(
    slot: ConnectionSlot,
    job: impl FnOnce() -> S3Result<T> + Send + 'static,
) -> S3Result<T> {
    tokio::task::spawn_blocking(move || {
        let _permit = slot.0;
        job()
    })
    .await
    .map_err(|error| s3_error!(error, InternalError))?
}

fn store_error(error: StoreError) -> S3Error {
    let code = match error {
        StoreError::NoSuchBucket => S3ErrorCode::NoSuchBucket,
        StoreError::NoSuchKey => S3ErrorCode::NoSuchKey,
        StoreError::BucketAlreadyExists => S3ErrorCode::BucketAlreadyOwnedByYou,
        _ => S3ErrorCode::InternalError,
    };
    S3Error::with_source(code, Box::new(error))
}

async fn read_upload(mut stream: StreamingBlob, size: usize) -> S3Result<Vec<u8>> {
    if size > MAX_REQUEST_BYTES {
        return Err(S3ErrorCode::EntityTooLarge.into());
    }
    let mut body = Vec::with_capacity(size);
    // Poll through EOF, including for a zero-byte PUT, to finish the s3s SHA-256 check.
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(upload_error)?;
        if chunk.len() > size - body.len() {
            return Err(S3ErrorCode::IncompleteBody.into());
        }
        body.extend_from_slice(&chunk);
    }
    if body.len() != size {
        return Err(S3ErrorCode::IncompleteBody.into());
    }
    Ok(body)
}

fn upload_error(error: StdError) -> S3Error {
    let code = if let Some(error) = error.downcast_ref::<UploadStreamError>() {
        match error {
            UploadStreamError::Underlying(_) => S3ErrorCode::IncompleteBody,
            _ => error.to_s3_error_code(),
        }
    } else if error.is::<BodySizeLimitExceeded>() {
        S3ErrorCode::EntityTooLarge
    } else {
        S3ErrorCode::IncompleteBody
    };
    S3Error::with_source(code, error)
}

fn resolve_range(range: Option<&Range>, len: u64) -> S3Result<ByteRange<u64>> {
    let Some(range) = range else {
        return Ok(0..len);
    };
    if let Ok(range) = range.check(len)
        && !range.is_empty()
    {
        return Ok(range);
    }
    let mut error = S3Error::from(S3ErrorCode::InvalidRange);
    let mut headers = hyper::HeaderMap::new();
    headers.insert(
        CONTENT_RANGE,
        format!("bytes */{len}")
            .parse()
            .map_err(|error| s3_error!(error, InternalError))?,
    );
    error.set_headers(headers);
    Err(error)
}

fn download(reader: ObjectReader, range: ByteRange<u64>, slot: ConnectionSlot) -> StreamingBlob {
    if range.is_empty() {
        return StreamingBlob::from_bytes(Bytes::new());
    }
    StreamingBlob::wrap(stream::try_unfold(
        (reader, range, slot),
        |(mut reader, mut range, slot)| async move {
            if range.is_empty() {
                return Ok(None);
            }
            // Align chunks to generation slots so an unaligned range does not decode a frame twice.
            let end = (range.start / READ_CHUNK_BYTES + 1) * READ_CHUNK_BYTES;
            let part = range.start..range.end.min(end);
            range.start = part.end;
            let (reader, bytes) = blocking(slot.clone(), move || {
                let mut bytes = Vec::with_capacity((part.end - part.start) as usize);
                reader.copy_range(part, &mut bytes).map_err(store_error)?;
                Ok((reader, Bytes::from(bytes)))
            })
            .await?;
            Ok::<_, S3Error>(Some((bytes, (reader, range, slot))))
        },
    ))
}
