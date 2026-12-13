//! Path-style S3 using header SigV4 and exact bucket grants.
//! Complete PUT bodies are verified before publication. Downloads keep
//! one immutable generation open and read it only as the client consumes it.

use std::fmt::Write as _;
use std::ops::Range as ByteRange;
use std::sync::Arc;

use async_trait::async_trait;
use base64_simd::{STANDARD, URL_SAFE_NO_PAD};
use futures_util::{StreamExt, stream};
use hyper::body::Bytes;
use hyper::header::{
    CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, ETAG, HeaderValue, IF_MATCH,
    IF_NONE_MATCH, RANGE,
};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use s3s::access::{S3Access, S3AccessContext};
use s3s::auth::{Credentials, SimpleAuth};
use s3s::checksum::ChecksumHasher;
use s3s::config::{S3Config, StaticConfigProvider};
use s3s::crypto::{Checksum as _, Crc32, Crc64Nvme, Md5};
use s3s::dto::{
    AbortMultipartUploadInput, AbortMultipartUploadOutput, Bucket, Checksum, ChecksumAlgorithm,
    ChecksumMode, ChecksumType, CommonPrefix, CreateBucketInput, CreateBucketOutput,
    CreateMultipartUploadInput, CreateMultipartUploadOutput, DeleteBucketInput, DeleteBucketOutput,
    DeleteObjectInput, DeleteObjectOutput, ETag, ETagCondition, EncodingType, GetObjectInput,
    GetObjectOutput, HeadBucketInput, HeadBucketOutput, HeadObjectInput, HeadObjectOutput,
    ListBucketsInput, ListBucketsOutput, ListMultipartUploadsInput, ListMultipartUploadsOutput,
    ListObjectsV2Input, ListObjectsV2Output, ListPartsInput, ListPartsOutput, MultipartUpload,
    Object, ObjectStorageClass, Owner, Part, PutObjectInput, PutObjectOutput, Range, StreamingBlob,
    UploadPartInput, UploadPartOutput,
};
use s3s::header::{
    X_AMZ_CHECKSUM_CRC32, X_AMZ_CHECKSUM_CRC64NVME, X_AMZ_CHECKSUM_MODE, X_AMZ_CONTENT_SHA256,
    X_AMZ_SDK_CHECKSUM_ALGORITHM,
};
use s3s::path::check_bucket_name;
use s3s::service::{S3Service, S3ServiceBuilder};
use s3s::stream::aws_chunked_stream::AwsChunkedStreamError;
use s3s::stream::upload_stream::UploadStreamError;
use s3s::{
    Body, BodySizeLimitExceeded, HttpResponse, S3, S3Error, S3ErrorCode, S3Request, S3Response,
    S3Result, StdError, TrailingHeaders, s3_error,
};
use strata_store::listing::{
    BucketPage, ListEntry, ListObjects, MAX_BUCKET_BYTES, MAX_BUCKETS_PER_LIST,
    MAX_BUCKETS_PER_PAGE, MAX_KEY_BYTES, MAX_OBJECTS_PER_PAGE,
};
use strata_store::{
    Error as StoreError, MAX_MULTIPART_UPLOADS, MAX_PART_BYTES, MAX_PARTS, MultipartAlgorithm,
    ObjectChecksum, ObjectReader, PutCondition, Store, validate_content_encoding,
};

use crate::ConnectionSlot;
use crate::access::BucketKeys;
use crate::trailer::{Algorithm, TrailerUpload};

mod complete;

use complete::MAX_COMPLETE_BYTES;
pub(crate) use complete::{COMPLETE_MULTIPART_UPLOAD, completion_body_length};

pub(crate) const MAX_REQUEST_BYTES: usize = 16 * 1024 * 1024;
const READ_CHUNK_BYTES: u64 = 256 * 1024;
const REGION: &str = "us-east-1";

const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

pub(crate) fn service(store: Store, auth: SimpleAuth, keys: BucketKeys) -> S3Service {
    let mut config = S3Config::default();
    config.xml_max_body_size = MAX_REQUEST_BYTES;
    config.put_object_max_size = Some(MAX_REQUEST_BYTES as u64);
    config.expected_region = Some(REGION.parse().expect("valid AWS region"));
    config.sig_v4_allowed_services = vec!["s3".to_owned()];
    config.allow_presigned_url = false;
    config.allow_post_signature = false;
    config.custom_route_max_body_size = Some(MAX_COMPLETE_BYTES as u64);
    let keys = Arc::new(keys);
    let gateway = Gateway {
        store: Arc::new(store),
        keys: keys.clone(),
    };
    let mut builder = S3ServiceBuilder::new(gateway.clone());
    builder.set_route(complete::CompleteRoute(gateway));
    builder.set_config(Arc::new(StaticConfigProvider::new(Arc::new(config))));
    builder.set_auth(auth);
    builder.set_access(LocalProfile(keys));
    builder.build()
}

struct LocalProfile(Arc<BucketKeys>);

#[derive(Clone)]
struct OperationSlot {
    _connection: ConnectionSlot,
    _key: Option<Arc<tokio::sync::OwnedSemaphorePermit>>,
}

#[async_trait]
impl S3Access for LocalProfile {
    async fn check(&self, cx: &mut S3AccessContext<'_>) -> S3Result<()> {
        let trailer = cx.extensions_mut().get::<TrailerUpload>().copied();
        let credentials = cx.credentials().ok_or(S3ErrorCode::AccessDenied)?;
        let operation = cx.s3_op().name();
        let grant = self.0.grant(&credentials.access_key)?;
        if grant.is_some_and(|grant| !grant.permits(operation, cx.s3_path())) {
            return Err(S3ErrorCode::AccessDenied.into());
        }
        let payload_upload = matches!(operation, "PutObject" | "UploadPart");
        if trailer.is_some() && !payload_upload {
            return Err(S3ErrorCode::NotImplemented.into());
        }
        let operation_headers: &[&str] = match operation {
            "PutObject" => &[
                "content-type",
                "content-encoding",
                "content-md5",
                "if-match",
                "if-none-match",
                "x-amz-checksum-crc32",
                "x-amz-checksum-crc64nvme",
                "x-amz-sdk-checksum-algorithm",
            ],
            "GetObject" | "HeadObject" => {
                &["range", "if-match", "if-none-match", "x-amz-checksum-mode"]
            }
            "CreateMultipartUpload" => &[
                "content-type",
                "content-encoding",
                "x-amz-checksum-algorithm",
                "x-amz-checksum-type",
            ],
            "UploadPart" => &[
                "content-md5",
                "x-amz-checksum-crc32",
                "x-amz-checksum-crc64nvme",
                "x-amz-sdk-checksum-algorithm",
            ],
            "CreateBucket"
            | "HeadBucket"
            | "DeleteBucket"
            | "DeleteObject"
            | "ListBuckets"
            | "ListObjectsV2"
            | "AbortMultipartUpload"
            | "ListParts"
            | "ListMultipartUploads" => &[],
            _ => return Err(S3ErrorCode::NotImplemented.into()),
        };
        let query = cx.uri().query().unwrap_or_default();
        if operation == "ListObjectsV2" {
            check_list_objects_query(query)?;
        } else if operation == "ListBuckets" {
            check_list_buckets_query(query)?;
        } else if matches!(
            operation,
            "CreateMultipartUpload"
                | "AbortMultipartUpload"
                | "ListMultipartUploads"
                | "UploadPart"
                | "ListParts"
        ) {
            check_multipart_query(query, operation)?;
        } else if !query.is_empty() && query.strip_prefix("x-id=") != Some(operation) {
            return Err(s3_error!(NotImplemented, "Unsupported query parameters"));
        }

        let headers = cx.headers();
        check_headers(headers, operation_headers, trailer.is_some())?;

        if payload_upload && trailer.is_none() {
            let crc32 = headers
                .get(&X_AMZ_CHECKSUM_CRC32)
                .map(HeaderValue::as_bytes);
            let crc64 = headers
                .get(&X_AMZ_CHECKSUM_CRC64NVME)
                .map(HeaderValue::as_bytes);
            let algorithm = headers
                .get(&X_AMZ_SDK_CHECKSUM_ALGORITHM)
                .map(HeaderValue::as_bytes);
            match (crc32, crc64, algorithm) {
                (None, None, None) => {}
                (Some(value), None, None | Some(b"CRC32")) => {
                    decode_crc::<4>(value)?;
                }
                (None, Some(value), None | Some(b"CRC64NVME")) => {
                    decode_crc::<8>(value)?;
                }
                _ => {
                    return Err(s3_error!(
                        InvalidRequest,
                        "Specify exactly one supported CRC matching the SDK checksum algorithm"
                    ));
                }
            }
        }
        if operation == "PutObject" {
            if trailer.is_none()
                && let Some(value) = headers.get(CONTENT_ENCODING)
            {
                validate_content_encoding(value.as_bytes()).map_err(store_error)?;
            }
            let if_match = headers.get(IF_MATCH).map(|value| value.as_bytes());
            let if_none_match = headers.get(IF_NONE_MATCH).map(|value| value.as_bytes());
            // s3s also accepts unquoted tags and may parse a list as one strong tag.
            match (if_match, if_none_match) {
                (None, None | Some(b"*")) => {}
                (Some(tag), None) if is_quoted_strong_etag(tag) => {}
                _ => {
                    return Err(s3_error!(
                        InvalidRequest,
                        "PUT requires one quoted strong If-Match ETag or If-None-Match: *"
                    ));
                }
            }
        } else if !payload_upload {
            if operation == "CreateMultipartUpload"
                && let Some(value) = headers.get(CONTENT_ENCODING)
            {
                validate_content_encoding(value.as_bytes()).map_err(store_error)?;
            }
            if matches!(operation, "GetObject" | "HeadObject") {
                if headers
                    .get(&X_AMZ_CHECKSUM_MODE)
                    .is_some_and(|value| value != ChecksumMode::ENABLED)
                {
                    return Err(s3_error!(
                        InvalidRequest,
                        "Expected x-amz-checksum-mode: ENABLED"
                    ));
                }
                // s3s 0.17 parses the missing digits of a suffix as zero.
                if headers.get(RANGE).is_some_and(|value| value == "bytes=-") {
                    return Err(s3_error!(
                        InvalidRequest,
                        "Missing byte range suffix length"
                    ));
                }
                for name in [IF_MATCH, IF_NONE_MATCH] {
                    if let Some(value) = headers.get(&name)
                        && value != "*"
                        && !is_quoted_strong_etag(value.as_bytes())
                    {
                        return Err(s3_error!(
                            InvalidRequest,
                            "{name} requires one quoted strong ETag or *"
                        ));
                    }
                }
            }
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
        let extensions = cx.extensions_mut();
        let slot = operation_slot(extensions, grant)?;
        extensions.insert(slot);
        Ok(())
    }
}

fn operation_slot(
    extensions: &hyper::http::Extensions,
    grant: Option<&crate::access::BucketGrant>,
) -> S3Result<OperationSlot> {
    let connection = extensions
        .get::<ConnectionSlot>()
        .ok_or(S3ErrorCode::InternalError)?
        .clone();
    let key = grant
        .and_then(|grant| grant.slots.as_ref())
        .map(|slots| {
            Arc::clone(slots)
                .try_acquire_owned()
                .map(Arc::new)
                .map_err(|_| S3ErrorCode::SlowDown)
        })
        .transpose()?;
    Ok(OperationSlot {
        _connection: connection,
        _key: key,
    })
}

fn check_headers(
    headers: &hyper::HeaderMap,
    operation_headers: &[&str],
    trailer: bool,
) -> S3Result<()> {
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
        ) || operation_headers.contains(&name.as_str())
            || (trailer
                && matches!(
                    name.as_str(),
                    "content-encoding"
                        | "transfer-encoding"
                        | "x-amz-trailer"
                        | "x-amz-decoded-content-length"
                ));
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
    Ok(())
}

pub(crate) fn check_multipart_query(query: &str, operation: &str) -> S3Result<()> {
    let listing_uploads = matches!(operation, "CreateMultipartUpload" | "ListMultipartUploads");
    let mut seen_subresource = false;
    let mut seen_part_number = false;
    let mut seen_x_id = false;
    for pair in query.split('&') {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        let seen = match name {
            "uploads" if listing_uploads && value.is_empty() => &mut seen_subresource,
            "uploadId" if !listing_uploads && !value.is_empty() => &mut seen_subresource,
            "partNumber" if operation == "UploadPart" => {
                if !value.bytes().all(|byte| byte.is_ascii_digit())
                    || !value
                        .parse::<u16>()
                        .is_ok_and(|number| (1..=MAX_PARTS).contains(&number))
                {
                    return Err(S3ErrorCode::InvalidArgument.into());
                }
                &mut seen_part_number
            }
            "x-id" if value == operation => &mut seen_x_id,
            _ => return Err(s3_error!(NotImplemented, "Unsupported query parameters")),
        };
        if std::mem::replace(seen, true) {
            return Err(s3_error!(
                InvalidArgument,
                "Duplicate query parameter: {name}"
            ));
        }
    }
    if !seen_subresource || (operation == "UploadPart" && !seen_part_number) {
        return Err(s3_error!(InvalidArgument, "Missing multipart subresource"));
    }
    Ok(())
}

pub(crate) fn is_payload_sha256(digest: &[u8]) -> bool {
    digest.len() == 64
        && digest
            .iter()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_quoted_strong_etag(value: &[u8]) -> bool {
    matches!(value, [b'"', tag @ .., b'"']
        if tag.iter().all(|byte| matches!(byte, b'!' | b'#'..=b'~')))
}

fn check_list_buckets_query(query: &str) -> S3Result<()> {
    percent_decode_str(query)
        .decode_utf8()
        .map_err(|_| s3_error!(InvalidArgument, "Invalid UTF-8 in list query"))?;
    let mut seen_x_id = false;
    for pair in query.split('&').filter(|pair| !pair.is_empty()) {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        let name = percent_decode_str(name)
            .decode_utf8()
            .map_err(|_| s3_error!(InvalidArgument, "Invalid UTF-8 in list query"))?;
        match name.as_ref() {
            // s3s rejects repeated DTO parameters when parsing the request.
            "bucket-region" | "continuation-token" | "max-buckets" | "prefix" => {}
            "x-id" if percent_decode_str(value).eq(b"ListBuckets".iter().copied()) => {
                if std::mem::replace(&mut seen_x_id, true) {
                    return Err(s3_error!(
                        InvalidArgument,
                        "Duplicate query parameter: x-id"
                    ));
                }
            }
            _ => return Err(s3_error!(NotImplemented, "Unsupported query parameters")),
        }
    }
    Ok(())
}

fn check_list_objects_query(query: &str) -> S3Result<()> {
    percent_decode_str(query)
        .decode_utf8()
        .map_err(|_| s3_error!(InvalidArgument, "Invalid UTF-8 in list query"))?;
    let mut seen = [false; 8];
    for pair in query.split('&').filter(|pair| !pair.is_empty()) {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        let name = percent_decode_str(name)
            .decode_utf8()
            .map_err(|_| s3_error!(InvalidArgument, "Invalid UTF-8 in list query"))?;
        let index = match name.as_ref() {
            "list-type" if percent_decode_str(value).eq(b"2".iter().copied()) => 0,
            "x-id" if percent_decode_str(value).eq(b"ListObjectsV2".iter().copied()) => 1,
            "continuation-token" => 2,
            "delimiter" => 3,
            "encoding-type" => 4,
            "max-keys" => 5,
            "prefix" => 6,
            "start-after" => 7,
            _ => return Err(s3_error!(NotImplemented, "Unsupported query parameters")),
        };
        if std::mem::replace(&mut seen[index], true) {
            return Err(s3_error!(
                InvalidArgument,
                "Duplicate query parameter: {name}"
            ));
        }
    }
    if !seen[0] {
        return Err(s3_error!(
            InvalidArgument,
            "ListObjectsV2 requires list-type=2"
        ));
    }
    Ok(())
}

#[derive(Clone)]
struct Gateway {
    store: Arc<Store>,
    keys: Arc<BucketKeys>,
}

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

    async fn delete_bucket(
        &self,
        request: S3Request<DeleteBucketInput>,
    ) -> S3Result<S3Response<DeleteBucketOutput>> {
        let (store, slot) = self.storage(&request)?;
        let bucket = request.input.bucket;
        blocking(slot, move || {
            store.delete_bucket(&bucket).map_err(store_error)
        })
        .await?;
        Ok(S3Response::new(DeleteBucketOutput::default()))
    }

    async fn list_buckets(
        &self,
        request: S3Request<ListBucketsInput>,
    ) -> S3Result<S3Response<ListBucketsOutput>> {
        let (store, slot) = self.storage(&request)?;
        let credentials = request.credentials.ok_or(S3ErrorCode::AccessDenied)?;
        let keys = self.keys.clone();
        blocking(slot, move || {
            list_buckets_output(&store, request.input, &credentials, &keys).map(S3Response::new)
        })
        .await
    }

    async fn list_objects_v2(
        &self,
        request: S3Request<ListObjectsV2Input>,
    ) -> S3Result<S3Response<ListObjectsV2Output>> {
        let (store, slot) = self.storage(&request)?;
        let credentials = request.credentials.ok_or(S3ErrorCode::AccessDenied)?;
        blocking(slot, move || {
            list_objects_output(&store, request.input, &credentials)
        })
        .await
    }

    async fn create_multipart_upload(
        &self,
        request: S3Request<CreateMultipartUploadInput>,
    ) -> S3Result<S3Response<CreateMultipartUploadOutput>> {
        let (store, slot) = self.storage(&request)?;
        let credentials = request.credentials.ok_or(S3ErrorCode::AccessDenied)?;
        let input = request.input;
        let algorithm = match input
            .checksum_algorithm
            .as_ref()
            .map(ChecksumAlgorithm::as_str)
        {
            None => None,
            Some(ChecksumAlgorithm::CRC32) => Some(MultipartAlgorithm::Crc32),
            Some(ChecksumAlgorithm::CRC64NVME) => Some(MultipartAlgorithm::Crc64Nvme),
            Some(_) => {
                return Err(s3_error!(
                    NotImplemented,
                    "Unsupported multipart checksum algorithm"
                ));
            }
        };
        let (checksum_algorithm, checksum_type) = multipart_checksum_profile(algorithm);
        if input.checksum_type.is_some() && input.checksum_type != checksum_type {
            return Err(s3_error!(
                InvalidRequest,
                "Checksum type does not match the multipart checksum algorithm"
            ));
        }
        if !is_xml_text(&input.key) {
            return Err(s3_error!(
                InvalidArgument,
                "The key cannot be represented in XML"
            ));
        }
        blocking(slot, move || {
            let upload_id = store
                .create_multipart_upload_with_checksum(
                    &input.bucket,
                    &input.key,
                    &credentials.access_key,
                    input.content_type.as_deref(),
                    input.content_encoding.as_deref(),
                    algorithm,
                )
                .map_err(|error| match &error {
                    StoreError::Io(source) if source.kind() == std::io::ErrorKind::InvalidInput => {
                        s3_error!(InvalidArgument, "Invalid multipart upload metadata")
                    }
                    _ => store_error(error),
                })?;
            let escape_cr = input.key.contains('\r');
            let mut response = S3Response::new(CreateMultipartUploadOutput {
                bucket: Some(input.bucket),
                checksum_algorithm,
                checksum_type,
                key: Some(input.key),
                upload_id: Some(upload_id),
                ..Default::default()
            });
            if escape_cr {
                response.extensions.insert(EscapeXmlCarriageReturns);
            }
            Ok(response)
        })
        .await
    }

    async fn abort_multipart_upload(
        &self,
        request: S3Request<AbortMultipartUploadInput>,
    ) -> S3Result<S3Response<AbortMultipartUploadOutput>> {
        let (store, slot) = self.storage(&request)?;
        let credentials = request.credentials.ok_or(S3ErrorCode::AccessDenied)?;
        let scoped = self.keys.grant(&credentials.access_key)?.is_some();
        let input = request.input;
        blocking(slot, move || {
            store
                .abort_multipart_upload(
                    &input.bucket,
                    &input.key,
                    &input.upload_id,
                    scoped.then_some(credentials.access_key.as_str()),
                )
                .map_err(store_error)?;
            Ok(S3Response::new(AbortMultipartUploadOutput::default()))
        })
        .await
    }

    async fn list_multipart_uploads(
        &self,
        request: S3Request<ListMultipartUploadsInput>,
    ) -> S3Result<S3Response<ListMultipartUploadsOutput>> {
        let (store, slot) = self.storage(&request)?;
        let credentials = request.credentials.ok_or(S3ErrorCode::AccessDenied)?;
        let scoped = self.keys.grant(&credentials.access_key)?.is_some();
        let bucket = request.input.bucket;
        blocking(slot, move || {
            let uploads = store
                .list_multipart_uploads(&bucket, scoped.then_some(credentials.access_key.as_str()))
                .map_err(store_error)?;
            let mut escape_cr = false;
            let uploads = uploads
                .into_iter()
                .map(|upload| {
                    if !is_xml_text(&upload.key) {
                        return Err(s3_error!(
                            InvalidArgument,
                            "A multipart upload key cannot be represented in XML"
                        ));
                    }
                    escape_cr |= upload.key.contains('\r');
                    let (checksum_algorithm, checksum_type) =
                        multipart_checksum_profile(upload.algorithm);
                    Ok(MultipartUpload {
                        checksum_algorithm,
                        checksum_type,
                        initiated: Some(upload.initiated.into()),
                        key: Some(upload.key),
                        storage_class: Some(s3s::dto::StorageClass::from_static(
                            s3s::dto::StorageClass::STANDARD,
                        )),
                        upload_id: Some(upload.upload_id),
                        ..Default::default()
                    })
                })
                .collect::<S3Result<Vec<_>>>()?;
            let mut response = S3Response::new(ListMultipartUploadsOutput {
                bucket: Some(bucket),
                is_truncated: Some(false),
                max_uploads: Some(MAX_MULTIPART_UPLOADS as i32),
                uploads: Some(uploads),
                ..Default::default()
            });
            if escape_cr {
                response.extensions.insert(EscapeXmlCarriageReturns);
            }
            Ok(response)
        })
        .await
    }

    async fn upload_part(
        &self,
        request: S3Request<UploadPartInput>,
    ) -> S3Result<S3Response<UploadPartOutput>> {
        let (store, slot) = self.storage(&request)?;
        let credentials = request.credentials.ok_or(S3ErrorCode::AccessDenied)?;
        let scoped = self.keys.grant(&credentials.access_key)?.is_some();
        let trailer = request.extensions.get::<TrailerUpload>().copied();
        let input = request.input;
        let number = u16::try_from(input.part_number).map_err(|_| S3ErrorCode::InvalidArgument)?;
        let size = upload_length(input.content_length, trailer)?;
        if size > MAX_PART_BYTES {
            return Err(S3ErrorCode::EntityTooLarge.into());
        }
        let stream = input.body.ok_or(S3ErrorCode::IncompleteBody)?;
        let (body, checksum) = read_checked_upload(
            stream,
            size,
            UploadDigests {
                crc32: input.checksum_crc32.as_deref(),
                crc64nvme: input.checksum_crc64nvme.as_deref(),
                md5: input.content_md5.as_deref(),
                trailer,
                trailing_headers: request.trailing_headers,
            },
        )
        .await?;
        blocking(slot, move || {
            let part = store
                .upload_part_with_checksum(
                    &input.bucket,
                    &input.key,
                    &input.upload_id,
                    scoped.then_some(credentials.access_key.as_str()),
                    number,
                    &body,
                    checksum,
                )
                .map_err(store_error)?;
            let crc = encode_checksum(part.checksum);
            Ok(S3Response::new(UploadPartOutput {
                checksum_crc32: crc.checksum_crc32,
                checksum_crc64nvme: crc.checksum_crc64nvme,
                e_tag: Some(part_etag(part.etag)),
                ..Default::default()
            }))
        })
        .await
    }

    async fn list_parts(
        &self,
        request: S3Request<ListPartsInput>,
    ) -> S3Result<S3Response<ListPartsOutput>> {
        let (store, slot) = self.storage(&request)?;
        let credentials = request.credentials.ok_or(S3ErrorCode::AccessDenied)?;
        let scoped = self.keys.grant(&credentials.access_key)?.is_some();
        let input = request.input;
        if !is_xml_text(&input.key) {
            return Err(s3_error!(
                InvalidArgument,
                "The key cannot be represented in XML"
            ));
        }
        blocking(slot, move || {
            let (algorithm, parts) = store
                .list_parts_with_checksum(
                    &input.bucket,
                    &input.key,
                    &input.upload_id,
                    scoped.then_some(credentials.access_key.as_str()),
                )
                .map_err(store_error)?;
            let (checksum_algorithm, checksum_type) = multipart_checksum_profile(algorithm);
            let parts = parts
                .into_iter()
                .map(|part| {
                    let crc = encode_checksum(part.checksum);
                    Ok(Part {
                        checksum_crc32: crc.checksum_crc32,
                        checksum_crc64nvme: crc.checksum_crc64nvme,
                        e_tag: Some(part_etag(part.etag)),
                        last_modified: Some(part.last_modified.into()),
                        part_number: Some(i32::from(part.number)),
                        size: Some(
                            i64::try_from(part.len).map_err(|_| S3ErrorCode::InternalError)?,
                        ),
                        ..Default::default()
                    })
                })
                .collect::<S3Result<Vec<_>>>()?;
            let escape_cr = input.key.contains('\r');
            let mut response = S3Response::new(ListPartsOutput {
                bucket: Some(input.bucket),
                checksum_algorithm,
                checksum_type,
                key: Some(input.key),
                upload_id: Some(input.upload_id),
                is_truncated: Some(false),
                max_parts: Some(i32::from(MAX_PARTS)),
                parts: Some(parts),
                ..Default::default()
            });
            if escape_cr {
                response.extensions.insert(EscapeXmlCarriageReturns);
            }
            Ok(response)
        })
        .await
    }

    async fn put_object(
        &self,
        request: S3Request<PutObjectInput>,
    ) -> S3Result<S3Response<PutObjectOutput>> {
        let (store, slot) = self.storage(&request)?;
        let trailer = request.extensions.get::<TrailerUpload>().copied();
        let input = request.input;
        let size = upload_length(input.content_length, trailer)?;
        let upload = blocking(slot.clone(), move || {
            let condition = match (&input.if_match, &input.if_none_match) {
                (None, None) => None,
                (None, Some(ETagCondition::Any)) => Some(PutCondition::IfAbsent),
                (Some(ETagCondition::ETag(ETag::Strong(etag))), None) => {
                    Some(PutCondition::IfMatch(etag))
                }
                _ => return Err(S3ErrorCode::InvalidRequest.into()),
            };
            store
                .begin_put(&input.bucket, &input.key, condition)
                .map_err(store_error)
        })
        .await?;
        let stream = input.body.ok_or(S3ErrorCode::IncompleteBody)?;
        let (body, checksum) = read_checked_upload(
            stream,
            size,
            UploadDigests {
                crc32: input.checksum_crc32.as_deref(),
                crc64nvme: input.checksum_crc64nvme.as_deref(),
                md5: input.content_md5.as_deref(),
                trailer,
                trailing_headers: request.trailing_headers,
            },
        )
        .await?;

        blocking(slot, move || {
            let meta = upload
                .finish_with_checksum(
                    body.as_slice(),
                    input.content_type.as_deref(),
                    input
                        .content_encoding
                        .as_deref()
                        .filter(|_| trailer.is_none()),
                    checksum,
                )
                .map_err(store_error)?;
            let crc = encode_checksum(checksum);
            Ok(S3Response::new(PutObjectOutput {
                e_tag: Some(ETag::Strong(meta.etag)),
                checksum_crc32: crc.checksum_crc32,
                checksum_crc64nvme: crc.checksum_crc64nvme,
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
        check_read_conditions(
            &reader.meta.etag,
            input.if_match.as_ref(),
            input.if_none_match.as_ref(),
        )?;
        let len = reader.meta.len;
        let range = resolve_range(input.range.as_ref(), len)?;
        let content_range = input
            .range
            .map(|_| format!("bytes {}-{}/{len}", range.start, range.end - 1));
        let content_length = Some((range.end - range.start) as i64);
        let crc = read_object_checksum(
            reader.checksum(),
            &reader.meta.etag,
            input.checksum_mode.as_ref(),
            content_range.is_some(),
        );
        let e_tag = Some(ETag::Strong(reader.meta.etag.clone()));
        let content_type = reader.meta.content_type.clone();
        let content_encoding = reader.content_encoding().map(str::to_owned);
        let last_modified = Some(reader.last_modified().into());
        Ok(S3Response::new(GetObjectOutput {
            body: Some(download(reader, range, slot)),
            checksum_crc32: crc.checksum_crc32,
            checksum_crc64nvme: crc.checksum_crc64nvme,
            checksum_type: crc.checksum_type,
            accept_ranges: Some("bytes".to_owned()),
            content_length,
            content_range,
            content_type,
            content_encoding,
            e_tag,
            last_modified,
            ..Default::default()
        }))
    }

    async fn head_object(
        &self,
        request: S3Request<HeadObjectInput>,
    ) -> S3Result<S3Response<HeadObjectOutput>> {
        let (store, slot) = self.storage(&request)?;
        let input = request.input;
        let (meta, content_encoding, last_modified, checksum) = blocking(slot, move || {
            let reader = store.get(&input.bucket, &input.key).map_err(store_error)?;
            let content_encoding = reader.content_encoding().map(str::to_owned);
            let last_modified = reader.last_modified();
            let checksum = reader.checksum();
            Ok((reader.meta, content_encoding, last_modified, checksum))
        })
        .await?;
        check_read_conditions(
            &meta.etag,
            input.if_match.as_ref(),
            input.if_none_match.as_ref(),
        )?;
        let range = resolve_range(input.range.as_ref(), meta.len)?;
        let crc = read_object_checksum(
            checksum,
            &meta.etag,
            input.checksum_mode.as_ref(),
            input.range.is_some(),
        );
        Ok(S3Response::new(HeadObjectOutput {
            checksum_crc32: crc.checksum_crc32,
            checksum_crc64nvme: crc.checksum_crc64nvme,
            checksum_type: crc.checksum_type,
            accept_ranges: Some("bytes".to_owned()),
            content_length: Some((range.end - range.start) as i64),
            content_type: meta.content_type,
            content_encoding,
            e_tag: Some(ETag::Strong(meta.etag)),
            last_modified: Some(last_modified.into()),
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

fn read_object_checksum(
    checksum: Option<ObjectChecksum>,
    etag: &str,
    mode: Option<&ChecksumMode>,
    ranged: bool,
) -> s3s::dto::Checksum {
    if !ranged && mode.is_some_and(|mode| mode.as_str() == ChecksumMode::ENABLED) {
        return encode_object_checksum(checksum, etag);
    }
    s3s::dto::Checksum::default()
}

fn encode_object_checksum(checksum: Option<ObjectChecksum>, etag: &str) -> Checksum {
    let mut encoded = encode_checksum(checksum);
    if let Some(crc32) = &mut encoded.checksum_crc32
        && let Some((_, count)) = etag.rsplit_once('-')
    {
        write!(crc32, "-{count}").expect("writing to a String cannot fail");
        encoded.checksum_type = Some(ChecksumType::from_static(ChecksumType::COMPOSITE));
    } else if checksum.is_some() {
        encoded.checksum_type = Some(ChecksumType::from_static(ChecksumType::FULL_OBJECT));
    }
    encoded
}

fn decode_crc<const N: usize>(bytes: &[u8]) -> S3Result<[u8; N]> {
    if bytes.len() == N.div_ceil(3) * 4
        && let Ok(decoded) = STANDARD.decode_to_vec(bytes)
        && let Ok(digest) = <[u8; N]>::try_from(decoded)
        && STANDARD.encode_to_string(digest).as_bytes() == bytes
    {
        return Ok(digest);
    }
    Err(s3_error!(
        BadDigest,
        "Expected a canonical base64 CRC digest"
    ))
}

fn encode_checksum(checksum: Option<ObjectChecksum>) -> Checksum {
    let mut encoded = Checksum::default();
    match checksum {
        Some(ObjectChecksum::Crc32(bytes)) => {
            encoded.checksum_crc32 = Some(STANDARD.encode_to_string(bytes));
        }
        Some(ObjectChecksum::Crc64Nvme(bytes)) => {
            encoded.checksum_crc64nvme = Some(STANDARD.encode_to_string(bytes));
        }
        None => {}
    }
    encoded
}

fn multipart_checksum_profile(
    algorithm: Option<MultipartAlgorithm>,
) -> (Option<ChecksumAlgorithm>, Option<ChecksumType>) {
    let (algorithm, kind) = match algorithm {
        Some(MultipartAlgorithm::Crc32) => (ChecksumAlgorithm::CRC32, ChecksumType::COMPOSITE),
        Some(MultipartAlgorithm::Crc64Nvme) => {
            (ChecksumAlgorithm::CRC64NVME, ChecksumType::FULL_OBJECT)
        }
        None => return (None, None),
    };
    (
        Some(ChecksumAlgorithm::from_static(algorithm)),
        Some(ChecksumType::from_static(kind)),
    )
}

fn list_buckets_output(
    store: &Store,
    input: ListBucketsInput,
    credentials: &Credentials,
    keys: &BucketKeys,
) -> S3Result<ListBucketsOutput> {
    let limit = input.max_buckets.unwrap_or(MAX_BUCKETS_PER_LIST as i32);
    let limit = usize::try_from(limit)
        .ok()
        .filter(|&limit| (1..=MAX_BUCKETS_PER_PAGE).contains(&limit))
        .ok_or_else(|| {
            s3_error!(
                InvalidArgument,
                "max-buckets must be between 1 and {MAX_BUCKETS_PER_PAGE}"
            )
        })?;
    if input
        .bucket_region
        .as_deref()
        .is_some_and(|region| region != REGION)
    {
        return Err(s3_error!(InvalidArgument, "bucket-region must be {REGION}"));
    }
    let prefix = input.prefix.as_deref().unwrap_or_default();
    let response_prefix = input
        .prefix
        .as_deref()
        .map(|prefix| {
            if prefix.contains('\r') || !is_xml_text(prefix) {
                return Err(s3_error!(
                    InvalidArgument,
                    "Bucket prefix must be representable in XML"
                ));
            }
            Ok(prefix.to_owned())
        })
        .transpose()?;
    let scope = list_buckets_token_scope(credentials, prefix, input.bucket_region.as_deref());
    let after = input
        .continuation_token
        .as_deref()
        .map(|token| {
            decode_list_token(token, &scope, MAX_BUCKET_BYTES)
                .filter(|name| check_bucket_name(name) && name.starts_with(prefix))
                .ok_or_else(|| {
                    s3_error!(
                        InvalidArgument,
                        "Invalid continuation token for this listing"
                    )
                })
        })
        .transpose()?;
    let page = if let Some(grant) = keys.grant(&credentials.access_key)? {
        // A single-bucket grant cannot issue a multi-page cursor.
        if after.is_some() {
            return Err(s3_error!(
                InvalidArgument,
                "Invalid continuation token for this listing"
            ));
        }
        let mut names = Vec::new();
        if grant.bucket.starts_with(prefix) {
            match store.head_bucket(&grant.bucket) {
                Ok(()) => names.push(grant.bucket.clone()),
                Err(StoreError::NoSuchBucket) => {}
                Err(error) => return Err(store_error(error)),
            }
        }
        BucketPage {
            names,
            next_after: None,
        }
    } else {
        store
            .list_buckets_page(prefix, after.as_deref(), limit)
            .map_err(store_error)?
    };
    let buckets = page
        .names
        .into_iter()
        .map(|name| {
            if !check_bucket_name(&name) {
                return Err(s3_error!(InternalError, "Invalid bucket name in catalog"));
            }
            Ok(Bucket {
                name: Some(name),
                bucket_region: Some(REGION.to_owned()),
                // The current catalog does not record bucket creation time.
                ..Default::default()
            })
        })
        .collect::<S3Result<_>>()?;
    Ok(ListBucketsOutput {
        buckets: Some(buckets),
        continuation_token: page.next_after.map(|name| encode_list_token(&name, &scope)),
        owner: Some(Owner {
            id: Some(
                blake3::hash(keys.admin_id().as_bytes())
                    .to_hex()
                    .to_string(),
            ),
            ..Default::default()
        }),
        prefix: response_prefix,
    })
}

fn list_objects_output(
    store: &Store,
    input: ListObjectsV2Input,
    credentials: &Credentials,
) -> S3Result<S3Response<ListObjectsV2Output>> {
    let prefix = input.prefix.as_deref().unwrap_or_default();
    let start_after = input.start_after.as_deref();
    if prefix.len() > MAX_KEY_BYTES || start_after.is_some_and(|key| key.len() > MAX_KEY_BYTES) {
        return Err(s3_error!(
            InvalidArgument,
            "List prefix and start-after are limited to {MAX_KEY_BYTES} bytes"
        ));
    }
    let group_by_slash = match input.delimiter.as_deref() {
        None => false,
        Some("/") => true,
        _ => {
            return Err(s3_error!(
                NotImplemented,
                "Only the slash delimiter is supported"
            ));
        }
    };
    let url_encoded = match input.encoding_type.as_ref().map(EncodingType::as_str) {
        None => false,
        Some(EncodingType::URL) => true,
        _ => {
            return Err(s3_error!(
                NotImplemented,
                "Only encoding-type=url is supported"
            ));
        }
    };
    let max_keys = input.max_keys.unwrap_or(MAX_OBJECTS_PER_PAGE as i32);
    let limit = usize::try_from(max_keys)
        .ok()
        .filter(|&limit| limit <= MAX_OBJECTS_PER_PAGE)
        .ok_or_else(|| {
            s3_error!(
                InvalidArgument,
                "max-keys must be between 0 and {MAX_OBJECTS_PER_PAGE}"
            )
        })?;

    let token_scope = list_token_scope(credentials, &input, max_keys);
    let after = input
        .continuation_token
        .as_deref()
        .map(|token| {
            decode_list_token(token, &token_scope, MAX_KEY_BYTES).ok_or_else(|| {
                s3_error!(
                    InvalidArgument,
                    "Invalid continuation token for this listing"
                )
            })
        })
        .transpose()?;
    let mut escape_cr = false;
    let mut encode = |value: &str| {
        let text = list_text(value, url_encoded)?;
        escape_cr |= !url_encoded && value.contains('\r');
        Ok::<_, S3Error>(text)
    };
    let encoded_prefix = encode(prefix)?;
    let encoded_start_after = start_after.map(&mut encode).transpose()?;
    let page = store
        .list_objects(
            &input.bucket,
            ListObjects {
                prefix,
                group_by_slash,
                start_after,
                after: after.as_deref(),
                limit,
            },
        )
        .map_err(store_error)?;
    let key_count = page.entries.len() as i32;
    let mut contents = Vec::new();
    let mut common_prefixes = Vec::new();
    for entry in page.entries {
        match entry {
            ListEntry::Object(object) => contents.push(Object {
                key: Some(encode(&object.key)?),
                size: Some(object.len as i64),
                e_tag: Some(ETag::Strong(object.etag)),
                last_modified: Some(object.last_modified.into()),
                storage_class: Some(ObjectStorageClass::from_static(
                    ObjectStorageClass::STANDARD,
                )),
                ..Default::default()
            }),
            ListEntry::CommonPrefix(prefix) => common_prefixes.push(CommonPrefix {
                prefix: Some(encode(&prefix)?),
            }),
        }
    }
    let mut response = S3Response::new(ListObjectsV2Output {
        name: Some(input.bucket),
        prefix: Some(encoded_prefix),
        start_after: encoded_start_after,
        delimiter: input.delimiter.as_deref().map(encode).transpose()?,
        encoding_type: input.encoding_type,
        max_keys: Some(max_keys),
        key_count: Some(key_count),
        is_truncated: Some(page.next_after.is_some()),
        continuation_token: input.continuation_token,
        next_continuation_token: page
            .next_after
            .map(|key| encode_list_token(&key, &token_scope)),
        contents: Some(contents),
        common_prefixes: Some(common_prefixes),
        ..Default::default()
    });
    if escape_cr {
        response.extensions.insert(EscapeXmlCarriageReturns);
    }
    Ok(response)
}

#[derive(Clone)]
struct EscapeXmlCarriageReturns;

pub(crate) fn escape_xml_carriage_returns(mut response: HttpResponse) -> S3Result<HttpResponse> {
    if response
        .extensions_mut()
        .remove::<EscapeXmlCarriageReturns>()
        .is_none()
    {
        return Ok(response);
    }

    // s3s buffers these XML responses and escapes markup, but emits CR verbatim.
    // XML parsers normalize literal CR and CRLF, so escape CR after serialization.
    let body = response
        .body_mut()
        .take_bytes()
        .ok_or(S3ErrorCode::InternalError)?;
    let count = body.iter().filter(|&&byte| byte == b'\r').count();
    const REFERENCE: &[u8] = b"&#13;";
    // At most one key per entry plus the prefix and start-after echoes can
    // contain CR, bounded by (MAX_OBJECTS_PER_PAGE + 2) * MAX_KEY_BYTES.
    let mut escaped = Vec::with_capacity(body.len() + count * (REFERENCE.len() - 1));
    for chunk in body.split_inclusive(|&byte| byte == b'\r') {
        if let Some(text) = chunk.strip_suffix(b"\r") {
            escaped.extend_from_slice(text);
            escaped.extend_from_slice(REFERENCE);
        } else {
            escaped.extend_from_slice(chunk);
        }
    }
    *response.body_mut() = Body::from(escaped);
    // Hyper computes Content-Length from the new buffered body.
    response.headers_mut().remove(CONTENT_LENGTH);
    Ok(response)
}

fn list_text(value: &str, url_encoded: bool) -> S3Result<String> {
    const ENCODE: &AsciiSet = &NON_ALPHANUMERIC
        .remove(b'-')
        .remove(b'.')
        .remove(b'_')
        .remove(b'~');
    if url_encoded {
        return Ok(utf8_percent_encode(value, ENCODE).to_string());
    }
    if !is_xml_text(value) {
        return Err(s3_error!(
            InvalidArgument,
            "Use encoding-type=url for these keys"
        ));
    }
    Ok(value.to_owned())
}

fn is_xml_text(value: &str) -> bool {
    value.chars().all(|ch| matches!(ch, '\t' | '\n' | '\r' | '\u{20}'..='\u{d7ff}' | '\u{e000}'..='\u{fffd}' | '\u{10000}'..='\u{10ffff}'))
}

const LIST_TOKEN_VERSION: u8 = 1;

fn list_buckets_token_scope(
    credentials: &Credentials,
    prefix: &str,
    region: Option<&str>,
) -> blake3::Hasher {
    let key = blake3::derive_key(
        "Strata S3 ListBuckets continuation token v1",
        credentials.secret_key.expose().as_bytes(),
    );
    let mut scope = blake3::Hasher::new_keyed(&key);
    // Page size can change without changing which buckets are selected.
    for field in [
        credentials.access_key.as_bytes(),
        prefix.as_bytes(),
        region.unwrap_or_default().as_bytes(),
    ] {
        scope.update(&(field.len() as u64).to_le_bytes());
        scope.update(field);
    }
    scope
}

fn list_token_scope(
    credentials: &Credentials,
    input: &ListObjectsV2Input,
    max_keys: i32,
) -> blake3::Hasher {
    let key = blake3::derive_key(
        "Strata S3 ListObjectsV2 continuation token v1",
        credentials.secret_key.expose().as_bytes(),
    );
    let mut scope = blake3::Hasher::new_keyed(&key);
    for field in [
        credentials.access_key.as_bytes(),
        input.bucket.as_bytes(),
        input.prefix.as_deref().unwrap_or_default().as_bytes(),
        input.delimiter.as_deref().unwrap_or_default().as_bytes(),
        input
            .encoding_type
            .as_ref()
            .map(EncodingType::as_str)
            .unwrap_or_default()
            .as_bytes(),
        input.start_after.as_deref().unwrap_or_default().as_bytes(),
    ] {
        scope.update(&(field.len() as u64).to_le_bytes());
        scope.update(field);
    }
    scope.update(&[u8::from(input.start_after.is_some())]);
    scope.update(&max_keys.to_le_bytes());
    scope
}

// Wire format before unpadded Base64URL: version, last emitted name (UTF-8),
// and the keyed BLAKE3 tag over the request scope, version and name.
fn encode_list_token(name: &str, scope: &blake3::Hasher) -> String {
    let mut payload = Vec::with_capacity(1 + name.len() + blake3::OUT_LEN);
    payload.push(LIST_TOKEN_VERSION);
    payload.extend_from_slice(name.as_bytes());
    let mut mac = scope.clone();
    mac.update(&payload);
    payload.extend_from_slice(mac.finalize().as_bytes());
    URL_SAFE_NO_PAD.encode_to_string(payload)
}

fn decode_list_token(token: &str, scope: &blake3::Hasher, max_name_bytes: usize) -> Option<String> {
    let max_token_len = ((1 + max_name_bytes + blake3::OUT_LEN) * 4).div_ceil(3);
    if token.len() > max_token_len {
        return None;
    }
    let bytes = URL_SAFE_NO_PAD.decode_to_vec(token).ok()?;
    let (payload, tag) = bytes.split_at_checked(bytes.len().checked_sub(blake3::OUT_LEN)?)?;
    let (&version, name) = payload.split_first()?;
    if version != LIST_TOKEN_VERSION || name.len() > max_name_bytes {
        return None;
    }
    let mut mac = scope.clone();
    mac.update(payload);
    if mac.finalize() != blake3::Hash::from_bytes(tag.try_into().ok()?) {
        return None;
    }
    std::str::from_utf8(name).ok().map(str::to_owned)
}

impl Gateway {
    fn storage<T>(&self, request: &S3Request<T>) -> S3Result<(Arc<Store>, OperationSlot)> {
        let slot = request
            .extensions
            .get::<OperationSlot>()
            .ok_or(S3ErrorCode::InternalError)?;
        Ok((Arc::clone(&self.store), slot.clone()))
    }
}

async fn blocking<T: Send + 'static>(
    slot: OperationSlot,
    job: impl FnOnce() -> S3Result<T> + Send + 'static,
) -> S3Result<T> {
    tokio::task::spawn_blocking(move || {
        let _slot = slot;
        job()
    })
    .await
    .map_err(|error| s3_error!(error, InternalError))?
}

fn store_error(error: StoreError) -> S3Error {
    let code = match error {
        StoreError::NoSuchBucket => S3ErrorCode::NoSuchBucket,
        StoreError::NoSuchKey => S3ErrorCode::NoSuchKey,
        StoreError::NoSuchUpload => S3ErrorCode::NoSuchUpload,
        StoreError::InvalidPartNumber => S3ErrorCode::InvalidArgument,
        StoreError::InvalidPart => S3ErrorCode::InvalidPart,
        StoreError::InvalidPartOrder => S3ErrorCode::InvalidPartOrder,
        StoreError::EntityTooSmall => S3ErrorCode::EntityTooSmall,
        StoreError::CompletionBusy => S3ErrorCode::SlowDown,
        StoreError::EntityTooLarge => S3ErrorCode::EntityTooLarge,
        StoreError::TooManyUploads => S3ErrorCode::SlowDown,
        StoreError::BucketAlreadyExists => S3ErrorCode::BucketAlreadyOwnedByYou,
        StoreError::BucketNotEmpty => S3ErrorCode::BucketNotEmpty,
        StoreError::BucketUploadInProgress => S3ErrorCode::OperationAborted,
        StoreError::PreconditionFailed => S3ErrorCode::PreconditionFailed,
        StoreError::ConditionalRequestConflict => S3ErrorCode::ConditionalRequestConflict,
        StoreError::InvalidContentEncoding => S3ErrorCode::InvalidArgument,
        StoreError::AwsChunkedContentEncoding => S3ErrorCode::NotImplemented,
        _ => S3ErrorCode::InternalError,
    };
    S3Error::with_source(code, Box::new(error))
}

fn part_etag(digest: [u8; 16]) -> ETag {
    let mut tag = String::with_capacity(digest.len() * 2);
    for byte in digest {
        write!(&mut tag, "{byte:02x}").expect("writing to a String cannot fail");
    }
    ETag::Strong(tag)
}

fn upload_length(content_length: Option<i64>, trailer: Option<TrailerUpload>) -> S3Result<usize> {
    if let Some(upload) = trailer {
        return Ok(upload.size);
    }
    let size = content_length.ok_or(S3ErrorCode::MissingContentLength)?;
    usize::try_from(size).map_err(|_| S3ErrorCode::InvalidRequest.into())
}

struct UploadDigests<'a> {
    crc32: Option<&'a str>,
    crc64nvme: Option<&'a str>,
    md5: Option<&'a str>,
    trailer: Option<TrailerUpload>,
    trailing_headers: Option<TrailingHeaders>,
}

async fn read_checked_upload(
    mut stream: StreamingBlob,
    size: usize,
    expected: UploadDigests<'_>,
) -> S3Result<(Vec<u8>, Option<ObjectChecksum>)> {
    if size > MAX_REQUEST_BYTES {
        return Err(S3ErrorCode::EntityTooLarge.into());
    }
    let mut hasher = ChecksumHasher {
        crc32: (expected.crc32.is_some()
            || expected
                .trailer
                .is_some_and(|upload| matches!(upload.algorithm, Algorithm::Crc32)))
        .then(Crc32::new),
        crc64nvme: (expected.crc64nvme.is_some()
            || expected
                .trailer
                .is_some_and(|upload| matches!(upload.algorithm, Algorithm::Crc64Nvme)))
        .then(Crc64Nvme::new),
        md5: expected.md5.map(|_| Md5::new()),
        ..Default::default()
    };
    let mut body = Vec::with_capacity(size);
    // Poll through EOF to finish the s3s SHA-256 check and obtain the AWS trailer.
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(upload_error)?;
        if chunk.len() > size - body.len() {
            return Err(S3ErrorCode::IncompleteBody.into());
        }
        hasher.update(&chunk);
        body.extend_from_slice(&chunk);
    }
    if body.len() != size {
        return Err(S3ErrorCode::IncompleteBody.into());
    }
    let checksum = hasher
        .crc32
        .take()
        .map(|crc| ObjectChecksum::Crc32(crc.finalize()))
        .or_else(|| {
            hasher
                .crc64nvme
                .take()
                .map(|crc| ObjectChecksum::Crc64Nvme(crc.finalize()))
        });
    let declared_checksum = match expected.trailer {
        Some(upload) => {
            let headers = expected
                .trailing_headers
                .and_then(|handle| handle.take())
                .ok_or(S3ErrorCode::InvalidRequest)?;
            let digest = headers
                .get(upload.algorithm.header())
                .filter(|_| headers.len() == 1)
                .ok_or(S3ErrorCode::InvalidRequest)?
                .as_bytes();
            Some(match upload.algorithm {
                Algorithm::Crc32 => ObjectChecksum::Crc32(decode_crc(digest)?),
                Algorithm::Crc64Nvme => ObjectChecksum::Crc64Nvme(decode_crc(digest)?),
            })
        }
        None => match (expected.crc32, expected.crc64nvme) {
            (Some(digest), None) => Some(ObjectChecksum::Crc32(decode_crc(digest.as_bytes())?)),
            (None, Some(digest)) => Some(ObjectChecksum::Crc64Nvme(decode_crc(digest.as_bytes())?)),
            (None, None) => None,
            (Some(_), Some(_)) => return Err(S3ErrorCode::InvalidRequest.into()),
        },
    };
    if hasher.finalize().checksum_md5.as_deref() != expected.md5 {
        return Err(s3_error!(
            BadDigest,
            "The Content-MD5 digest does not match the body"
        ));
    }
    if checksum != declared_checksum {
        return Err(s3_error!(
            BadDigest,
            "The CRC digest does not match the body"
        ));
    }
    Ok((body, checksum))
}

fn upload_error(error: StdError) -> S3Error {
    let code = if let Some(error) = error.downcast_ref::<UploadStreamError>() {
        match error {
            UploadStreamError::Underlying(_) => S3ErrorCode::IncompleteBody,
            _ => error.to_s3_error_code(),
        }
    } else if let Some(AwsChunkedStreamError::Underlying(source)) =
        error.downcast_ref::<AwsChunkedStreamError>()
    {
        source
            .downcast_ref::<S3Error>()
            .map_or(S3ErrorCode::IncompleteBody, |error| error.code().clone())
    } else if error.is::<BodySizeLimitExceeded>() {
        S3ErrorCode::EntityTooLarge
    } else {
        S3ErrorCode::IncompleteBody
    };
    S3Error::with_source(code, error)
}

/// Called after lookup and before checking range satisfiability. Each field
/// accepts one ASCII quoted strong tag or `*`. Dates and If-Range are rejected
/// by the request profile. When both fields are present, If-Match goes first.
/// See AWS [GetObject](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObject.html),
/// [HeadObject](https://docs.aws.amazon.com/AmazonS3/latest/API/API_HeadObject.html),
/// [RFC 9110 §13.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-13.2),
/// and [RFC 9110 §14.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-14.2).
fn check_read_conditions(
    etag: &str,
    if_match: Option<&ETagCondition>,
    if_none_match: Option<&ETagCondition>,
) -> S3Result<()> {
    let matches_current = |condition: &ETagCondition| {
        condition.is_any() || condition.as_etag().and_then(ETag::as_strong) == Some(etag)
    };
    if if_match.is_some_and(|condition| !matches_current(condition)) {
        return Err(S3ErrorCode::PreconditionFailed.into());
    }
    if if_none_match.is_some_and(matches_current) {
        // The s3s GetObject/HeadObject serializers ignore S3Response::status.
        // Its NotModified error serializer emits headers without an XML body.
        let mut response = S3Error::from(S3ErrorCode::NotModified);
        let mut headers = hyper::HeaderMap::new();
        headers.insert(
            ETAG,
            ETag::Strong(etag.to_owned())
                .to_http_header()
                .map_err(|error| s3_error!(error, InternalError))?,
        );
        response.set_headers(headers);
        return Err(response);
    }
    Ok(())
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
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/xml"));
    headers.insert(
        CONTENT_RANGE,
        format!("bytes */{len}")
            .parse()
            .map_err(|error| s3_error!(error, InternalError))?,
    );
    error.set_headers(headers);
    Err(error)
}

fn download(reader: ObjectReader, range: ByteRange<u64>, slot: OperationSlot) -> StreamingBlob {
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::{sync::mpsc, time::Duration};
    use tokio::sync::{Semaphore, oneshot};
    use tokio::time::{Instant, timeout, timeout_at};

    #[tokio::test]
    async fn expired_put_keeps_its_permits_while_storage_is_running() {
        let directory = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(directory.path()).unwrap());
        store.create_bucket("bucket").unwrap();
        let writer = store.clone();
        let global = Arc::new(Semaphore::new(1));
        let key = Arc::new(Semaphore::new(1));
        let slot = OperationSlot {
            _connection: ConnectionSlot {
                _permit: Arc::new(global.clone().try_acquire_owned().unwrap()),
            },
            _key: Some(Arc::new(key.clone().try_acquire_owned().unwrap())),
        };
        let (started, ready) = oneshot::channel();
        let (resume, paused) = mpsc::channel();
        let mut job = Box::pin(blocking(slot, move || {
            started.send(()).unwrap();
            paused.recv_timeout(Duration::from_secs(10)).unwrap();
            writer
                .put("bucket", "object", &b"body"[..], None)
                .map_err(store_error)
        }));
        tokio::select! {
            _ = &mut job => panic!("write finished before being resumed"),
            result = ready => result.unwrap(),
        }
        assert!(timeout_at(Instant::now(), job).await.is_err());
        assert_eq!(global.available_permits(), 0);
        assert_eq!(key.available_permits(), 0);
        assert!(matches!(
            store.get("bucket", "object"),
            Err(StoreError::NoSuchKey)
        ));
        resume.send(()).unwrap();
        let _key = timeout(Duration::from_secs(10), key.acquire())
            .await
            .unwrap()
            .unwrap();
        let _global = timeout(Duration::from_secs(10), global.acquire())
            .await
            .unwrap()
            .unwrap();
        let mut reader = store.get("bucket", "object").unwrap();
        let mut body = Vec::new();
        reader.copy_range(0..reader.meta.len, &mut body).unwrap();
        assert_eq!(body, b"body");
    }
}
